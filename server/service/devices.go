package service

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"path"
	"time"

	"github.com/Heretek-AI/noosphere/server/contexts/authz"
	"github.com/Heretek-AI/noosphere/server/contexts/ctxerr"
	hostctx "github.com/Heretek-AI/noosphere/server/contexts/host"
	"github.com/Heretek-AI/noosphere/server/fleet"
	apple_mdm "github.com/Heretek-AI/noosphere/server/mdm/apple"
	platform_http "github.com/Heretek-AI/noosphere/server/platform/http"
	"github.com/Heretek-AI/noosphere/server/ptr"
)

/////////////////////////////////////////////////////////////////////////////////
// Ping device endpoint
/////////////////////////////////////////////////////////////////////////////////

type devicePingRequest struct{}

type deviceAuthPingRequest struct {
	Token string `url:"token"`
}

func (r *deviceAuthPingRequest) deviceAuthToken() string {
	return r.Token
}

type devicePingResponse struct{}

func (r devicePingResponse) Error() error { return nil }

func (r devicePingResponse) HijackRender(ctx context.Context, w http.ResponseWriter) {
	writeCapabilitiesHeader(w, fleet.GetServerDeviceCapabilities())
}

// NOTE: we're intentionally not reading the capabilities header in this
// endpoint as is unauthenticated and we don't want to trust whatever comes in
// there.
func devicePingEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	svc.DisableAuthForPing(ctx)
	return devicePingResponse{}, nil
}

func (svc *Service) DisableAuthForPing(ctx context.Context) {
	// skipauth: this endpoint is intentionally public to allow devices to ping
	// the server and among other things, get the fleet.Capabilities header to
	// determine which capabilities are enabled in the server.
	svc.authz.SkipAuthorization(ctx)
}

/////////////////////////////////////////////////////////////////////////////////
// Fleet Desktop endpoints
/////////////////////////////////////////////////////////////////////////////////

type fleetDesktopResponse struct {
	Err error `json:"error,omitempty"`
	fleet.DesktopSummary
}

func (r fleetDesktopResponse) Error() error { return r.Err }

type getFleetDesktopRequest struct {
	Token string `url:"token"`
}

func (r *getFleetDesktopRequest) deviceAuthToken() string {
	return r.Token
}

// getFleetDesktopEndpoint is meant to be the only API endpoint used by Fleet Desktop. This
// endpoint should not include any kind of identifying information about the host.
func getFleetDesktopEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	sum, err := svc.GetFleetDesktopSummary(ctx)
	if err != nil {
		return fleetDesktopResponse{Err: err}, nil
	}
	return fleetDesktopResponse{DesktopSummary: sum}, nil
}

func (svc *Service) GetFleetDesktopSummary(ctx context.Context) (fleet.DesktopSummary, error) {
	// skipauth: This is a device-authenticated endpoint and the summary contains
	// no identifying information about the host.
	svc.authz.SkipAuthorization(ctx)

	host, ok := hostctx.FromContext(ctx)
	if !ok {
		return fleet.DesktopSummary{}, fleet.NewAuthRequiredError("internal error: missing host from request context")
	}

	appConfig, err := svc.ds.AppConfig(ctx)
	if err != nil {
		return fleet.DesktopSummary{}, ctxerr.Wrap(ctx, err, "get app config")
	}

	var summary fleet.DesktopSummary
	summary.AlternativeBrowserHost = appConfig.FleetDesktop.AlternativeBrowserHost
	summary.Config.OrgInfo = fleet.DesktopOrgInfo{
		OrgName:             appConfig.OrgInfo.OrgName,
		OrgLogoURLDarkMode:  appConfig.OrgInfo.OrgLogoURLDarkMode,
		OrgLogoURLLightMode: appConfig.OrgInfo.OrgLogoURLLightMode,
		ContactURL:          appConfig.OrgInfo.ContactURL,
	}
	summary.Config.MDM.MacOSMigration.Mode = appConfig.MDM.MacOSMigration.Mode

	failingPolicies, failingUnhiddenPolicies, err := svc.ds.FailingPoliciesCount(ctx, host)
	if err != nil {
		return fleet.DesktopSummary{}, ctxerr.Wrap(ctx, err, "get failing policies count")
	}
	summary.FailingPolicies = &failingPolicies
	summary.FailingUnhiddenPolicies = &failingUnhiddenPolicies

	selfService, err := svc.ds.HasSelfServiceSoftwareInstallers(ctx, host.Platform, host.TeamID)
	if err != nil {
		return fleet.DesktopSummary{}, ctxerr.Wrap(ctx, err, "check self service software installers")
	}
	summary.SelfService = &selfService

	if appConfig.MDM.EnabledAndConfigured && host.IsOsqueryEnrolled() {
		mdmInfo, err := svc.ds.GetHostMDM(ctx, host.ID)
		if err != nil {
			if !fleet.IsNotFound(err) {
				return fleet.DesktopSummary{}, ctxerr.Wrap(ctx, err, "get host mdm info")
			}
			mdmInfo = nil
		}

		isConnectedToFleetMDM, err := svc.ds.IsHostConnectedToFleetMDM(ctx, host)
		if err != nil {
			return fleet.DesktopSummary{}, ctxerr.Wrap(ctx, err, "check if host is connected to fleet mdm")
		}

		if appConfig.MDM.MacOSMigration.Enable {
			if mdmInfo != nil && !mdmInfo.Enrolled && host.IsDEPAssignedToFleet() {
				summary.Notifications.RenewEnrollmentProfile = true
			}

			manualMigrationEligible, err := fleet.IsEligibleForManualMigration(host, mdmInfo, isConnectedToFleetMDM)
			if err != nil {
				return fleet.DesktopSummary{}, ctxerr.Wrap(ctx, err, "check manual migration eligibility")
			}
			if fleet.IsEligibleForDEPMigration(host, mdmInfo, isConnectedToFleetMDM) || manualMigrationEligible {
				summary.Notifications.NeedsMDMMigration = true
			}
		}
	}

	if host.FleetPlatform() == "windows" &&
		appConfig.MDM.BitLockerPINRequired() &&
		appConfig.MDM.DiskEncryptionConfig().WindowsEnabled {
		state, err := svc.ds.GetMDMWindowsHostConfigState(ctx, host.UUID)
		if err != nil {
			return fleet.DesktopSummary{}, ctxerr.Wrap(ctx, err, "get windows host config state")
		}
		if state != nil && state.FleetdBitLockerPINCapable {
			status, err := svc.ds.GetMDMWindowsBitLockerStatus(ctx, host)
			if err != nil {
				return fleet.DesktopSummary{}, err
			}
			if status != nil && status.NeedsBitLockerPIN() {
				summary.Notifications.NeedsBitLockerPIN = true
			}
		}
	}

	return summary, nil
}

/////////////////////////////////////////////////////////////////////////////////
// POST /device/{token}/sso
/////////////////////////////////////////////////////////////////////////////////

type initiateDeviceSSORequest struct {
	Token string `url:"token"`
	// A query parameter, not a body field: a body field would make the body
	// mandatory, and pages loaded before this parameter existed send none.
	NativeCallback bool `query:"native_callback,optional"`
}

func (r *initiateDeviceSSORequest) deviceAuthToken() string { return r.Token }

type initiateDeviceSSOResponse struct {
	URL string `json:"url"`
	Err error  `json:"error,omitempty"`
	// Cookie fields
	sessionID       string
	sessionDuration time.Duration
}

func (r initiateDeviceSSOResponse) Error() error { return r.Err }

func (r initiateDeviceSSOResponse) SetCookies(_ context.Context, w http.ResponseWriter) {
	if r.sessionID == "" {
		return
	}
	setSSOCookie(w, r.sessionID, int(r.sessionDuration.Seconds()))
}

func initiateDeviceSSOEndpoint(ctx context.Context, request any, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*initiateDeviceSSORequest)
	initiation, err := svc.InitiateDeviceSSO(ctx, "/device/"+req.Token, req.NativeCallback)
	if err != nil {
		return initiateDeviceSSOResponse{Err: err}, nil
	}
	return initiateDeviceSSOResponse{
		URL:             initiation.IdPURL,
		sessionID:       initiation.SessionID,
		sessionDuration: initiation.SessionDuration,
	}, nil
}

func (svc *Service) InitiateDeviceSSO(ctx context.Context, deviceURL string, nativeCallback bool) (*fleet.DeviceSSOInitiation, error) {
	svc.authz.SkipAuthorization(ctx)
	return nil, fleet.ErrMissingLicense
}

func (svc *Service) DeviceSSONativeCallback(ctx context.Context, sessionID string, samlResponse []byte) string {
	// skipauth: No authorization check needed due to implementation
	// returning only license error.
	svc.authz.SkipAuthorization(ctx)
	return apple_mdm.FleetDesktopSSOCallbackURL + "?error=error"
}

/////////////////////////////////////////////////////////////////////////////////
// POST /device/{token}/sso/exchange
/////////////////////////////////////////////////////////////////////////////////

type exchangeDeviceSSOCodeRequest struct {
	Token string `url:"token"`
	Code  string `json:"code"`
}

func (r *exchangeDeviceSSOCodeRequest) deviceAuthToken() string { return r.Token }

type exchangeDeviceSSOCodeResponse struct {
	Err error `json:"error,omitempty"`
	// Cookie fields
	sessionID       string
	sessionDuration time.Duration
}

func (r exchangeDeviceSSOCodeResponse) Error() error { return r.Err }

func (r exchangeDeviceSSOCodeResponse) SetCookies(_ context.Context, w http.ResponseWriter) {
	if r.sessionID == "" {
		return
	}
	setDeviceSSOSessionCookie(w, r.sessionID, int(r.sessionDuration.Seconds()))
}

func exchangeDeviceSSOCodeEndpoint(ctx context.Context, request any, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*exchangeDeviceSSOCodeRequest)
	sessionID, sessionDuration, err := svc.ExchangeDeviceSSOCode(ctx, req.Code)
	if err != nil {
		return exchangeDeviceSSOCodeResponse{Err: err}, nil
	}
	return exchangeDeviceSSOCodeResponse{sessionID: sessionID, sessionDuration: sessionDuration}, nil
}

func (svc *Service) ExchangeDeviceSSOCode(ctx context.Context, code string) (string, time.Duration, error) {
	// skipauth: No authorization check needed due to implementation
	// returning only license error.
	svc.authz.SkipAuthorization(ctx)
	return "", 0, fleet.ErrMissingLicense
}

func (svc *Service) RequireDeviceSSOSession(ctx context.Context, host *fleet.Host, sessionID string) error {
	return nil
}

/////////////////////////////////////////////////////////////////////////////////
// Get Current Device's Host
/////////////////////////////////////////////////////////////////////////////////

type getDeviceHostRequest struct {
	Token                 string `url:"token"`
	ExcludeSoftware       bool   `query:"exclude_software,optional"`
	IncludeHiddenPolicies bool   `query:"include_hidden_policies,optional" premium:"true"`
}

func (r *getDeviceHostRequest) deviceAuthToken() string {
	return r.Token
}

// deviceHostDetailResponse wraps the host detail response to shadow the
// host's policies with their device-safe representation, which excludes the
// policy author's identity and the raw SQL query (this is a device-authenticated
// endpoint, so it must not expose admin-only data).
type deviceHostDetailResponse struct {
	*fleet.HostDetailResponse
	Policies *[]*fleet.DevicePolicy `json:"policies,omitempty"`
}

type getDeviceHostResponse struct {
	Host                *deviceHostDetailResponse `json:"host"`
	OrgLogoURLDarkMode  string                    `json:"org_logo_url_dark_mode"`
	OrgLogoURLLightMode string                    `json:"org_logo_url_light_mode"`
	SelfService         bool                      `json:"self_service"`
	OrgContactURL       string                    `json:"org_contact_url"`
	Err                 error                     `json:"error,omitempty"`
	License             fleet.LicenseInfo         `json:"license"`
	GlobalConfig        fleet.DeviceGlobalConfig  `json:"global_config"`
	// GoogleConditionalAccessSignInRequired tells the Self-service web clip to ask the
	// Google status route for a sign-in URL.
	GoogleConditionalAccessSignInRequired bool `json:"google_conditional_access_sign_in_required"`
}

func (r getDeviceHostResponse) Error() error { return r.Err }

func getDeviceHostEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*getDeviceHostRequest)
	host, ok := hostctx.FromContext(ctx)
	if !ok {
		err := ctxerr.Wrap(ctx, fleet.NewAuthRequiredError("internal error: missing host from request context"))
		return getDeviceHostResponse{Err: err}, nil
	}

	// must still load the full host details, as it returns more information
	opts := fleet.HostDetailOptions{
		IncludeCVEScores:      false,
		IncludePolicies:       false,
		ExcludeSoftware:       req.ExcludeSoftware,
		ExcludeHiddenPolicies: !req.IncludeHiddenPolicies,
	}
	hostDetails, err := svc.GetHost(ctx, host.ID, opts)
	if err != nil {
		return getDeviceHostResponse{Err: err}, nil
	}

	resp, err := hostDetailResponseForHost(ctx, svc, hostDetails)
	if err != nil {
		return getDeviceHostResponse{Err: err}, nil
	}

	// Only the My device page can act on a BitLocker PIN, so these fields are added here.
	if host.FleetPlatform() == "windows" {
		canSetPIN, pinRequest, err := svc.BitLockerPINStateForDevice(ctx, host)
		if err != nil {
			return getDeviceHostResponse{Err: ctxerr.Wrap(ctx, err, "getting bitlocker pin state for device")}, nil
		}
		applyBitLockerPINDeviceFields(resp, canSetPIN, pinRequest)
	}

	// the org logo URL config is required by the frontend to render the page;
	// we need to be careful with what we return from AppConfig in the response
	// as this is a weakly authenticated endpoint (with the device auth token).
	ac, err := svc.AppConfigObfuscated(ctx)
	if err != nil {
		return getDeviceHostResponse{Err: err}, nil
	}

	license, err := svc.License(ctx)
	if err != nil {
		return getDeviceHostResponse{Err: err}, nil
	}

	// Scrub sensitive data from the host response for MDM-only Apple devices
	if authzCtx, ok := authz.FromContext(ctx); ok && authzCtx.AuthnMethod() == authz.AuthnDeviceURL {
		if fleet.IsAppleMDMOnlyPlatform(host.Platform) {
			resp.HardwareSerial = ""
			resp.UUID = ""
			resp.PrimaryMac = ""
			resp.GoogleDeviceID = nil
			resp.TeamName = nil
			resp.MDM.Profiles = nil
			resp.Labels = nil
			resp.Hostname = ""
			resp.ComputerName = ""
			resp.DisplayText = ""
			resp.DisplayName = ""
			resp.HostMDMAppleDeviceVitals = fleet.HostMDMAppleDeviceVitals{}
			resp.PublicIP = ""
			resp.Geolocation = nil

			// Scrub sensitive data from the license response
			scrubbedLicense := *license
			scrubbedLicense.Organization = ""
			scrubbedLicense.DeviceCount = 0
			scrubbedLicense.Expiration = time.Time{}
			license = &scrubbedLicense
		}
	}

	resp.DEPAssignedToFleet = ptr.Bool(false)
	if ac.MDM.EnabledAndConfigured {
		hdep, err := svc.GetHostDEPAssignment(ctx, host)
		if err != nil && !fleet.IsNotFound(err) {
			return getDeviceHostResponse{Err: err}, nil
		}
		resp.DEPAssignedToFleet = ptr.Bool(hdep.IsDEPAssignedToFleet())
	}

	softwareInventoryEnabled := ac.Features.EnableSoftwareInventory
	requireAllSoftware := ac.MDM.MacOSSetup.RequireAllSoftware
	requireAllSoftwareWindows := ac.MDM.MacOSSetup.RequireAllSoftwareWindows
	var conditionalAccessEnabled bool
	if resp.TeamID != nil {
		// load the team to get the device's team's software inventory config.
		tm, err := svc.GetTeam(ctx, *resp.TeamID)
		if errors.Is(err, fleet.ErrMissingLicense) {
			// Fleet Free does not support teams, so team-specific config
			// (software inventory, conditional access, etc.) falls back to
			// the global defaults set above.
			tm = nil
		} else if err != nil && !fleet.IsNotFound(err) {
			return getDeviceHostResponse{Err: err}, nil
		}
		if tm != nil {
			softwareInventoryEnabled = tm.Config.Features.EnableSoftwareInventory // TODO: We should look for opportunities to fix the confusing name of the `global_config` object in the API response. Also, how can we better clarify/document the expected order of precedence for team and global feature flags?
			requireAllSoftware = tm.Config.MDM.MacOSSetup.RequireAllSoftware
			requireAllSoftwareWindows = tm.Config.MDM.MacOSSetup.RequireAllSoftwareWindows
			conditionalAccessEnabled = ac.ConditionalAccess.OktaConfigured() && tm.Config.Integrations.ConditionalAccessEnabled.Valid && tm.Config.Integrations.ConditionalAccessEnabled.Value
		}
	}

	hasSelfService := false
	if softwareInventoryEnabled {
		hasSelfService, err = svc.HasSelfServiceSoftwareInstallers(ctx, host)
		if err != nil {
			return getDeviceHostResponse{Err: err}, nil
		}
	}

	googleSignInRequired, err := svc.GoogleConditionalAccessSignInRequired(ctx, host)
	if err != nil {
		return getDeviceHostResponse{Err: ctxerr.Wrap(ctx, err, "getting google conditional access sign-in state")}, nil
	}

	deviceGlobalConfig := fleet.DeviceGlobalConfig{
		MDM: fleet.DeviceGlobalMDMConfig{
			// TODO(mna): It currently only returns the Apple enabled and configured,
			// regardless of the platform of the device. See
			// https://github.com/fleetdm/fleet/pull/19304#discussion_r1618792410.
			EnabledAndConfigured:             ac.MDM.EnabledAndConfigured,
			RequireAllSoftware:               requireAllSoftware,
			RequireAllSoftwareWindows:        requireAllSoftwareWindows,
			OnlyAllowAppleBusinessEnrollment: ac.MDM.OnlyAllowAppleBusinessEnrollment,
		},
		Features: fleet.DeviceFeatures{
			EnableSoftwareInventory:       softwareInventoryEnabled,
			EnableConditionalAccess:       conditionalAccessEnabled,
			EnableConditionalAccessBypass: ac.ConditionalAccess != nil && ac.ConditionalAccess.BypassEnabled(),
		},
	}

	deviceHost := &deviceHostDetailResponse{HostDetailResponse: resp}
	if resp.Policies != nil {
		devicePolicies := fleet.HostPoliciesToDevicePolicies(*resp.Policies)
		deviceHost.Policies = &devicePolicies
		// defense-in-depth: the shadow field above already wins over the
		// embedded policies when marshaling, but clear the admin-facing
		// policies anyway so they cannot leak if the wrapped response is ever
		// marshaled directly.
		resp.Policies = nil
	}

	deviceResp := getDeviceHostResponse{
		Host:                deviceHost,
		OrgLogoURLDarkMode:  ac.OrgInfo.OrgLogoURLDarkMode,
		OrgLogoURLLightMode: ac.OrgInfo.OrgLogoURLLightMode,
		OrgContactURL:       ac.OrgInfo.ContactURL,
		License:             *license,
		GlobalConfig:        deviceGlobalConfig,
		SelfService:         hasSelfService,
	}
	deviceResp.GoogleConditionalAccessSignInRequired = googleSignInRequired
	return deviceResp, nil
}

func (svc *Service) GetHostDEPAssignment(ctx context.Context, host *fleet.Host) (*fleet.HostDEPAssignment, error) {
	alreadyAuthd := svc.authz.IsAuthenticatedWith(ctx, authz.AuthnDeviceToken) ||
		svc.authz.IsAuthenticatedWith(ctx, authz.AuthnDeviceURL)
	if !alreadyAuthd {
		if err := svc.authz.Authorize(ctx, host, fleet.ActionRead); err != nil {
			return nil, err
		}
	}
	return svc.ds.GetHostDEPAssignment(ctx, host.ID)
}

// AuthenticateDevice returns the host identified by the device authentication
// token, along with a boolean indicating if debug logging is enabled for that
// host.
func (svc *Service) AuthenticateDevice(ctx context.Context, authToken string) (*fleet.Host, bool, error) {
	const deviceAuthTokenTTL = time.Hour
	// skipauth: Authorization is currently for user endpoints only.
	svc.authz.SkipAuthorization(ctx)

	if authToken == "" {
		return nil, false, ctxerr.Wrap(ctx, fleet.NewAuthRequiredError("authentication error: missing device authentication token"))
	}

	host, err := svc.ds.LoadHostByDeviceAuthToken(ctx, authToken, deviceAuthTokenTTL)
	switch {
	case err == nil:
		// OK
	case fleet.IsNotFound(err):
		return nil, false, ctxerr.Wrap(ctx, fleet.NewAuthRequiredError("authentication error: invalid device authentication token"))
	default:
		return nil, false, ctxerr.Wrap(ctx, err, "authenticate device")
	}

	// iOS/iPadOS don't run Fleet Desktop, so they authenticate by UUID in the URL.
	if host.Platform == "ios" || host.Platform == "ipados" {
		return nil, false, ctxerr.Wrap(ctx, fleet.NewAuthRequiredError("authentication error: iOS and iPadOS devices must use URL authentication"))
	}

	return host, svc.debugEnabledForHost(ctx, host.ID), nil
}

// AuthenticateIDeviceByURL returns the host identified by the URL UUID.
// This is used for iOS/iPadOS devices (iDevices) accessing endpoints via a unique URL parameter.
// Returns an error if the UUID doesn't exist or if the host is not iOS/iPadOS.
func (svc *Service) AuthenticateIDeviceByURL(ctx context.Context, urlUUID string) (*fleet.Host, bool, error) {
	// skipauth: Authorization is currently for user endpoints only.
	svc.authz.SkipAuthorization(ctx)

	if urlUUID == "" {
		return nil, false, ctxerr.Wrap(ctx, fleet.NewAuthRequiredError("authentication error: missing host UUID"))
	}

	host, err := svc.ds.HostByUUID(ctx, urlUUID)
	switch {
	case err == nil:
		// OK
	case fleet.IsNotFound(err):
		return nil, false, ctxerr.Wrap(ctx, fleet.NewAuthRequiredError("authentication error: host not found"))
	default:
		return nil, false, ctxerr.Wrap(ctx, err, "lookup host by UUID")
	}

	// Verify host platform is iOS or iPadOS
	if host.Platform != "ios" && host.Platform != "ipados" {
		return nil, false, ctxerr.Wrap(ctx, fleet.NewAuthRequiredError("authentication error: URL authentication only supported for iOS and iPadOS devices"))
	}

	return host, svc.debugEnabledForHost(ctx, host.ID), nil
}

/////////////////////////////////////////////////////////////////////////////////
// Refetch Current Device's Host
/////////////////////////////////////////////////////////////////////////////////

type refetchDeviceHostRequest struct {
	Token string `url:"token"`
}

func (r *refetchDeviceHostRequest) deviceAuthToken() string {
	return r.Token
}

func refetchDeviceHostEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	host, ok := hostctx.FromContext(ctx)
	if !ok {
		err := ctxerr.Wrap(ctx, fleet.NewAuthRequiredError("internal error: missing host from request context"))
		return refetchHostResponse{Err: err}, nil
	}

	err := svc.RefetchHost(ctx, host.ID)
	if err != nil {
		return refetchHostResponse{Err: err}, nil
	}
	return refetchHostResponse{}, nil
}

////////////////////////////////////////////////////////////////////////////////
// List Current Device's Host Device Mappings
////////////////////////////////////////////////////////////////////////////////

type listDeviceHostDeviceMappingRequest struct {
	Token string `url:"token"`
}

func (r *listDeviceHostDeviceMappingRequest) deviceAuthToken() string {
	return r.Token
}

func listDeviceHostDeviceMappingEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	host, ok := hostctx.FromContext(ctx)
	if !ok {
		err := ctxerr.Wrap(ctx, fleet.NewAuthRequiredError("internal error: missing host from request context"))
		return listHostDeviceMappingResponse{Err: err}, nil
	}

	dms, err := svc.ListHostDeviceMapping(ctx, host.ID)
	if err != nil {
		return listHostDeviceMappingResponse{Err: err}, nil
	}
	return listHostDeviceMappingResponse{HostID: host.ID, DeviceMapping: dms}, nil
}

////////////////////////////////////////////////////////////////////////////////
// Get Current Device's Macadmins
////////////////////////////////////////////////////////////////////////////////

type getDeviceMacadminsDataRequest struct {
	Token string `url:"token"`
}

func (r *getDeviceMacadminsDataRequest) deviceAuthToken() string {
	return r.Token
}

func getDeviceMacadminsDataEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	host, ok := hostctx.FromContext(ctx)
	if !ok {
		err := ctxerr.Wrap(ctx, fleet.NewAuthRequiredError("internal error: missing host from request context"))
		return getMacadminsDataResponse{Err: err}, nil
	}

	data, err := svc.MacadminsData(ctx, host.ID)
	if err != nil {
		return getMacadminsDataResponse{Err: err}, nil
	}
	return getMacadminsDataResponse{Macadmins: data}, nil
}

////////////////////////////////////////////////////////////////////////////////
// List Current Device's Policies
////////////////////////////////////////////////////////////////////////////////

type listDevicePoliciesRequest struct {
	Token                 string `url:"token"`
	IncludeHiddenPolicies bool   `query:"include_hidden_policies,optional" premium:"true"`
}

func (r *listDevicePoliciesRequest) deviceAuthToken() string {
	return r.Token
}

type listDevicePoliciesResponse struct {
	Err      error                 `json:"error,omitempty"`
	Policies []*fleet.DevicePolicy `json:"policies"`
}

func (r listDevicePoliciesResponse) Error() error { return r.Err }

func listDevicePoliciesEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*listDevicePoliciesRequest)
	host, ok := hostctx.FromContext(ctx)
	if !ok {
		err := ctxerr.Wrap(ctx, fleet.NewAuthRequiredError("internal error: missing host from request context"))
		return listDevicePoliciesResponse{Err: err}, nil
	}

	data, err := svc.ListDevicePolicies(ctx, host, req.IncludeHiddenPolicies)
	if err != nil {
		return listDevicePoliciesResponse{Err: err}, nil
	}

	return listDevicePoliciesResponse{Policies: data}, nil
}

func (svc *Service) ListDevicePolicies(ctx context.Context, host *fleet.Host, includeHidden bool) ([]*fleet.DevicePolicy, error) {
	// this is a device-token-authenticated endpoint; the host is resolved by
	// the device authentication middleware.
	svc.authz.SkipAuthorization(ctx)

	hostPolicies, err := svc.ds.ListPoliciesForHost(ctx, host)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "list policies for host")
	}
	visible := make([]*fleet.HostPolicy, 0, len(hostPolicies))
	for _, p := range hostPolicies {
		if p == nil {
			continue
		}
		if !includeHidden && p.Hidden {
			continue
		}
		visible = append(visible, p)
	}
	return fleet.HostPoliciesToDevicePolicies(visible), nil
}

////////////////////////////////////////////////////////////////////////////////
// Bypass conditional access
////////////////////////////////////////////////////////////////////////////////

type bypassConditionalAccessRequest struct {
	Token string `url:"token"`
}

func (r *bypassConditionalAccessRequest) deviceAuthToken() string {
	return r.Token
}

type bypassConditionalAccessResponse struct {
	Err error `json:"error,omitempty"`
}

func (r bypassConditionalAccessResponse) Error() error { return r.Err }

func bypassConditionalAccessEndpoint(ctx context.Context, request any, svc fleet.Service) (fleet.Errorer, error) {
	host, ok := hostctx.FromContext(ctx)
	if !ok {
		err := ctxerr.Wrap(ctx, fleet.NewAuthRequiredError("internal error: missing host from request context"))
		return bypassConditionalAccessResponse{Err: err}, nil
	}

	if err := svc.BypassConditionalAccess(ctx, host); err != nil {
		return bypassConditionalAccessResponse{Err: err}, nil
	}

	return bypassConditionalAccessResponse{}, nil
}

func (svc *Service) BypassConditionalAccess(ctx context.Context, host *fleet.Host) error {
	// this is a device-token-authenticated endpoint; the host is resolved by
	// the device authentication middleware.
	svc.authz.SkipAuthorization(ctx)

	appConfig, err := svc.ds.AppConfig(ctx)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "getting app config")
	}
	if appConfig.ConditionalAccess != nil && !appConfig.ConditionalAccess.BypassEnabled() {
		return fleet.NewPermissionError("Conditional access bypass is disabled.")
	}

	hostPolicies, err := svc.ds.ListPoliciesForHost(ctx, host)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "list policies for host")
	}
	for _, p := range hostPolicies {
		if p != nil && p.ConditionalAccessEnabled && p.Critical && p.Response == "fail" {
			return &fleet.BadRequestError{
				Message: "Cannot bypass conditional access while a critical policy is failing.",
			}
		}
	}

	if err := svc.ds.ConditionalAccessBypassDevice(ctx, host.ID); err != nil {
		return ctxerr.Wrap(ctx, err, "recording conditional access bypass")
	}

	idpFullName, err := fleet.GetEndUserIdpFullName(ctx, svc.ds, host.ID)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "getting host end user name")
	}
	if idpFullName == "" {
		idpFullName = "An end user"
	}
	if err := svc.NewActivity(ctx, nil, fleet.ActivityTypeHostBypassedConditionalAccess{
		HostID:          host.ID,
		HostDisplayName: host.DisplayName(),
		IdPFullName:     idpFullName,
	}); err != nil {
		return ctxerr.Wrap(ctx, err, "creating activity for conditional access bypass")
	}
	return nil
}

////////////////////////////////////////////////////////////////////////////////
// Resend configuration profile
////////////////////////////////////////////////////////////////////////////////

type resendDeviceConfigurationProfileRequest struct {
	Token       string `url:"token"`
	ProfileUUID string `url:"profile_uuid"`
}

func (r *resendDeviceConfigurationProfileRequest) deviceAuthToken() string {
	return r.Token
}

type resendDeviceConfigurationProfileResponse struct {
	Err error `json:"error,omitempty"`
}

func (r resendDeviceConfigurationProfileResponse) Error() error { return r.Err }

func (r resendDeviceConfigurationProfileResponse) Status() int { return http.StatusAccepted }

func resendDeviceConfigurationProfileEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	host, ok := hostctx.FromContext(ctx)
	if !ok {
		err := ctxerr.Wrap(ctx, fleet.NewAuthRequiredError("internal error: missing host from request context"))
		return resendDeviceConfigurationProfileResponse{Err: err}, nil
	}

	req := request.(*resendDeviceConfigurationProfileRequest)
	err := svc.ResendDeviceHostMDMProfile(ctx, host, req.ProfileUUID)
	if err != nil {
		return resendDeviceConfigurationProfileResponse{
			Err: err,
		}, nil
	}

	return resendDeviceConfigurationProfileResponse{}, nil
}

////////////////////////////////////////////////////////////////////////////////
// Get software MDM command results
////////////////////////////////////////////////////////////////////////////////

type getDeviceMDMCommandResultsRequest struct {
	Token       string `url:"token"`
	CommandUUID string `url:"command_uuid"`
}

func (r *getDeviceMDMCommandResultsRequest) deviceAuthToken() string {
	return r.Token
}

func getDeviceMDMCommandResultsEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	_, ok := hostctx.FromContext(ctx)
	if !ok {
		err := ctxerr.Wrap(ctx, fleet.NewAuthRequiredError("internal error: missing host from request context"))
		return getMDMCommandResultsResponse{Err: err}, nil
	}

	req := request.(*getDeviceMDMCommandResultsRequest)
	results, err := svc.GetMDMCommandResults(ctx, req.CommandUUID, "")
	if err != nil {
		return getMDMCommandResultsResponse{
			Err: err,
		}, nil
	}

	return getMDMCommandResultsResponse{
		Results: results,
	}, nil
}

////////////////////////////////////////////////////////////////////////////////
// Transparency URL Redirect
////////////////////////////////////////////////////////////////////////////////

type transparencyURLRequest struct {
	Token string `url:"token"`
}

func (r *transparencyURLRequest) deviceAuthToken() string {
	return r.Token
}

type transparencyURLResponse struct {
	RedirectURL string `json:"-"` // used to control the redirect, see HijackRender method
	Err         error  `json:"error,omitempty"`
}

func (r transparencyURLResponse) HijackRender(ctx context.Context, w http.ResponseWriter) {
	w.Header().Set("Location", r.RedirectURL)
	w.WriteHeader(http.StatusTemporaryRedirect)
}

func (r transparencyURLResponse) Error() error { return r.Err }

func transparencyURL(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	transparencyURL, err := svc.GetTransparencyURL(ctx)

	return transparencyURLResponse{RedirectURL: transparencyURL, Err: err}, nil
}

func (svc *Service) GetTransparencyURL(ctx context.Context) (string, error) {
	config, err := svc.AppConfigObfuscated(ctx)
	if err != nil {
		return "", err
	}

	transparencyURL := fleet.DefaultTransparencyURL
	// See #27309; overridden if a custom transparency URL is set
	if svc.config.Partnerships.EnableSecureframe {
		transparencyURL = fleet.SecureframeTransparencyURL
	}

	if config.FleetDesktop.TransparencyURL != "" {
		transparencyURL = config.FleetDesktop.TransparencyURL
	}

	return transparencyURL, nil
}

// ///////////////////////////////////////////////////////////////////////////////
// Software title icons
// ///////////////////////////////////////////////////////////////////////////////
type getDeviceSoftwareIconRequest struct {
	Token           string `url:"token"`
	SoftwareTitleID uint   `url:"software_title_id"`
}

func (r *getDeviceSoftwareIconRequest) deviceAuthToken() string {
	return r.Token
}

type getDeviceSoftwareIconResponse struct {
	Err         error  `json:"error,omitempty"`
	ImageData   []byte `json:"-"`
	ContentType string `json:"-"`
	Filename    string `json:"-"`
	Size        int64  `json:"-"`
}

func (r getDeviceSoftwareIconResponse) Error() error { return r.Err }

type getDeviceSoftwareIconRedirectResponse struct {
	Err         error  `json:"error,omitempty"`
	RedirectURL string `json:"-"`
}

func (r getDeviceSoftwareIconRedirectResponse) Error() error { return r.Err }

func (r getDeviceSoftwareIconRedirectResponse) HijackRender(ctx context.Context, w http.ResponseWriter) {
	if r.Err != nil {
		return
	}

	w.Header().Set("Location", r.RedirectURL)
	w.WriteHeader(http.StatusFound)
}

func (r getDeviceSoftwareIconResponse) HijackRender(ctx context.Context, w http.ResponseWriter) {
	w.Header().Set("Content-Type", r.ContentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`inline; filename="%s"`, r.Filename))
	w.Header().Set("Content-Length", fmt.Sprintf("%d", r.Size))

	_, _ = w.Write(r.ImageData)
}

func getDeviceSoftwareIconEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	host, ok := hostctx.FromContext(ctx)
	if !ok {
		err := ctxerr.Wrap(ctx, fleet.NewAuthRequiredError("internal error: missing host from request context"))
		return getDeviceSoftwareIconResponse{Err: err}, nil
	}

	req := request.(*getDeviceSoftwareIconRequest)
	var teamID uint
	if host.TeamID != nil {
		teamID = *host.TeamID
	}
	iconData, size, filename, err := svc.GetDeviceSoftwareIconsTitleIcon(ctx, teamID, req.SoftwareTitleID)
	if err != nil {
		var vppErr *fleet.VPPIconAvailable
		if errors.As(err, &vppErr) {
			// 302 redirect to vpp app IconURL
			return getDeviceSoftwareIconRedirectResponse{RedirectURL: vppErr.IconURL}, nil
		}
		return getDeviceSoftwareIconResponse{Err: err}, nil
	}

	return getDeviceSoftwareIconResponse{
		ImageData:   iconData,
		ContentType: "image/png", // only type of icon we currently allow
		Filename:    filename,
		Size:        size,
	}, nil
}

func (svc *Service) GetDeviceSoftwareIconsTitleIcon(ctx context.Context, teamID uint, titleID uint) ([]byte, int64, string, error) {
	// skipauth: No authorization check needed due to implementation returning
	// only license error.
	svc.authz.SkipAuthorization(ctx)

	return nil, 0, "", fleet.ErrMissingLicense
}

////////////////////////////////////////////////////////////////////////////////
// Receive errors from the client
////////////////////////////////////////////////////////////////////////////////

type fleetdErrorRequest struct {
	Token string `url:"token"`
	fleet.FleetdError
}

func (f *fleetdErrorRequest) deviceAuthToken() string {
	return f.Token
}

// maxFleetdErrorInfoDepth bounds the nesting of a report's additional info. Stored errors are indented, so their size
// grows with depth as well as length. fleetd sends flat info.
const maxFleetdErrorInfoDepth = 20

// nestedDeeperThan returns whether v, a decoded JSON value, has more than maxDepth objects or arrays inside each other.
func nestedDeeperThan(v any, maxDepth int) bool {
	switch v := v.(type) {
	case map[string]any:
		if maxDepth == 0 {
			return true
		}
		for _, child := range v {
			if nestedDeeperThan(child, maxDepth-1) {
				return true
			}
		}
	case []any:
		if maxDepth == 0 {
			return true
		}
		for _, child := range v {
			if nestedDeeperThan(child, maxDepth-1) {
				return true
			}
		}
	}
	return false
}

// The body size limit is set where the endpoint is registered.
func (f *fleetdErrorRequest) DecodeBody(ctx context.Context, r io.Reader, u url.Values, c []*x509.Certificate) error {
	decoder := json.NewDecoder(r)

	for {
		if err := decoder.Decode(&f.FleetdError); err == io.EOF {
			break
		} else if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			return err // the endpointer turns it into a 413
		} else if err == io.ErrUnexpectedEOF {
			return &fleet.BadRequestError{Message: "payload exceeds maximum accepted size"}
		} else if err != nil {
			return &fleet.BadRequestError{Message: "invalid payload"}
		}
	}

	if nestedDeeperThan(f.ErrorAdditionalInfo, maxFleetdErrorInfoDepth) {
		return &fleet.BadRequestError{Message: "error_additional_info is nested too deeply"}
	}

	return nil
}

type fleetdErrorResponse struct{}

func (r fleetdErrorResponse) Error() error { return nil }

func fleetdError(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*fleetdErrorRequest)
	err := svc.LogFleetdError(ctx, req.FleetdError)
	if err != nil {
		return nil, err
	}
	return fleetdErrorResponse{}, nil
}

func (svc *Service) LogFleetdError(ctx context.Context, fleetdError fleet.FleetdError) error {
	// iOS/iPadOS devices don't have fleetd, so URL auth is not allowed here.
	if !svc.authz.IsAuthenticatedWith(ctx, authz.AuthnDeviceToken) {
		return ctxerr.Wrap(ctx, fleet.NewPermissionError("forbidden: only device-authenticated hosts can access this endpoint"))
	}

	err := ctxerr.WrapWithData(ctx, fleetdError, "receive fleetd error", fleetdError.ToMap())
	svc.logger.WarnContext(ctx, "fleetd error",
		"error", err,
		"source", fleetdError.ErrorSource,
		"source_version", fleetdError.ErrorSourceVersion,
		"additional_info", fleetdError.ErrorAdditionalInfo,
	)
	// Send to Redis/telemetry (if enabled)
	ctxerr.Handle(ctx, err)

	return nil
}

////////////////////////////////////////////////////////////////////////////////
// Get Current Device's MDM Apple Enrollment Profile
////////////////////////////////////////////////////////////////////////////////

type getDeviceMDMManualEnrollProfileRequest struct {
	Token string `url:"token"`
}

func (r *getDeviceMDMManualEnrollProfileRequest) deviceAuthToken() string {
	return r.Token
}

type getDeviceMDMManualEnrollProfileResponse struct {
	// EnrollURL field is used in HijackRender for the response.
	EnrollURL string `json:"enroll_url,omitempty"`

	Err error `json:"error,omitempty"`
}

func (r getDeviceMDMManualEnrollProfileResponse) Error() error { return r.Err }

func getDeviceMDMManualEnrollProfileEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	// this call ensures that the authentication was done, no need to actually
	// use the host
	if _, ok := hostctx.FromContext(ctx); !ok {
		err := ctxerr.Wrap(ctx, fleet.NewAuthRequiredError("internal error: missing host from request context"))
		return getDeviceMDMManualEnrollProfileResponse{Err: err}, nil
	}

	enrollURL, err := svc.GetDeviceMDMAppleEnrollmentProfile(ctx)
	if err != nil {
		return getDeviceMDMManualEnrollProfileResponse{Err: err}, nil
	}
	return getDeviceMDMManualEnrollProfileResponse{EnrollURL: enrollURL.String()}, nil
}

func (svc *Service) GetDeviceMDMAppleEnrollmentProfile(ctx context.Context) (*url.URL, error) {
	// must be device-authenticated, no additional authorization is required
	// iOS/iPadOS devices are enrolled via MDM profile or ABM, so URL auth is not allowed here.
	if !svc.authz.IsAuthenticatedWith(ctx, authz.AuthnDeviceToken) {
		return nil, ctxerr.Wrap(ctx, fleet.NewPermissionError("forbidden: only device-authenticated hosts can access this endpoint"))
	}

	cfg, err := svc.ds.AppConfig(ctx)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "fetching app config")
	}

	if cfg.MDM.OnlyAllowAppleBusinessEnrollment {
		return nil, &fleet.ABOnlyEnrollmentForbiddenError{}
	}

	host, ok := hostctx.FromContext(ctx)
	if !ok {
		return nil, ctxerr.Wrap(ctx, fleet.NewAuthRequiredError("internal error: missing host from request context"))
	}
	// this endpoint is only usable by macs
	if !fleet.IsMacOSPlatform(host.Platform) {
		return nil, ctxerr.Wrap(ctx, fleet.NewPermissionError("forbidden: manual enrollment is only available for macOS hosts"))
	}

	if svc.config.MDM.AppleOneTimeEnrollSecrets {
		// if one time is configured, block already enrolled macs from using this.
		nanoEnrollment, err := svc.ds.GetNanoMDMEnrollment(ctx, host.UUID)
		if err != nil && !fleet.IsNotFound(err) {
			return nil, ctxerr.Wrap(ctx, err, "getting host mdm")
		}

		if nanoEnrollment != nil && nanoEnrollment.Enabled {
			return nil, ctxerr.Wrap(ctx, fleet.NewPermissionError("forbidden: host is already MDM enrolled"))
		}
	}

	tmSecrets, err := svc.ds.GetEnrollSecrets(ctx, host.TeamID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, ctxerr.Wrap(ctx, err, "getting host team enroll secrets")
	}
	if len(tmSecrets) == 0 && host.TeamID != nil {
		tmSecrets, err = svc.ds.GetEnrollSecrets(ctx, nil)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, ctxerr.Wrap(ctx, err, "getting no team enroll secrets")
		}
	}
	if len(tmSecrets) == 0 {
		return nil, &fleet.BadRequestError{Message: "unable to find an enroll secret to generate enrollment profile"}
	}
	var enrollSecret fleet.EnrollSecret
	for _, s := range tmSecrets {
		if s.CreatedAt.After(enrollSecret.CreatedAt) {
			enrollSecret = *s
		}
	}
	url, err := url.Parse(cfg.MDMUrl())
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "parsing MDM URL from config")
	}
	url.Path = path.Join(url.Path, "enroll")
	q := url.Query()
	q.Set("enroll_secret", enrollSecret.Secret)
	url.RawQuery = q.Encode()

	return url, nil
}

////////////////////////////////////////////////////////////////////////////////
// Signal start of mdm migration on a device
////////////////////////////////////////////////////////////////////////////////

type deviceMigrateMDMRequest struct {
	Token string `url:"token"`
}

func (r *deviceMigrateMDMRequest) deviceAuthToken() string {
	return r.Token
}

type deviceMigrateMDMResponse struct {
	Err error `json:"error,omitempty"`
}

func (r deviceMigrateMDMResponse) Error() error { return r.Err }

func (r deviceMigrateMDMResponse) Status() int { return http.StatusNoContent }

func migrateMDMDeviceEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	host, ok := hostctx.FromContext(ctx)
	if !ok {
		err := ctxerr.Wrap(ctx, fleet.NewAuthRequiredError("internal error: missing host from request context"))
		return deviceMigrateMDMResponse{Err: err}, nil
	}

	if err := svc.TriggerMigrateMDMDevice(ctx, host); err != nil {
		return deviceMigrateMDMResponse{Err: err}, nil
	}
	return deviceMigrateMDMResponse{}, nil
}

func (svc *Service) TriggerMigrateMDMDevice(ctx context.Context, host *fleet.Host) error {
	// This is a device-token-authenticated endpoint; the host is resolved by
	// the device authentication middleware.
	svc.authz.SkipAuthorization(ctx)

	if host == nil {
		return &fleet.BadRequestError{Message: "Host is required for MDM migration."}
	}

	appConfig, err := svc.ds.AppConfig(ctx)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "get app config")
	}
	migrationCfg := appConfig.MDM.MacOSMigration
	if !migrationCfg.Enable || migrationCfg.WebhookURL == "" {
		return &fleet.BadRequestError{Message: "macOS MDM migration is not configured."}
	}

	mdmInfo, err := svc.ds.GetHostMDM(ctx, host.ID)
	if err != nil {
		if fleet.IsNotFound(err) {
			return &fleet.BadRequestError{Message: "Host is not eligible for MDM migration."}
		}
		return ctxerr.Wrap(ctx, err, "get host MDM info")
	}
	isConnectedToFleetMDM := mdmInfo != nil && mdmInfo.ConnectedToFleet

	manualEligible, err := fleet.IsEligibleForManualMigration(host, mdmInfo, isConnectedToFleetMDM)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "check manual migration eligibility")
	}
	if !fleet.IsEligibleForDEPMigration(host, mdmInfo, isConnectedToFleetMDM) && !manualEligible {
		return &fleet.BadRequestError{Message: "Host is not eligible for MDM migration."}
	}

	now := svc.clock.Now()
	// Avoid repeatedly calling the migration webhook when a migration was
	// recently triggered and critical queries are being refetched.
	if host.RefetchCriticalQueriesUntil != nil && host.RefetchCriticalQueriesUntil.After(now) {
		return nil
	}

	payload := fleet.MigrateMDMDeviceWebhookPayload{Timestamp: now}
	payload.Host.ID = host.ID
	payload.Host.UUID = host.UUID
	payload.Host.HardwareSerial = host.HardwareSerial
	if err := platform_http.PostJSONWithTimeout(ctx, migrationCfg.WebhookURL, payload, svc.logger); err != nil {
		return err
	}

	refetchUntil := now.Add(fleet.RefetchMDMUnenrollCriticalQueryDuration)
	if err := svc.ds.UpdateHostRefetchCriticalQueriesUntil(ctx, host.ID, &refetchUntil); err != nil {
		return ctxerr.Wrap(ctx, err, "update host refetch critical queries until")
	}
	host.RefetchCriticalQueriesUntil = &refetchUntil
	return nil
}

////////////////////////////////////////////////////////////////////////////////
// Trigger linux key escrow
////////////////////////////////////////////////////////////////////////////////

type triggerLinuxDiskEncryptionEscrowRequest struct {
	Token string `url:"token"`
}

func (r *triggerLinuxDiskEncryptionEscrowRequest) deviceAuthToken() string {
	return r.Token
}

type triggerLinuxDiskEncryptionEscrowResponse struct {
	Err error `json:"error,omitempty"`
}

func (r triggerLinuxDiskEncryptionEscrowResponse) Error() error { return r.Err }

func (r triggerLinuxDiskEncryptionEscrowResponse) Status() int { return http.StatusNoContent }

func triggerLinuxDiskEncryptionEscrowEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	host, ok := hostctx.FromContext(ctx)
	if !ok {
		err := ctxerr.Wrap(ctx, fleet.NewAuthRequiredError("internal error: missing host from request context"))
		return triggerLinuxDiskEncryptionEscrowResponse{Err: err}, nil
	}

	if err := svc.TriggerLinuxDiskEncryptionEscrow(ctx, host); err != nil {
		return triggerLinuxDiskEncryptionEscrowResponse{Err: err}, nil
	}
	return triggerLinuxDiskEncryptionEscrowResponse{}, nil
}

func (svc *Service) TriggerLinuxDiskEncryptionEscrow(ctx context.Context, host *fleet.Host) error {
	if host == nil {
		return ctxerr.New(ctx, "nil host")
	}

	state, err := svc.ds.GetHostEscrowState(ctx, host.ID)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "get host escrow state")
	}
	if state.Pending {
		return nil
	}
	if remaining := state.InFlightRemaining(fleet.LinuxEscrowInFlightWindow); remaining > 0 {
		return &fleet.LinuxEscrowInFlightError{RetryAfterSeconds: int(math.Ceil(remaining.Seconds()))}
	}

	// A host that already has an escrowed key does not need another prompt. Do not
	// report this as an agent-facing error: the desired state is already reached.
	if err := svc.ds.AssertHasNoEncryptionKeyStored(ctx, host.ID); err != nil {
		return ctxerr.Wrap(ctx, err, "assert no encryption key stored")
	}

	reportErr := func(err error) error {
		if reportErr := svc.ds.ReportEscrowError(ctx, host.ID, err.Error()); reportErr != nil {
			svc.logger.ErrorContext(ctx, "report linux escrow error", "host_id", host.ID, "err", reportErr)
		}
		return err
	}

	if !host.IsLUKSSupported() {
		return reportErr(ctxerr.New(ctx, "Fleet does not yet support creating LUKS disk encryption keys on this platform."))
	}

	if host.TeamID != nil {
		teamMDM, err := svc.ds.TeamMDMConfig(ctx, *host.TeamID)
		if err != nil {
			return ctxerr.Wrap(ctx, err, "get team mdm config")
		}
		if teamMDM == nil || !teamMDM.DiskEncryptionConfig().LinuxEscrowEnabled {
			return reportErr(ctxerr.New(ctx, "Disk encryption is not enabled for this host's fleet."))
		}
	} else {
		appConfig, err := svc.ds.AppConfig(ctx)
		if err != nil {
			return ctxerr.Wrap(ctx, err, "get app config")
		}
		if appConfig == nil || !appConfig.MDM.DiskEncryptionConfig().LinuxEscrowEnabled {
			return reportErr(ctxerr.New(ctx, "Disk encryption is not enabled for hosts not assigned to a fleet."))
		}
	}

	if host.DiskEncryptionEnabled == nil || !*host.DiskEncryptionEnabled {
		return reportErr(ctxerr.New(ctx, "Host's disk is not encrypted. Please encrypt your disk first."))
	}

	orbitInfo, err := svc.ds.GetHostOrbitInfo(ctx, host.ID)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "get host orbit info")
	}
	minVersion := fleet.MinOrbitLUKSVersion
	if host.Platform == "omarchy" {
		minVersion = fleet.MinOrbitOmarchyLUKSVersion
	}
	minSemver, err := fleet.VersionToSemverVersion(minVersion)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "parse minimum orbit version")
	}
	orbitSemver, versionErr := fleet.VersionToSemverVersion(orbitInfo.Version)
	if versionErr != nil || orbitSemver.LessThan(minSemver) {
		return reportErr(ctxerr.New(ctx, "Your version of fleetd does not support creating disk encryption keys on Linux. Please upgrade fleetd, then click Refetch, then try again."))
	}

	return svc.ds.QueueEscrow(ctx, host.ID)
}

////////////////////////////////////////////////////////////////////////////////
// Get Current Device's Software
////////////////////////////////////////////////////////////////////////////////

type getDeviceSoftwareRequest struct {
	Token string `url:"token"`
	fleet.HostSoftwareTitleListOptions
}

func (r *getDeviceSoftwareRequest) deviceAuthToken() string {
	return r.Token
}

type getDeviceSoftwareResponse struct {
	Software []*fleet.HostSoftwareWithInstaller `json:"software"`
	Count    int                                `json:"count"`
	Meta     *fleet.PaginationMetadata          `json:"meta,omitempty"`
	Err      error                              `json:"error,omitempty"`
}

func (r getDeviceSoftwareResponse) Error() error { return r.Err }

func getDeviceSoftwareEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	host, ok := hostctx.FromContext(ctx)
	if !ok {
		err := ctxerr.Wrap(ctx, fleet.NewAuthRequiredError("internal error: missing host from request context"))
		return getDeviceSoftwareResponse{Err: err}, nil
	}

	req := request.(*getDeviceSoftwareRequest)
	res, meta, err := svc.ListHostSoftware(ctx, host.ID, req.HostSoftwareTitleListOptions)
	for _, s := range res {
		// mutate HostSoftwareWithInstaller records for my device page
		s.ForMyDevicePage(req.Token)
	}

	if err != nil {
		return getDeviceSoftwareResponse{Err: err}, nil
	}
	if res == nil {
		res = []*fleet.HostSoftwareWithInstaller{}
	}
	return getDeviceSoftwareResponse{Software: res, Meta: meta, Count: int(meta.TotalResults)}, nil //nolint:gosec // dismiss G115
}

////////////////////////////////////////////////////////////////////////////////
// List Current Device's Certificates
////////////////////////////////////////////////////////////////////////////////

type listDeviceCertificatesRequest struct {
	Token string `url:"token"`
	fleet.ListOptions
}

func (r *listDeviceCertificatesRequest) ValidateRequest() error {
	if r.ListOptions.OrderKey != "" && !listHostCertificatesSortCols[r.ListOptions.OrderKey] {
		return badRequest("invalid order key")
	}
	return nil
}

func (r *listDeviceCertificatesRequest) deviceAuthToken() string {
	return r.Token
}

type listDeviceCertificatesResponse struct {
	Certificates []*fleet.HostCertificatePayload `json:"certificates"`
	Meta         *fleet.PaginationMetadata       `json:"meta,omitempty"`
	Count        uint                            `json:"count"`
	Err          error                           `json:"error,omitempty"`
}

func (r listDeviceCertificatesResponse) Error() error { return r.Err }

func listDeviceCertificatesEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	host, ok := hostctx.FromContext(ctx)
	if !ok {
		err := ctxerr.Wrap(ctx, fleet.NewAuthRequiredError("internal error: missing host from request context"))
		return listDevicePoliciesResponse{Err: err}, nil
	}

	req := request.(*listDeviceCertificatesRequest)
	res, meta, err := svc.ListHostCertificates(ctx, host.ID, req.ListOptions)
	if err != nil {
		return listDeviceCertificatesResponse{Err: err}, nil
	}
	if res == nil {
		res = []*fleet.HostCertificatePayload{}
	}
	return listDeviceCertificatesResponse{Certificates: res, Meta: meta, Count: meta.TotalResults}, nil
}

/////////////////////////////////////////////////////////////////////////////////
// Get "Setup experience" status.
/////////////////////////////////////////////////////////////////////////////////

type getDeviceSetupExperienceStatusRequest struct {
	Token string `url:"token"`
}

func (r *getDeviceSetupExperienceStatusRequest) deviceAuthToken() string {
	return r.Token
}

type getDeviceSetupExperienceStatusResponse struct {
	Results *fleet.DeviceSetupExperienceStatusPayload `json:"setup_experience_results,omitempty"`
	Err     error                                     `json:"error,omitempty"`
}

func (r getDeviceSetupExperienceStatusResponse) Error() error { return r.Err }

func getDeviceSetupExperienceStatusEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req, ok := request.(*getDeviceSetupExperienceStatusRequest)
	if !ok {
		return nil, fmt.Errorf("internal error: invalid request type: %T", request)
	}
	results, err := svc.GetDeviceSetupExperienceStatus(ctx)
	if err != nil {
		return &getDeviceSetupExperienceStatusResponse{Err: err}, nil
	}

	// only software can have custom icons, so no need to iterate over Scripts
	for _, r := range results.Software {
		// mutate SetupExperienceStatusResult records for my device page
		// (same approach used for HostSoftwareWithInstaller)
		r.ForMyDevicePage(req.Token)
	}

	return &getDeviceSetupExperienceStatusResponse{Results: results}, nil
}

func (svc *Service) GetDeviceSetupExperienceStatus(ctx context.Context) (*fleet.DeviceSetupExperienceStatusPayload, error) {
	// this is a device-authenticated endpoint
	svc.authz.SkipAuthorization(ctx)
	host, ok := hostctx.FromContext(ctx)
	if !ok {
		return nil, fleet.NewAuthRequiredError("internal error: missing host from request context")
	}
	hostUUID, err := fleet.HostUUIDForSetupExperience(host)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "get host UUID for setup experience status")
	}
	statuses, err := svc.ds.ListSetupExperienceResultsByHostUUID(ctx, hostUUID, ptr.ValOrZero(host.TeamID))
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "list setup experience results")
	}
	payload := &fleet.DeviceSetupExperienceStatusPayload{
		Software: []*fleet.SetupExperienceStatusResult{},
		Scripts:  []*fleet.SetupExperienceStatusResult{},
	}
	for _, status := range statuses {
		if status.IsForScript() {
			payload.Scripts = append(payload.Scripts, status)
			continue
		}
		if status.IsForSoftware() {
			payload.Software = append(payload.Software, status)
		}
	}
	if host.Platform == "windows" {
		zt, err := svc.ds.GetWindowsZeroTouchHost(ctx, host.ID)
		if err != nil && !fleet.IsNotFound(err) {
			return nil, ctxerr.Wrap(ctx, err, "get Windows zero-touch status")
		}
		if zt != nil {
			payload.ZeroTouchStatus = zt.Status
		}
	}
	if _, err := svc.SetupExperienceNextStep(ctx, host); err != nil {
		return nil, ctxerr.Wrap(ctx, err, "advance setup experience")
	}
	return payload, nil
}

type deviceSendAPNSPingRequest struct {
	Token string `url:"token"`
}

func (r *deviceSendAPNSPingRequest) deviceAuthToken() string {
	return r.Token
}

func deviceSendAPNSPing(ctx context.Context, request any, svc fleet.Service) (fleet.Errorer, error) {
	host, ok := hostctx.FromContext(ctx)
	if !ok {
		err := ctxerr.Wrap(ctx, fleet.NewAuthRequiredError("internal error: missing host from request context"))
		return sendAPNSPingResponse{Err: err}, nil
	}

	err := svc.DeviceSendAPNSPing(ctx, host)
	if err != nil {
		return sendAPNSPingResponse{Err: err}, nil
	}

	return sendAPNSPingResponse{Err: nil}, nil
}

type deviceInstallSelfServiceConfigurationProfileRequest struct {
	Token       string `url:"token"`
	ProfileUUID string `url:"profile_uuid"`
}

func (r *deviceInstallSelfServiceConfigurationProfileRequest) deviceAuthToken() string {
	return r.Token
}

func deviceInstallSelfServiceConfigurationProfileEndpoint(ctx context.Context, request any, svc fleet.Service) (fleet.Errorer, error) {
	host, ok := hostctx.FromContext(ctx)
	if !ok {
		err := ctxerr.Wrap(ctx, fleet.NewAuthRequiredError("internal error: missing host from request context"))
		return installSelfServiceConfigurationProfileResponse{Err: err}, nil
	}

	req := request.(*deviceInstallSelfServiceConfigurationProfileRequest)

	err := svc.DeviceInstallSelfServiceConfigurationProfile(ctx, host, req.ProfileUUID)
	if err != nil {
		return installSelfServiceConfigurationProfileResponse{Err: err}, nil
	}

	return installSelfServiceConfigurationProfileResponse{Err: nil}, nil
}

type deviceUninstallSelfServiceConfigurationProfileRequest struct {
	Token       string `url:"token"`
	ProfileUUID string `url:"profile_uuid"`
}

func (r *deviceUninstallSelfServiceConfigurationProfileRequest) deviceAuthToken() string {
	return r.Token
}

func deviceUninstallSelfServiceConfigurationProfileEndpoint(ctx context.Context, request any, svc fleet.Service) (fleet.Errorer, error) {
	host, ok := hostctx.FromContext(ctx)
	if !ok {
		err := ctxerr.Wrap(ctx, fleet.NewAuthRequiredError("internal error: missing host from request context"))
		return uninstallSelfServiceConfigurationProfileResponse{Err: err}, nil
	}

	req := request.(*deviceUninstallSelfServiceConfigurationProfileRequest)

	err := svc.DeviceUninstallSelfServiceConfigurationProfile(ctx, host, req.ProfileUUID)
	if err != nil {
		return uninstallSelfServiceConfigurationProfileResponse{Err: err}, nil
	}

	return uninstallSelfServiceConfigurationProfileResponse{Err: nil}, nil
}
