package service

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/crewjam/saml"

	shared_mdm "github.com/Heretek-AI/noosphere/pkg/mdm"
	"github.com/Heretek-AI/noosphere/server"
	"github.com/Heretek-AI/noosphere/server/contexts/ctxerr"
	hostctx "github.com/Heretek-AI/noosphere/server/contexts/host"
	"github.com/Heretek-AI/noosphere/server/contexts/logging"
	"github.com/Heretek-AI/noosphere/server/fleet"
	apple_mdm "github.com/Heretek-AI/noosphere/server/mdm/apple"
	mdmcrypto "github.com/Heretek-AI/noosphere/server/mdm/crypto"
	"github.com/Heretek-AI/noosphere/server/sso"
)

const (
	mdmSSOCallbackAPIPath = "/api/v1/fleet/mdm/sso/callback"

	deviceSSOSessionKeyPrefix = "device_sso_session:"
	deviceSSOCodeKeyPrefix    = "device_sso_code:"
	deviceSSOCodeTTL          = 5 * time.Minute

	accountDrivenLoginResultURL = "apple-remotemanagement-user-login://authentication-results?access-token="
)

// splitMDMSSOInitiator parses an initiator value. Account-driven enrollment
// carries the optional ABM enrollment token after a colon.
func splitMDMSSOInitiator(raw string) (kind, token string) {
	if raw == "" {
		return fleet.SSOInitiatorAppleMDMSSO, ""
	}
	if prefix := fleet.SSOInitiatorAccountDrivenEnroll + ":"; strings.HasPrefix(raw, prefix) {
		return fleet.SSOInitiatorAccountDrivenEnroll, strings.TrimPrefix(raw, prefix)
	}
	return raw, ""
}

func validMDMSSOInitiator(kind string) bool {
	switch kind {
	case fleet.SSOInitiatorOTAEnroll,
		fleet.SSOInitiatorOrbitSetupExperience,
		fleet.SSOInitiatorAccountDrivenEnroll,
		fleet.SSOInitiatorAppleMDMSSO,
		fleet.SSOInitiatorFleetDesktop:
		return true
	default:
		return false
	}
}

// mdmSSOBaseURL returns the origin the browser is on when it starts the SSO
// flow. Fleet Desktop and the /enroll page live on the main server URL, while
// MDM enrollment pages live on the configured MDM URL.
func mdmSSOBaseURL(appCfg *fleet.AppConfig, kind string) string {
	switch kind {
	case fleet.SSOInitiatorFleetDesktop, fleet.SSOInitiatorOTAEnroll:
		return appCfg.ServerSettings.ServerURL
	default:
		return appCfg.MDMUrl()
	}
}

func (svc *Service) mdmSSOProviderFromConfig(
	ctx context.Context,
	appCfg *fleet.AppConfig,
	kind string,
) (*saml.ServiceProvider, *url.URL, string, []string, error) {
	settings := appCfg.MDM.EndUserAuthentication.SSOProviderSettings
	if settings.IsEmpty() {
		return nil, nil, "", nil, errors.New("organization not configured to use sso")
	}

	baseURL, err := url.Parse(mdmSSOBaseURL(appCfg, kind))
	if err != nil {
		return nil, nil, "", nil, ctxerr.Wrap(ctx, err, "parse MDM SSO base URL")
	}
	if baseURL.Hostname() == "" {
		return nil, nil, "", nil, errors.New("MDM SSO base URL has no host")
	}
	acsURL := sso.CallbackURL(baseURL, svc.config.Server.URLPrefix, mdmSSOCallbackAPIPath)

	entityID := settings.EntityID
	if entityID == "" {
		entityID = baseURL.Hostname()
	}
	provider, err := sso.SAMLProviderFromConfiguredMetadata(ctx, entityID, acsURL.String(), &settings)
	if err != nil {
		return nil, nil, "", nil, err
	}
	expectedAudiences := []string{entityID, baseURL.String(), acsURL.String()}
	return provider, acsURL, entityID, expectedAudiences, nil
}

type mdmSSOInitiationParams struct {
	initiator         string
	originalURL       string
	hostUUID          string
	signInToken       string
	deviceInfo        *fleet.MDMAppleMachineInfo
	nativeCallback    bool
	allowFleetDesktop bool
}

func (svc *Service) initiateMDMSSO(
	ctx context.Context,
	p mdmSSOInitiationParams,
) (sessionID string, sessionDurationSeconds int, idpURL string, err error) {
	// skipauth: SSO initiation is unauthenticated; the device-token path
	// authenticates the host before calling this helper.
	svc.authz.SkipAuthorization(ctx)

	appCfg, err := svc.ds.AppConfig(ctx)
	if err != nil {
		return "", 0, "", ctxerr.Wrap(ctx, err, "get app config for MDM SSO")
	}

	kind, _ := splitMDMSSOInitiator(p.initiator)
	if !validMDMSSOInitiator(kind) || (kind == fleet.SSOInitiatorFleetDesktop && !p.allowFleetDesktop) {
		return "", 0, "", &fleet.BadRequestError{Message: "invalid initiator"}
	}

	requestData := sso.SSORequestData{
		Initiator:      p.initiator,
		HostUUID:       p.hostUUID,
		NativeCallback: p.nativeCallback,
	}
	if p.deviceInfo != nil {
		requestData.DeviceSerial = p.deviceInfo.Serial
		requestData.DeviceUDID = p.deviceInfo.UDID
	}

	zeroTouch := false
	if kind == fleet.SSOInitiatorOrbitSetupExperience {
		if p.hostUUID == "" {
			return "", 0, "", fleet.NewAuthRequiredError("missing host uuid for setup experience SSO")
		}

		zt, ztErr := svc.ds.GetWindowsZeroTouchHostByHostUUID(ctx, p.hostUUID)
		switch {
		case ztErr == nil:
			if !zt.Held() || !zt.SignInTokenMatches(p.signInToken) {
				return "", 0, "", fleet.NewAuthRequiredError("invalid windows zero-touch sign-in token")
			}
			zeroTouch = true
			requestData.WindowsZeroTouchSignInToken = p.signInToken
		case fleet.IsNotFound(ztErr):
			pending, promptErr := shared_mdm.HasEndUserAuthPrompt(ctx, svc.keyValueStore, p.hostUUID, svc.clock.Now())
			if promptErr != nil {
				return "", 0, "", promptErr
			}
			if !pending {
				return "", 0, "", fleet.NewAuthRequiredError("end user authentication was not requested for this host")
			}
		default:
			return "", 0, "", ctxerr.Wrap(ctx, ztErr, "get windows zero-touch host")
		}
	}

	settings := appCfg.MDM.EndUserAuthentication.SSOProviderSettings
	if settings.IsEmpty() {
		if zeroTouch {
			return "", 0, "", &fleet.SSOSignInStartError{
				Reason:  fleet.WindowsZeroTouchIdPNotConfigured,
				Message: fleet.WindowsZeroTouchNoIdPMessage,
				Status:  http.StatusConflict,
			}
		}
		return "", 0, "", &fleet.SSOSignInStartError{
			Reason:  fleet.WindowsZeroTouchIdPNotConfigured,
			Message: "organization not configured to use sso",
		}
	}

	provider, _, _, _, err := svc.mdmSSOProviderFromConfig(ctx, appCfg, kind)
	if err != nil {
		return "", 0, "", &fleet.SSOSignInStartError{
			Reason:      fleet.WindowsZeroTouchIdPUnavailable,
			Message:     "failed to get and parse IdP metadata",
			InternalErr: err,
		}
	}

	originalURL := p.originalURL
	if originalURL == "" {
		switch kind {
		case fleet.SSOInitiatorOTAEnroll:
			originalURL = "/enroll"
		default:
			originalURL = apple_mdm.FleetUISSOCallbackPath
		}
	}

	handshakeDuration := svc.config.Auth.SsoSessionValidityPeriod
	if handshakeDuration <= 0 {
		handshakeDuration = 5 * time.Minute
	}

	relayState := fleet.SSORelayStateNone
	if kind == fleet.SSOInitiatorFleetDesktop && !p.nativeCallback {
		relayState = fleet.SSORelayState(fleet.SSOInitiatorFleetDesktop)
	}

	if svc.ssoSessionStore == nil {
		return "", 0, "", errors.New("SSO session store not configured")
	}

	sessionID, idpURL, err = sso.CreateAuthorizationRequest(
		ctx,
		provider,
		svc.ssoSessionStore,
		originalURL,
		uint(handshakeDuration.Seconds()),
		relayState,
		requestData,
	)
	if err != nil {
		return "", 0, "", &fleet.SSOSignInStartError{
			Reason:      fleet.WindowsZeroTouchIdPUnavailable,
			Message:     "failed to get and parse IdP metadata",
			InternalErr: err,
		}
	}

	return sessionID, int(handshakeDuration.Seconds()), idpURL, nil
}

////////////////////////////////////////////////////////////////////////////////
// MDM SSO
////////////////////////////////////////////////////////////////////////////////

func (svc *Service) InitiateMDMSSO(
	ctx context.Context,
	initiator, customOriginalURL string,
	hostUUID, signInToken string,
	deviceInfo *fleet.MDMAppleMachineInfo,
) (sessionID string, sessionDurationSeconds int, idpURL string, err error) {
	return svc.initiateMDMSSO(ctx, mdmSSOInitiationParams{
		initiator:   initiator,
		originalURL: customOriginalURL,
		hostUUID:    hostUUID,
		signInToken: signInToken,
		deviceInfo:  deviceInfo,
	})
}

func (svc *Service) verifyMDMSSOSAMLResponse(
	ctx context.Context,
	appCfg *fleet.AppConfig,
	session *sso.Session,
	samlResponse []byte,
) (fleet.Auth, error) {
	kind, _ := splitMDMSSOInitiator(session.RequestData.Initiator)
	if !validMDMSSOInitiator(kind) {
		return nil, errors.New("invalid MDM SSO initiator")
	}

	settings := appCfg.MDM.EndUserAuthentication.SSOProviderSettings
	if settings.IsEmpty() {
		return nil, errors.New("organization not configured to use sso")
	}

	baseURL, err := url.Parse(mdmSSOBaseURL(appCfg, kind))
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "parse MDM SSO base URL")
	}
	if baseURL.Hostname() == "" {
		return nil, errors.New("MDM SSO base URL has no host")
	}
	acsURL := sso.CallbackURL(baseURL, svc.config.Server.URLPrefix, mdmSSOCallbackAPIPath)

	entityID := settings.EntityID
	if entityID == "" {
		entityID = baseURL.Hostname()
	}
	expectedAudiences := []string{entityID, baseURL.String(), acsURL.String()}

	provider, requestID, _, _, err := sso.SAMLProviderFromSession(
		ctx, session, acsURL, entityID, expectedAudiences,
	)
	if err != nil {
		return nil, err
	}
	return sso.ParseAndVerifySAMLResponse(provider, samlResponse, requestID, acsURL)
}

func (svc *Service) consumeVerifiedMDMSSOSession(sessionID string, auth fleet.Auth) error {
	if _, err := svc.ssoSessionStore.Fullfill(sessionID); err != nil {
		return err
	}
	return svc.ssoSessionStore.ConsumeAssertion(auth.AssertionID(), auth.AssertionNotOnOrAfter())
}

func mdmIdPUsername(email string) string {
	if i := strings.IndexByte(email, '@'); i > 0 {
		return email[:i]
	}
	return email
}

func (svc *Service) upsertMDMIdPAccount(ctx context.Context, auth fleet.Auth) (*fleet.MDMIdPAccount, error) {
	email := strings.TrimSpace(auth.UserID())
	if email == "" {
		return nil, errors.New("SAML response has no user id")
	}
	username := mdmIdPUsername(email)
	fullname := auth.UserDisplayName()

	existing, err := svc.ds.GetMDMIdPAccountByEmail(ctx, email)
	switch {
	case err == nil && existing != nil:
		if existing.Username == username && existing.Fullname == fullname {
			return existing, nil
		}
		updated := &fleet.MDMIdPAccount{
			UUID:     existing.UUID,
			Username: username,
			Fullname: fullname,
			Email:    email,
		}
		if err := svc.ds.InsertMDMIdPAccount(ctx, updated); err != nil {
			return nil, ctxerr.Wrap(ctx, err, "update MDM IdP account")
		}
		return updated, nil
	case err != nil && !fleet.IsNotFound(err):
		return nil, ctxerr.Wrap(ctx, err, "get MDM IdP account by email")
	}

	account := &fleet.MDMIdPAccount{
		Username: username,
		Fullname: fullname,
		Email:    email,
	}
	if err := svc.ds.InsertMDMIdPAccount(ctx, account); err != nil {
		return nil, ctxerr.Wrap(ctx, err, "insert MDM IdP account")
	}
	account, err = svc.ds.GetMDMIdPAccountByEmail(ctx, email)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "get inserted MDM IdP account")
	}
	return account, nil
}

func appendSSOQuery(rawURL string, values map[string]string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	q := u.Query()
	for k, v := range values {
		q.Set(k, v)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func deviceSSOErrorRedirect(deviceURL, reason string) string {
	u, err := url.Parse(deviceURL)
	if err != nil || u.Path == "" {
		return apple_mdm.FleetUIDeviceSSOError
	}
	q := u.Query()
	q.Set("sso_error", reason)
	u.RawQuery = q.Encode()
	return u.String()
}

func nativeSSOErrorRedirect(reason string) string {
	return apple_mdm.FleetDesktopSSOCallbackURL + "?" + url.Values{"error": {reason}}.Encode()
}

func nativeSSOCodeRedirect(code string) string {
	return apple_mdm.FleetDesktopSSOCallbackURL + "?" + url.Values{"code": {code}}.Encode()
}

func (svc *Service) completeSetupExperienceMDMSSO(
	ctx context.Context,
	session *sso.Session,
	account *fleet.MDMIdPAccount,
) error {
	hostUUID := session.RequestData.HostUUID
	if hostUUID == "" {
		return errors.New("missing host uuid for setup experience SSO")
	}

	if token := session.RequestData.WindowsZeroTouchSignInToken; token != "" {
		host, err := svc.ds.HostByUUID(ctx, hostUUID)
		if err != nil {
			return ctxerr.Wrap(ctx, err, "get windows zero-touch host")
		}
		signedIn, previousAcctUUID, err := svc.ds.SignInWindowsZeroTouchHost(ctx, host.ID, token, account.UUID)
		if err != nil {
			return ctxerr.Wrap(ctx, err, "sign in windows zero-touch host")
		}
		if !signedIn {
			return errors.New("windows zero-touch sign-in token is no longer valid")
		}
		shared_mdm.LogHostIdPAccountLinkChange(
			ctx, svc.ds, svc.NewActivity, svc.logger, hostUUID, previousAcctUUID, account.UUID,
		)
		return nil
	}

	replaceExisting, err := shared_mdm.HasEndUserAuthPrompt(
		ctx, svc.keyValueStore, hostUUID, svc.clock.Now(),
	)
	if err != nil {
		return err
	}
	previousAcctUUID, err := svc.ds.AssociateHostMDMIdPAccountFromSSO(
		ctx, hostUUID, account.UUID, replaceExisting,
	)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "associate host MDM IdP account from SSO")
	}

	switch {
	case previousAcctUUID == account.UUID:
		return nil
	case previousAcctUUID != "" && !replaceExisting:
		existingEmail := shared_mdm.IdPAccountEmailForActivity(
			ctx, svc.ds, svc.logger, previousAcctUUID,
		)
		if err := svc.NewActivity(ctx, nil, fleet.ActivityTypeRefusedHostIdPAccountChange{
			HostUUID:         hostUUID,
			IdPEmail:         account.Email,
			ExistingIdPEmail: existingEmail,
		}); err != nil {
			logging.WithErr(ctx, err)
		}
		return nil
	default:
		shared_mdm.LogHostIdPAccountLinkChange(
			ctx, svc.ds, svc.NewActivity, svc.logger, hostUUID, previousAcctUUID, account.UUID,
		)
		return nil
	}
}

func (svc *Service) createDeviceSSOSession(ctx context.Context, hostID uint, idpAccountUUID string) (string, error) {
	if svc.keyValueStore == nil {
		return "", errors.New("key-value store not configured")
	}
	sessionID, err := server.GenerateRandomURLSafeText(32)
	if err != nil {
		return "", ctxerr.Wrap(ctx, err, "generate device SSO session id")
	}
	duration := svc.config.Session.Duration
	if duration <= 0 {
		duration = 24 * time.Hour
	}
	session := fleet.DeviceSSOSession{
		HostID:         hostID,
		IdPAccountUUID: idpAccountUUID,
		ExpiresAt:      svc.clock.Now().Add(duration),
	}
	data, err := json.Marshal(session)
	if err != nil {
		return "", ctxerr.Wrap(ctx, err, "marshal device SSO session")
	}
	if err := svc.keyValueStore.Set(ctx, deviceSSOSessionKeyPrefix+sessionID, string(data), duration); err != nil {
		return "", ctxerr.Wrap(ctx, err, "store device SSO session")
	}
	return sessionID, nil
}

func (svc *Service) createDeviceSSOCode(ctx context.Context, hostID uint, idpAccountUUID string) (string, error) {
	if svc.keyValueStore == nil {
		return "", errors.New("key-value store not configured")
	}
	code, err := server.GenerateRandomURLSafeText(32)
	if err != nil {
		return "", ctxerr.Wrap(ctx, err, "generate device SSO code")
	}
	record := fleet.DeviceSSOSession{
		HostID:         hostID,
		IdPAccountUUID: idpAccountUUID,
		ExpiresAt:      svc.clock.Now().Add(deviceSSOCodeTTL),
	}
	data, err := json.Marshal(record)
	if err != nil {
		return "", ctxerr.Wrap(ctx, err, "marshal device SSO code")
	}
	if err := svc.keyValueStore.Set(ctx, deviceSSOCodeKeyPrefix+code, string(data), deviceSSOCodeTTL); err != nil {
		return "", ctxerr.Wrap(ctx, err, "store device SSO code")
	}
	return code, nil
}

func (svc *Service) consumeDeviceSSOCode(ctx context.Context, code string, hostID uint) (*fleet.DeviceSSOSession, error) {
	if code == "" || svc.keyValueStore == nil {
		return nil, &fleet.BadRequestError{Message: "invalid or expired device SSO code"}
	}
	key := deviceSSOCodeKeyPrefix + code
	raw, err := svc.keyValueStore.Get(ctx, key)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "get device SSO code")
	}
	if raw == nil {
		return nil, &fleet.BadRequestError{Message: "invalid or expired device SSO code"}
	}
	var record fleet.DeviceSSOSession
	if err := json.Unmarshal([]byte(*raw), &record); err != nil {
		return nil, &fleet.BadRequestError{Message: "invalid or expired device SSO code"}
	}
	if record.HostID != hostID || !svc.clock.Now().Before(record.ExpiresAt) {
		return nil, &fleet.BadRequestError{Message: "invalid or expired device SSO code"}
	}
	// Mark the one-time code as used. Overwriting works with any KeyValueStore,
	// and the short TTL clears the key afterwards.
	if err := svc.keyValueStore.Set(ctx, key, "{}", time.Second); err != nil {
		return nil, ctxerr.Wrap(ctx, err, "consume device SSO code")
	}
	return &record, nil
}

func (svc *Service) MDMSSOCallback(
	ctx context.Context,
	sessionID string,
	samlResponse []byte,
) (redirectURL, byodCookieValue, deviceSSOSessionID string, deviceSSOSessionDurationSeconds int) {
	// skipauth: The SAML callback is unauthenticated.
	svc.authz.SkipAuthorization(ctx)

	appCfg, err := svc.ds.AppConfig(ctx)
	if err != nil {
		logging.WithErr(ctx, err)
		return apple_mdm.FleetUISSOCallbackError, "", "", 0
	}
	if sessionID == "" || svc.ssoSessionStore == nil {
		return apple_mdm.FleetUISSOCallbackSessionExpired, "", "", 0
	}

	session, err := svc.ssoSessionStore.Get(sessionID)
	if err != nil {
		if errors.Is(err, sso.ErrSessionNotFound) {
			return apple_mdm.FleetUISSOCallbackSessionExpired, "", "", 0
		}
		logging.WithErr(ctx, err)
		return apple_mdm.FleetUISSOCallbackError, "", "", 0
	}

	kind, token := splitMDMSSOInitiator(session.RequestData.Initiator)
	if !validMDMSSOInitiator(kind) || session.RequestData.NativeCallback {
		return apple_mdm.FleetUISSOCallbackError, "", "", 0
	}

	if kind == fleet.SSOInitiatorFleetDesktop && !appCfg.FleetDesktop.SSOEnabled {
		return deviceSSOErrorRedirect(session.OriginalURL, "sso_disabled"), "", "", 0
	}

	auth, err := svc.verifyMDMSSOSAMLResponse(ctx, appCfg, session, samlResponse)
	if err != nil {
		logging.WithErr(ctx, err)
		return apple_mdm.FleetUISSOCallbackError, "", "", 0
	}
	if err := svc.consumeVerifiedMDMSSOSession(sessionID, auth); err != nil {
		if errors.Is(err, sso.ErrSessionNotFound) {
			return apple_mdm.FleetUISSOCallbackSessionExpired, "", "", 0
		}
		logging.WithErr(ctx, err)
		return apple_mdm.FleetUISSOCallbackError, "", "", 0
	}

	switch kind {
	case fleet.SSOInitiatorFleetDesktop:
		host, err := svc.ds.HostByUUID(ctx, session.RequestData.HostUUID)
		if err != nil {
			if !fleet.IsNotFound(err) {
				logging.WithErr(ctx, err)
			}
			return deviceSSOErrorRedirect(session.OriginalURL, "server_error"), "", "", 0
		}
		account, err := svc.upsertMDMIdPAccount(ctx, auth)
		if err != nil {
			logging.WithErr(ctx, err)
			return deviceSSOErrorRedirect(session.OriginalURL, "server_error"), "", "", 0
		}
		newSessionID, err := svc.createDeviceSSOSession(ctx, host.ID, account.UUID)
		if err != nil {
			logging.WithErr(ctx, err)
			return deviceSSOErrorRedirect(session.OriginalURL, "server_error"), "", "", 0
		}
		duration := svc.config.Session.Duration
		return session.OriginalURL, "", newSessionID, int(duration.Seconds())

	case fleet.SSOInitiatorOTAEnroll:
		account, err := svc.upsertMDMIdPAccount(ctx, auth)
		if err != nil {
			logging.WithErr(ctx, err)
			return apple_mdm.FleetUISSOCallbackError, "", "", 0
		}
		byodSession, err := shared_mdm.CreateBYODIdPSession(ctx, svc.keyValueStore, svc.clock, account.UUID)
		if err != nil {
			logging.WithErr(ctx, err)
			return apple_mdm.FleetUISSOCallbackError, "", "", 0
		}
		redirect := appendSSOQuery(session.OriginalURL, map[string]string{
			"initiator": fleet.SSOInitiatorOTAEnroll,
		})
		return redirect, byodSession, "", 0

	case fleet.SSOInitiatorOrbitSetupExperience:
		account, err := svc.upsertMDMIdPAccount(ctx, auth)
		if err != nil {
			logging.WithErr(ctx, err)
			return apple_mdm.FleetUISSOCallbackError, "", "", 0
		}
		if err := svc.completeSetupExperienceMDMSSO(ctx, session, account); err != nil {
			logging.WithErr(ctx, err)
			return apple_mdm.FleetUISSOCallbackError, "", "", 0
		}
		originalURL := session.OriginalURL
		if originalURL == "" {
			originalURL = apple_mdm.FleetUISSOCallbackPath
		}
		redirect := appendSSOQuery(originalURL, map[string]string{
			"initiator": fleet.SSOInitiatorOrbitSetupExperience,
		})
		return redirect, "", "", 0

	case fleet.SSOInitiatorAccountDrivenEnroll:
		account, err := svc.upsertMDMIdPAccount(ctx, auth)
		if err != nil {
			logging.WithErr(ctx, err)
			return apple_mdm.FleetUISSOCallbackError, "", "", 0
		}
		var abmTokenID *uint
		if token != "" {
			abmToken, err := svc.ds.GetABMTokenByUniqueToken(ctx, token)
			if err != nil {
				logging.WithErr(ctx, err)
				return apple_mdm.FleetUISSOCallbackError, "", "", 0
			}
			abmTokenID = &abmToken.ID
		}
		challenge, err := svc.ds.InsertADUEEnrollmentChallenge(
			ctx, abmTokenID, account.UUID, fleet.ADUEEnrollmentChallengeExpiration,
		)
		if err != nil {
			logging.WithErr(ctx, err)
			return apple_mdm.FleetUISSOCallbackError, "", "", 0
		}
		return accountDrivenLoginResultURL + challenge, "", "", 0

	case fleet.SSOInitiatorAppleMDMSSO:
		account, err := svc.upsertMDMIdPAccount(ctx, auth)
		if err != nil {
			logging.WithErr(ctx, err)
			return apple_mdm.FleetUISSOCallbackError, "", "", 0
		}
		serial, udid := session.RequestData.DeviceSerial, session.RequestData.DeviceUDID
		if serial == "" || udid == "" {
			logging.WithErr(ctx, errors.New("missing device info for MDM SSO callback"))
			return apple_mdm.FleetUISSOCallbackError, "", "", 0
		}
		challenge, err := svc.ds.InsertMDMAppleDEPEnrollmentChallenge(
			ctx, account.UUID, serial, udid, fleet.MDMAppleDEPEnrollmentChallengeExpiration,
		)
		if err != nil {
			logging.WithErr(ctx, err)
			return apple_mdm.FleetUISSOCallbackError, "", "", 0
		}

		u := url.URL{Path: apple_mdm.FleetUISSOCallbackPath}
		q := u.Query()
		q.Set("profile_token", challenge)
		eula, eulaErr := svc.ds.MDMGetEULAMetadata(ctx, fleet.MDMEULAPlatformDarwin)
		switch {
		case eulaErr == nil && eula != nil && eula.Token != "":
			q.Set("eula_token", eula.Token)
		case eulaErr != nil && !fleet.IsNotFound(eulaErr):
			logging.WithErr(ctx, eulaErr)
		}
		u.RawQuery = q.Encode()
		return u.String(), "", "", 0
	}

	return apple_mdm.FleetUISSOCallbackError, "", "", 0
}

////////////////////////////////////////////////////////////////////////////////
// Fleet Desktop device SSO
////////////////////////////////////////////////////////////////////////////////

func (svc *Service) InitiateDeviceSSO(
	ctx context.Context,
	deviceURL string,
	nativeCallback bool,
) (*fleet.DeviceSSOInitiation, error) {
	// skipauth: Device-token authenticated endpoint; the host is in context.
	svc.authz.SkipAuthorization(ctx)

	host, ok := hostctx.FromContext(ctx)
	if !ok || host == nil {
		return nil, fleet.NewAuthRequiredError("missing host for device SSO")
	}
	appCfg, err := svc.ds.AppConfig(ctx)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "get app config for device SSO")
	}
	if !appCfg.FleetDesktop.SSOEnabled {
		return nil, &fleet.BadRequestError{Message: "Fleet Desktop single sign-on is not enabled"}
	}

	baseURL, err := url.Parse(appCfg.ServerSettings.ServerURL)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "parse server URL for device SSO")
	}
	if baseURL.Hostname() == "" {
		return nil, errors.New("server URL for device SSO has no host")
	}
	originalURL := sso.URLWithPrefix(baseURL, svc.config.Server.URLPrefix, deviceURL).String()

	sessionID, durationSeconds, idpURL, err := svc.initiateMDMSSO(ctx, mdmSSOInitiationParams{
		initiator:         fleet.SSOInitiatorFleetDesktop,
		originalURL:       originalURL,
		hostUUID:          host.UUID,
		nativeCallback:    nativeCallback,
		allowFleetDesktop: true,
	})
	if err != nil {
		return nil, err
	}
	if nativeCallback {
		// The native app receives the handshake session in RelayState, not a cookie.
		sessionID = ""
	}
	return &fleet.DeviceSSOInitiation{
		IdPURL:          idpURL,
		SessionID:       sessionID,
		SessionDuration: time.Duration(durationSeconds) * time.Second,
	}, nil
}

func (svc *Service) DeviceSSONativeCallback(
	ctx context.Context,
	sessionID string,
	samlResponse []byte,
) string {
	// skipauth: The SAML callback is unauthenticated.
	svc.authz.SkipAuthorization(ctx)

	appCfg, err := svc.ds.AppConfig(ctx)
	if err != nil {
		logging.WithErr(ctx, err)
		return nativeSSOErrorRedirect("error")
	}
	if sessionID == "" || svc.ssoSessionStore == nil {
		return nativeSSOErrorRedirect("session_expired")
	}

	session, err := svc.ssoSessionStore.Get(sessionID)
	if err != nil {
		if errors.Is(err, sso.ErrSessionNotFound) {
			return nativeSSOErrorRedirect("session_expired")
		}
		logging.WithErr(ctx, err)
		return nativeSSOErrorRedirect("error")
	}
	kind, _ := splitMDMSSOInitiator(session.RequestData.Initiator)
	if kind != fleet.SSOInitiatorFleetDesktop || !session.RequestData.NativeCallback {
		return nativeSSOErrorRedirect("error")
	}
	if !appCfg.FleetDesktop.SSOEnabled {
		return nativeSSOErrorRedirect("sso_disabled")
	}

	host, err := svc.ds.HostByUUID(ctx, session.RequestData.HostUUID)
	if err != nil {
		if !fleet.IsNotFound(err) {
			logging.WithErr(ctx, err)
		}
		return nativeSSOErrorRedirect("server_error")
	}

	auth, err := svc.verifyMDMSSOSAMLResponse(ctx, appCfg, session, samlResponse)
	if err != nil {
		// Leave the handshake session intact so the user can retry.
		logging.WithErr(ctx, err)
		return nativeSSOErrorRedirect("error")
	}
	if err := svc.consumeVerifiedMDMSSOSession(sessionID, auth); err != nil {
		if errors.Is(err, sso.ErrSessionNotFound) {
			return nativeSSOErrorRedirect("session_expired")
		}
		logging.WithErr(ctx, err)
		return nativeSSOErrorRedirect("error")
	}

	account, err := svc.upsertMDMIdPAccount(ctx, auth)
	if err != nil {
		logging.WithErr(ctx, err)
		return nativeSSOErrorRedirect("server_error")
	}
	code, err := svc.createDeviceSSOCode(ctx, host.ID, account.UUID)
	if err != nil {
		logging.WithErr(ctx, err)
		return nativeSSOErrorRedirect("server_error")
	}
	return nativeSSOCodeRedirect(code)
}

func (svc *Service) ExchangeDeviceSSOCode(
	ctx context.Context,
	code string,
) (string, time.Duration, error) {
	// skipauth: Device-token authenticated endpoint; the host is in context.
	svc.authz.SkipAuthorization(ctx)

	host, ok := hostctx.FromContext(ctx)
	if !ok || host == nil {
		return "", 0, fleet.NewAuthRequiredError("missing host for device SSO code exchange")
	}
	record, err := svc.consumeDeviceSSOCode(ctx, code, host.ID)
	if err != nil {
		return "", 0, err
	}
	sessionID, err := svc.createDeviceSSOSession(ctx, host.ID, record.IdPAccountUUID)
	if err != nil {
		return "", 0, err
	}
	duration := svc.config.Session.Duration
	if duration <= 0 {
		duration = 24 * time.Hour
	}
	return sessionID, duration, nil
}

func (svc *Service) RequireDeviceSSOSession(ctx context.Context, host *fleet.Host, sessionID string) error {
	// skipauth: Called after device-token authentication on device endpoints.
	svc.authz.SkipAuthorization(ctx)

	if host == nil {
		return fleet.NewDeviceSSORequiredError("no host")
	}
	appCfg, err := svc.ds.AppConfig(ctx)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "get app config for device SSO gate")
	}
	if !appCfg.FleetDesktop.SSOEnabled {
		return nil
	}
	// Hosts still in Setup Experience authenticate inside Setup Assistant, so
	// the device page must remain reachable there.
	awaitingConfiguration, err := svc.ds.GetHostAwaitingConfiguration(ctx, host.UUID)
	if err == nil && awaitingConfiguration {
		return nil
	}
	if err != nil && !fleet.IsNotFound(err) {
		return ctxerr.Wrap(ctx, err, "check host awaiting configuration for device SSO gate")
	}
	if sessionID == "" || svc.keyValueStore == nil {
		return fleet.NewDeviceSSORequiredError("no device SSO session")
	}
	raw, err := svc.keyValueStore.Get(ctx, deviceSSOSessionKeyPrefix+sessionID)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "get device SSO session")
	}
	if raw == nil {
		return fleet.NewDeviceSSORequiredError("no device SSO session")
	}
	var session fleet.DeviceSSOSession
	if err := json.Unmarshal([]byte(*raw), &session); err != nil {
		return fleet.NewDeviceSSORequiredError("invalid device SSO session")
	}
	if session.HostID != host.ID || !svc.clock.Now().Before(session.ExpiresAt) {
		return fleet.NewDeviceSSORequiredError("invalid device SSO session")
	}
	return nil
}

////////////////////////////////////////////////////////////////////////////////
// Account-driven enrollment
////////////////////////////////////////////////////////////////////////////////

func (svc *Service) GetMDMAccountDrivenEnrollmentSSOURL(ctx context.Context, enrollmentToken string) (string, error) {
	// skipauth: Called by Apple's device enrollment web view before auth.
	svc.authz.SkipAuthorization(ctx)

	appCfg, err := svc.ds.AppConfig(ctx)
	if err != nil {
		return "", ctxerr.Wrap(ctx, err, "get app config for account-driven enrollment SSO")
	}
	if appCfg.MDM.OnlyAllowAppleBusinessEnrollment {
		return "", &fleet.ABOnlyEnrollmentForbiddenError{}
	}
	baseURL, err := url.Parse(appCfg.MDMUrl())
	if err != nil {
		return "", ctxerr.Wrap(ctx, err, "parse MDM URL for account-driven enrollment SSO")
	}
	if baseURL.Hostname() == "" {
		return "", errors.New("MDM URL for account-driven enrollment SSO has no host")
	}
	ssoURL := sso.URLWithPrefix(baseURL, svc.config.Server.URLPrefix, "/mdm/apple/account_driven_enroll/sso")
	if enrollmentToken != "" {
		ssoURL = ssoURL.JoinPath(enrollmentToken)
	}
	return ssoURL.String(), nil
}

func (svc *Service) GetMDMAppleAccountEnrollmentProfile(ctx context.Context, enrollRef string) (profile []byte, err error) {
	// skipauth: Authenticated by the one-time ADUE bearer challenge.
	svc.authz.SkipAuthorization(ctx)

	if enrollRef == "" {
		return nil, &fleet.BadRequestError{Message: "missing enrollment reference"}
	}
	appCfg, err := svc.ds.AppConfig(ctx)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "get app config for account-driven enrollment")
	}
	if appCfg.MDM.OnlyAllowAppleBusinessEnrollment {
		return nil, &fleet.ABOnlyEnrollmentForbiddenError{}
	}
	challenge, err := svc.ds.ConsumeADUEEnrollmentChallenge(ctx, enrollRef)
	if err != nil {
		return nil, err
	}
	account, err := svc.ds.GetMDMIdPAccountByUUID(ctx, challenge.IdPAccountUUID)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "get IdP account for account-driven enrollment")
	}
	topic, err := apple_mdm.MDMPushCertTopic(ctx, svc.ds)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "get Apple MDM push topic")
	}

	idpAccountUUID := challenge.IdPAccountUUID
	scepChallenge, err := svc.ds.NewAppleSCEPChallenge(ctx, fleet.AppleSCEPChallengeInfo{
		Purpose:        fleet.AppleMDMCertPurposeADUE,
		IDPAccountUUID: &idpAccountUUID,
	}, fleet.AppleSCEPEnrollmentChallengeTTL)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "create ADUE SCEP challenge")
	}

	enrollProfile, err := apple_mdm.GenerateAccountDrivenEnrollmentProfileMobileconfig(
		appCfg.OrgInfo.OrgName,
		appCfg.MDMUrl(),
		scepChallenge,
		topic,
		account.Email,
		true,
	)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "generate account-driven enrollment profile")
	}
	signed, err := mdmcrypto.Sign(ctx, enrollProfile, svc.ds)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "sign account-driven enrollment profile")
	}
	return signed, nil
}
