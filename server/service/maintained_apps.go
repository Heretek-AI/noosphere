package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"reflect"
	"strings"
	"time"

	"github.com/Heretek-AI/noosphere/pkg/file"
	"github.com/Heretek-AI/noosphere/pkg/fleethttp"
	"github.com/Heretek-AI/noosphere/server/contexts/ctxerr"
	"github.com/Heretek-AI/noosphere/server/dev_mode"
	"github.com/Heretek-AI/noosphere/server/fleet"
	maintained_apps "github.com/Heretek-AI/noosphere/server/mdm/maintainedapps"
	"github.com/Heretek-AI/noosphere/server/platform/endpointer"
)

type addFleetMaintainedAppRequest struct {
	TeamID            *uint    `json:"fleet_id"`
	AppID             uint     `json:"fleet_maintained_app_id"`
	InstallScript     string   `json:"install_script"`
	PreInstallQuery   string   `json:"pre_install_query"` //nolint:apiparamcheck
	PostInstallScript string   `json:"post_install_script"`
	SelfService       bool     `json:"self_service"`
	UninstallScript   string   `json:"uninstall_script"`
	LabelsIncludeAny  []string `json:"labels_include_any"`
	LabelsExcludeAny  []string `json:"labels_exclude_any"`
	LabelsIncludeAll  []string `json:"labels_include_all"`
	AutomaticInstall  bool     `json:"automatic_install"`
	Categories        []string `json:"categories"`
}

// DecodeRequest implements the RequestDecoder interface to support base64-encoded
// script fields. This allows bypassing WAF rules that may block requests containing
// shell/PowerShell script patterns. When the X-Fleet-Scripts-Encoded header is set
// to "base64", the script fields are decoded from base64.
func (addFleetMaintainedAppRequest) DecodeRequest(ctx context.Context, r *http.Request) (any, error) {
	var req addFleetMaintainedAppRequest

	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, &fleet.BadRequestError{Message: "failed to read request body", InternalErr: err}
	}
	if !endpointer.SkipsRemovedNamesScan(r.URL.Path) {
		if err := endpointer.RejectRemovedJSONKeys(body, reflect.TypeFor[addFleetMaintainedAppRequest]()); err != nil {
			return nil, err
		}
	}
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, &fleet.BadRequestError{
			Message:     "failed to decode request body",
			InternalErr: err,
		}
	}

	// Check if scripts are base64 encoded
	if isScriptsEncoded(r) {
		var err error
		if req.InstallScript, err = decodeBase64Script(req.InstallScript); err != nil {
			return nil, fleet.NewInvalidArgumentError("install_script", "invalid base64 encoding")
		}
		if req.UninstallScript, err = decodeBase64Script(req.UninstallScript); err != nil {
			return nil, fleet.NewInvalidArgumentError("uninstall_script", "invalid base64 encoding")
		}
		if req.PostInstallScript, err = decodeBase64Script(req.PostInstallScript); err != nil {
			return nil, fleet.NewInvalidArgumentError("post_install_script", "invalid base64 encoding")
		}
		if req.PreInstallQuery, err = decodeBase64Script(req.PreInstallQuery); err != nil {
			return nil, fleet.NewInvalidArgumentError("pre_install_query", "invalid base64 encoding")
		}
	}

	return &req, nil
}

type addFleetMaintainedAppResponse struct {
	SoftwareTitleID uint  `json:"software_title_id,omitempty"`
	Err             error `json:"error,omitempty"`
}

func (r addFleetMaintainedAppResponse) Error() error { return r.Err }

func maintainedAppInstallTimeout() time.Duration {
	timeout := maintained_apps.InstallerTimeout
	if raw := dev_mode.Env("FLEET_DEV_MAINTAINED_APPS_INSTALLER_TIMEOUT"); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d > 0 {
			timeout = d
		}
	}
	return timeout
}

func addFleetMaintainedAppEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*addFleetMaintainedAppRequest)
	ctx, cancel := context.WithTimeout(ctx, maintainedAppInstallTimeout())
	defer cancel()
	titleId, err := svc.AddFleetMaintainedApp(
		ctx,
		req.TeamID,
		req.AppID,
		req.InstallScript,
		req.PreInstallQuery,
		req.PostInstallScript,
		req.UninstallScript,
		req.SelfService,
		req.AutomaticInstall,
		req.LabelsIncludeAny,
		req.LabelsExcludeAny,
		req.LabelsIncludeAll,
	)
	if err != nil {
		var netErr net.Error
		switch {
		case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()):
			err = fleet.NewGatewayTimeoutError(fleet.AddMaintainedAppTimeoutErrMsg, err)
		case errors.Is(err, context.Canceled):
			err = fleet.NewGatewayTimeoutError(fleet.AddMaintainedAppCanceledErrMsg, err)
		}
		return &addFleetMaintainedAppResponse{Err: err}, nil
	}
	return &addFleetMaintainedAppResponse{SoftwareTitleID: titleId}, nil
}

func (svc *Service) AddFleetMaintainedApp(
	ctx context.Context,
	teamID *uint,
	appID uint,
	installScript, preInstallQuery, postInstallScript, uninstallScript string,
	selfService, automaticInstall bool,
	labelsIncludeAny, labelsExcludeAny, labelsIncludeAll []string,
) (uint, error) {
	if err := svc.authz.Authorize(ctx, &fleet.SoftwareInstaller{TeamID: teamID}, fleet.ActionWrite); err != nil {
		return 0, err
	}
	if err := svc.ensureTeamExists(ctx, teamID); err != nil {
		return 0, err
	}
	lookupTeamID := teamID
	if lookupTeamID == nil {
		lookupTeamID = new(uint)
	}
	app, err := svc.ds.GetMaintainedAppByID(ctx, appID, lookupTeamID)
	if err != nil {
		return 0, err
	}
	app, err = maintained_apps.Hydrate(ctx, app, "", teamID, nil)
	if err != nil {
		return 0, err
	}
	client := fleethttp.NewClient(fleethttp.WithTimeout(maintainedAppInstallTimeout()))
	tfr, filename, err := maintained_apps.DownloadInstaller(ctx, app.InstallerURL, client)
	if err != nil {
		return 0, err
	}
	defer tfr.Close()
	if app.SHA256 != "" && app.SHA256 != "no_check" {
		sha, err := file.SHA256FromTempFileReader(tfr)
		if err != nil {
			return 0, ctxerr.Wrap(ctx, err, "hashing maintained app installer")
		}
		if sha != app.SHA256 {
			return 0, ctxerr.New(ctx, "mismatch in maintained app SHA256 hash")
		}
	}
	if filename == "" {
		filename = app.Name
	}
	script := installScript
	if script == "" {
		script = app.InstallScript
	}
	uninstall := uninstallScript
	if uninstall == "" {
		uninstall = app.UninstallScript
	}
	preInstall := preInstallQuery
	if preInstall == "" {
		preInstall = app.AutomaticInstallQuery
	}
	fmaID := app.ID
	title := app.Name
	if app.Platform == "windows" && app.UniqueIdentifier != "" {
		title = app.UniqueIdentifier
	}
	bundleIdentifier, err := maintained_apps.InstallerBundleIdentifier(ctx, svc.ds, app, teamID, nil)
	if err != nil {
		return 0, ctxerr.Wrap(ctx, err, "resolve maintained app bundle identifier")
	}
	payload := &fleet.UploadSoftwareInstallerPayload{
		TeamID:                teamID,
		TitleID:               app.TitleID,
		Title:                 title,
		Version:               app.Version,
		Source:                app.Source(),
		Platform:              app.Platform,
		Extension:             installerExtension(app.InstallerURL, filename),
		BundleIdentifier:      bundleIdentifier,
		InstallScript:         script,
		UninstallScript:       uninstall,
		PreInstallQuery:       preInstall,
		PostInstallScript:     postInstallScript,
		InstallerFile:         tfr,
		Filename:              filename,
		SelfService:           selfService,
		AutomaticInstall:      automaticInstall,
		AutomaticInstallQuery: app.AutomaticInstallQuery,
		LabelsIncludeAny:      labelsIncludeAny,
		LabelsExcludeAny:      labelsExcludeAny,
		LabelsIncludeAll:      labelsIncludeAll,
		Categories:            app.Categories,
		UpgradeCode:           app.UpgradeCode,
		PatchQuery:            app.PatchQuery,
		AppOpenQuery:          app.AppOpenQuery,
		FleetMaintainedAppID:  &fmaID,
		FMAName:               app.Name,
	}
	installer, err := svc.installerFromUploadPayload(ctx, payload)
	if err != nil {
		return 0, err
	}
	if installer.TitleID == nil {
		return 0, ctxerr.New(ctx, "created installer has no software title ID")
	}
	return *installer.TitleID, nil
}

type listFleetMaintainedAppsRequest struct {
	fleet.ListOptions
	TeamID *uint `query:"fleet_id,optional"`
	// Platform optionally filters to apps available on the given platform
	// ("darwin" or "windows").
	Platform string `query:"platform,optional"`
	// AvailableOnly, when true, returns only apps not yet added to the team
	// (the "Hide added apps" filter).
	AvailableOnly bool `query:"available,optional"`
}

type listFleetMaintainedAppsResponse struct {
	FleetMaintainedApps []fleet.MaintainedApp     `json:"fleet_maintained_apps"`
	Count               int                       `json:"count"`
	Meta                *fleet.PaginationMetadata `json:"meta"`
	Err                 error                     `json:"error,omitempty"`
}

func (r listFleetMaintainedAppsResponse) Error() error { return r.Err }

func listFleetMaintainedAppsEndpoint(ctx context.Context, request any, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*listFleetMaintainedAppsRequest)

	opts := fleet.MaintainedAppListOptions{
		ListOptions:   req.ListOptions,
		Platform:      req.Platform,
		AvailableOnly: req.AvailableOnly,
	}

	apps, meta, err := svc.ListFleetMaintainedApps(ctx, req.TeamID, opts)
	if err != nil {
		return listFleetMaintainedAppsResponse{Err: err}, nil
	}

	listResp := listFleetMaintainedAppsResponse{
		FleetMaintainedApps: apps,
		Meta:                meta,
	}
	if meta != nil {
		listResp.Count = int(meta.TotalResults) //nolint:gosec // dismiss G115
	}

	return listResp, nil
}

func (svc *Service) ListFleetMaintainedApps(ctx context.Context, teamID *uint, opts fleet.MaintainedAppListOptions) ([]fleet.MaintainedApp, *fleet.PaginationMetadata, error) {
	if err := svc.authz.Authorize(ctx, &fleet.MaintainedApp{}, fleet.ActionRead); err != nil {
		return nil, nil, err
	}
	if teamID != nil && *teamID != 0 {
		exists, err := svc.ds.TeamExists(ctx, *teamID)
		if err != nil {
			return nil, nil, err
		}
		if !exists {
			return nil, nil, fleet.NewInvalidArgumentError("fleet_id", fmt.Sprintf("fleet %d does not exist", *teamID)).WithStatus(http.StatusNotFound)
		}
	}
	apps, meta, err := svc.ds.ListAvailableFleetMaintainedApps(ctx, teamID, opts)
	if err != nil {
		return nil, nil, err
	}
	return apps, meta, nil
}

type getFleetMaintainedAppRequest struct {
	AppID  uint  `url:"app_id"`
	TeamID *uint `query:"fleet_id,optional"`
}

type getFleetMaintainedAppResponse struct {
	FleetMaintainedApp *fleet.MaintainedApp `json:"fleet_maintained_app"`
	Err                error                `json:"error,omitempty"`
}

func (r getFleetMaintainedAppResponse) Error() error { return r.Err }

func getFleetMaintainedApp(ctx context.Context, request any, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*getFleetMaintainedAppRequest)

	app, err := svc.GetFleetMaintainedApp(ctx, req.AppID, req.TeamID)
	if err != nil {
		return getFleetMaintainedAppResponse{Err: err}, nil
	}

	return getFleetMaintainedAppResponse{FleetMaintainedApp: app}, nil
}

func (svc *Service) GetFleetMaintainedApp(ctx context.Context, appID uint, teamID *uint) (*fleet.MaintainedApp, error) {
	if err := svc.authz.Authorize(ctx, &fleet.MaintainedApp{}, fleet.ActionRead); err != nil {
		return nil, err
	}
	if teamID != nil && *teamID != 0 {
		exists, err := svc.ds.TeamExists(ctx, *teamID)
		if err != nil {
			return nil, err
		}
		if !exists {
			return nil, fleet.NewInvalidArgumentError("fleet_id", fmt.Sprintf("fleet %d does not exist", *teamID)).WithStatus(http.StatusNotFound)
		}
	}
	app, err := svc.ds.GetMaintainedAppByID(ctx, appID, teamID)
	if err != nil {
		return nil, err
	}
	hydrated, err := maintained_apps.Hydrate(ctx, app, "", teamID, nil)
	if err != nil {
		return nil, err
	}
	return hydrated, nil
}

func installerExtension(installerURL, filename string) string {
	for _, candidate := range []string{filename, installerURL} {
		if candidate == "" {
			continue
		}
		parsed := candidate
		if u, err := url.Parse(candidate); err == nil {
			parsed = u.Path
		}
		if ext := strings.TrimPrefix(strings.ToLower(path.Ext(parsed)), "."); ext != "" {
			return ext
		}
	}
	return ""
}
