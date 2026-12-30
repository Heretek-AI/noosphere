package service

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"strings"

	"github.com/Heretek-AI/noosphere/server/authz"
	"github.com/Heretek-AI/noosphere/server/contexts/ctxerr"
	"github.com/Heretek-AI/noosphere/server/contexts/viewer"
	"github.com/Heretek-AI/noosphere/server/fleet"
	"github.com/Heretek-AI/noosphere/server/mdm/msstore"
	"github.com/Heretek-AI/noosphere/server/platform/endpointer"
	platform_http "github.com/Heretek-AI/noosphere/server/platform/http"
	"github.com/Heretek-AI/noosphere/server/ptr"
)

//////////////////////////////////////////////////////////////////////////////
// Get App Store apps
//////////////////////////////////////////////////////////////////////////////

type getAppStoreAppsRequest struct {
	TeamID     uint  `query:"fleet_id"`
	VPPTokenID *uint `query:"vpp_token_id,optional"`
}

type getAppStoreAppsResponse struct {
	AppStoreApps []*fleet.VPPApp `json:"app_store_apps"`
	Err          error           `json:"error,omitempty"`
}

func (r getAppStoreAppsResponse) Error() error { return r.Err }

func getAppStoreAppsEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*getAppStoreAppsRequest)
	apps, err := svc.GetAppStoreApps(ctx, &req.TeamID, req.VPPTokenID)
	if err != nil {
		return &getAppStoreAppsResponse{Err: err}, nil
	}

	return &getAppStoreAppsResponse{AppStoreApps: apps}, nil
}

// vppAutoUpdateSupported reports whether App Store auto-update scheduling is
// available for the platform. It is supported for iOS and iPadOS apps only.
func vppAutoUpdateSupported(platform fleet.InstallableDevicePlatform) bool {
	return platform == fleet.IOSPlatform || platform == fleet.IPadOSPlatform
}

func normalizeVPPAutoUpdateConfig(platform fleet.InstallableDevicePlatform, enabled *bool, start, end *string) (*bool, *string, *string, error) {
	if !vppAutoUpdateSupported(platform) {
		return nil, nil, nil, nil
	}
	if enabled == nil || !*enabled {
		return enabled, start, end, nil
	}
	schedule := fleet.SoftwareAutoUpdateSchedule{
		SoftwareAutoUpdateConfig: fleet.SoftwareAutoUpdateConfig{
			AutoUpdateEnabled:   enabled,
			AutoUpdateStartTime: start,
			AutoUpdateEndTime:   end,
		},
	}
	if err := schedule.WindowIsValid(); err != nil {
		return nil, nil, nil, err
	}
	return enabled, start, end, nil
}

func (svc *Service) GetAppStoreApps(ctx context.Context, teamID *uint, vppTokenID *uint) ([]*fleet.VPPApp, error) {
	if teamID == nil {
		svc.authz.SkipAuthorization(ctx) // so that the proper HTTP status code is returned
		return nil, fleet.NewInvalidArgumentError("fleet_id", "fleet_id is required")
	}
	if err := svc.authz.Authorize(ctx, &fleet.VPPApp{TeamID: teamID}, fleet.ActionRead); err != nil {
		return nil, err
	}
	if err := svc.requireAppleMDMForApps(ctx); err != nil {
		return nil, err
	}
	if err := svc.ensureTeamExists(ctx, teamID); err != nil {
		return nil, err
	}
	token, err := svc.selectVPPToken(ctx, teamID, vppTokenID, "Couldn't list apps.")
	if err != nil {
		return nil, err
	}
	apps, err := svc.fetchVPPAppsForToken(ctx, token)
	if err != nil {
		return nil, err
	}
	assigned, err := svc.ds.GetAssignedVPPApps(ctx, teamID)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "get assigned VPP apps")
	}
	out := make([]*fleet.VPPApp, 0, len(apps))
	for _, app := range apps {
		if _, ok := assigned[app.VPPAppID]; ok {
			continue
		}
		out = append(out, app)
	}
	return out, nil
}

//////////////////////////////////////////////////////////////////////////////
// Add App Store apps
//////////////////////////////////////////////////////////////////////////////

type addAppStoreAppRequest struct {
	TeamID              *uint                           `json:"fleet_id"`
	AppStoreID          string                          `json:"app_store_id"`
	Platform            fleet.InstallableDevicePlatform `json:"platform"`
	SelfService         bool                            `json:"self_service"`
	AutomaticInstall    bool                            `json:"automatic_install"`
	LabelsIncludeAny    []string                        `json:"labels_include_any"`
	LabelsExcludeAny    []string                        `json:"labels_exclude_any"`
	LabelsIncludeAll    []string                        `json:"labels_include_all"`
	Categories          []string                        `json:"categories"`
	Configuration       json.RawMessage                 `json:"configuration,omitempty"`
	Name                string                          `json:"name"`
	AutoUpdateEnabled   *bool                           `json:"auto_update_enabled,omitempty"`
	AutoUpdateStartTime *string                         `json:"auto_update_window_start,omitempty"`
	AutoUpdateEndTime   *string                         `json:"auto_update_window_end,omitempty"`
	VPPTokenID          *uint                           `json:"vpp_token_id"`
	InstallScript       *string                         `json:"install_script"`
	UninstallScript     *string                         `json:"uninstall_script"`
	PreInstallQuery     *string                         `json:"pre_install_query"` //nolint:apiparamcheck // SQL precondition for install
	PostInstallScript   *string                         `json:"post_install_script"`
}

type addAppStoreAppResponse struct {
	TitleID   uint   `json:"software_title_id,omitempty"`
	Name      string `json:"name,omitempty"`
	VersionID uint   `json:"version_id,omitempty"`
	Err       error  `json:"error,omitempty"`
}

func (r addAppStoreAppResponse) Error() error { return r.Err }

func addAppStoreAppEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*addAppStoreAppRequest)
	addedApp, err := svc.AddAppStoreApp(ctx, req.TeamID, fleet.VPPAppTeam{
		AdamID:               req.AppStoreID,
		Platform:             req.Platform,
		VersionName:          req.Name,
		SelfService:          req.SelfService,
		LabelsIncludeAny:     req.LabelsIncludeAny,
		LabelsExcludeAny:     req.LabelsExcludeAny,
		LabelsIncludeAll:     req.LabelsIncludeAll,
		AddAutoInstallPolicy: req.AutomaticInstall,
		Categories:           req.Categories,
		Configuration:        req.Configuration,
		AutoUpdateEnabled:    req.AutoUpdateEnabled,
		AutoUpdateStartTime:  req.AutoUpdateStartTime,
		AutoUpdateEndTime:    req.AutoUpdateEndTime,
		VPPTokenID:           req.VPPTokenID,
		InstallScript:        req.InstallScript,
		UninstallScript:      req.UninstallScript,
		PreInstallQuery:      req.PreInstallQuery,
		PostInstallScript:    req.PostInstallScript,
	})
	if err != nil {
		return &addAppStoreAppResponse{Err: err}, nil
	}

	return &addAppStoreAppResponse{TitleID: addedApp.TitleID, Name: addedApp.Name, VersionID: addedApp.AppTeamID}, nil
}

func (svc *Service) AddAppStoreApp(ctx context.Context, teamID *uint, team fleet.VPPAppTeam) (*fleet.VPPApp, error) {
	if err := svc.authz.Authorize(ctx, &fleet.VPPApp{TeamID: teamID}, fleet.ActionWrite); err != nil {
		return nil, err
	}
	if team.Platform == "" && msstore.LooksLikeStoreID(team.AdamID) {
		return nil, fleet.NewInvalidArgumentError("platform", fleet.MicrosoftStorePlatformRequiredMessage).WithStatus(http.StatusUnprocessableEntity)
	}
	if team.Platform != "" && team.Platform != fleet.WindowsPlatform &&
		softwareInstallerScriptFieldPresent(team.InstallScript, team.UninstallScript, team.PreInstallQuery, team.PostInstallScript) {
		field := firstSoftwareInstallerScriptField(team.InstallScript, team.UninstallScript, team.PreInstallQuery, team.PostInstallScript)
		return nil, fleet.NewInvalidArgumentError(field, fleet.AppStoreAppScriptFieldUnsupportedMessage(field, team.Platform, false)).WithStatus(http.StatusBadRequest)
	}
	if team.Platform == fleet.WindowsPlatform {
		return svc.addMicrosoftStoreApp(ctx, teamID, team)
	}
	if team.Platform == fleet.AndroidPlatform {
		return svc.addAndroidApp(ctx, teamID, team)
	}
	if team.Platform.IsApplePlatform() {
		if err := svc.requireAppleMDMForApps(ctx); err != nil {
			return nil, err
		}
	}
	if err := svc.ensureTeamExists(ctx, teamID); err != nil {
		return nil, err
	}
	// When adding a new version of an app already present in the fleet, inherit
	// the token bound to the existing version unless the caller explicitly
	// selected one, and reject a conflicting explicit token before fetching
	// metadata from the wrong token.
	overrideTokenID := team.VPPTokenID
	if team.Platform != "" {
		existing, err := svc.ds.GetVPPAppMetadataByAdamIDPlatformTeamID(ctx, team.AdamID, team.Platform, teamID)
		switch {
		case err == nil:
			if existing.VPPTokenID != nil {
				if overrideTokenID != nil && *overrideTokenID != *existing.VPPTokenID {
					existingTokenName := fmt.Sprintf("%d", *existing.VPPTokenID)
					if tok, tokErr := svc.ds.GetVPPToken(ctx, *existing.VPPTokenID); tokErr == nil {
						existingTokenName = tok.Location
					}
					return nil, fleet.ConflictError{Message: fmt.Sprintf("Couldn't add software. %s (%s) is already added to this fleet from the %q VPP token.", existing.Name, team.Platform.DisplayName(), existingTokenName)}
				}
				if overrideTokenID == nil {
					overrideTokenID = existing.VPPTokenID
				}
			}
		case !fleet.IsNotFound(err):
			return nil, ctxerr.Wrap(ctx, err, "check existing App Store app token")
		}
	}
	token, err := svc.selectVPPToken(ctx, teamID, overrideTokenID, "Couldn't add software.")
	if err != nil {
		return nil, err
	}
	metadata, err := svc.fetchVPPAppMetadata(ctx, token, team.AdamID)
	if err != nil {
		return nil, err
	}
	platform := team.Platform
	if platform == "" {
		switch {
		case len(metadata) == 1:
			for p := range metadata {
				platform = p
			}
		default:
			if _, ok := metadata[fleet.MacOSPlatform]; ok {
				platform = fleet.MacOSPlatform
			} else {
				return nil, fleet.NewInvalidArgumentError("platform", "platform is required for an app available on more than one platform").WithStatus(http.StatusUnprocessableEntity)
			}
		}
	}
	appMeta, ok := metadata[platform]
	if !ok {
		return nil, fleet.NewInvalidArgumentError("platform", fmt.Sprintf("App Store app %q is not available for %s.", team.AdamID, platform.DisplayName())).WithStatus(http.StatusUnprocessableEntity)
	}
	if !platform.SupportsAppStoreApps() {
		return nil, fleet.NewInvalidArgumentError("platform", fmt.Sprintf("Platform %q is not supported for App Store apps.", platform)).WithStatus(http.StatusUnprocessableEntity)
	}
	if team.AddAutoInstallPolicy && platform != fleet.MacOSPlatform {
		return nil, fleet.NewInvalidArgumentError("automatic_install", "Automatic installation is only supported for macOS App Store apps.").WithStatus(http.StatusBadRequest)
	}
	versionName := vppVersionName(team.VersionName)
	if err := svc.validateVPPConfigString(versionName); err != nil {
		return nil, err
	}
	if existing, err := svc.ds.GetVPPAppMetadataByAdamIDPlatformTeamID(ctx, team.AdamID, platform, teamID); err == nil {
		if existing.VPPTokenID != nil && *existing.VPPTokenID != token.ID {
			existingTokenName := fmt.Sprintf("%d", *existing.VPPTokenID)
			if tok, tokErr := svc.ds.GetVPPToken(ctx, *existing.VPPTokenID); tokErr == nil {
				existingTokenName = tok.Location
			}
			return nil, fleet.ConflictError{Message: fmt.Sprintf("Couldn't add software. %s (%s) is already added to this fleet from the %q VPP token.", appMeta.Name, platform.DisplayName(), existingTokenName)}
		}
		count, versionExists, err := svc.ds.GetAppStoreAppVersionCount(ctx, teamID, fleet.VPPAppID{AdamID: team.AdamID, Platform: platform}, versionName)
		if err != nil {
			return nil, ctxerr.Wrap(ctx, err, "check App Store app version count")
		}
		if platform == fleet.MacOSPlatform && count > 0 {
			return nil, fleet.ConflictError{Message: "Couldn't add. macOS App Store apps can only have one version."}
		}
		if versionExists {
			if versionName == fleet.DefaultAppStoreAppVersionName {
				teamName, _ := svc.vppTeamName(ctx, teamID)
				return nil, fleet.ConflictError{Message: fmt.Sprintf(fleet.AppStoreAppAlreadyAddedMessage, appMeta.Name,
					"an App Store app", ptr.ValOrZero(teamName))}
			}
			return nil, fleet.ConflictError{Message: fmt.Sprintf("Couldn't add software. A version named %q already exists for this app in this fleet.", versionName)}
		}
		if count >= fleet.MaxAppStoreAppVersions {
			return nil, fleet.NewInvalidArgumentError("name", fmt.Sprintf("App Store apps can have at most %d versions per fleet.", fleet.MaxAppStoreAppVersions)).WithStatus(http.StatusBadRequest)
		}
	} else if !fleet.IsNotFound(err) {
		return nil, ctxerr.Wrap(ctx, err, "check existing App Store app")
	}
	labelsScope, err := svc.labelsScopeForSoftware(ctx, teamID, team.LabelsIncludeAny, team.LabelsExcludeAny, team.LabelsIncludeAll)
	if err != nil {
		return nil, err
	}
	categories := translateSoftwareCategoryNames(team.Categories)
	categoryIDs, err := svc.vppCategoryIDs(ctx, teamID, categories)
	if err != nil {
		return nil, err
	}
	cfg, _, err := decodeVPPConfiguration(platform, json.RawMessage(team.Configuration))
	if err != nil {
		return nil, err
	}
	if err := svc.validateVPPConfigVitalRefs(ctx, platform, cfg); err != nil {
		return nil, err
	}
	autoUpdateEnabled, autoUpdateStart, autoUpdateEnd, err := normalizeVPPAutoUpdateConfig(
		platform, team.AutoUpdateEnabled, team.AutoUpdateStartTime, team.AutoUpdateEndTime,
	)
	if err != nil {
		return nil, err
	}
	tokenID := token.ID
	app := &fleet.VPPApp{
		VPPAppTeam: fleet.VPPAppTeam{
			VPPAppID:             fleet.VPPAppID{AdamID: team.AdamID, Platform: platform},
			SelfService:          team.SelfService,
			VPPTokenID:           &tokenID,
			VersionName:          versionName,
			InstallDuringSetup:   team.InstallDuringSetup,
			LabelsIncludeAny:     team.LabelsIncludeAny,
			LabelsExcludeAny:     team.LabelsExcludeAny,
			LabelsIncludeAll:     team.LabelsIncludeAll,
			ValidatedLabels:      labelsScope,
			AddAutoInstallPolicy: team.AddAutoInstallPolicy,
			Categories:           categories,
			CategoryIDs:          categoryIDs,
			DisplayName:          team.DisplayName,
			Configuration:        cfg,
			AutoUpdateEnabled:    autoUpdateEnabled,
			AutoUpdateStartTime:  autoUpdateStart,
			AutoUpdateEndTime:    autoUpdateEnd,
			InstallScript:        team.InstallScript,
			UninstallScript:      team.UninstallScript,
			PreInstallQuery:      team.PreInstallQuery,
			PostInstallScript:    team.PostInstallScript,
		},
		BundleIdentifier: appMeta.BundleIdentifier,
		IconURL:          appMeta.IconURL,
		Name:             appMeta.Name,
		LatestVersion:    appMeta.LatestVersion,
		CountryCode:      token.CountryCode,
	}
	added, err := svc.ds.InsertVPPAppWithTeam(ctx, app, teamID, nil)
	if err != nil {
		return nil, err
	}
	if svc.activitySvc != nil {
		teamName, err := svc.vppTeamName(ctx, teamID)
		if err != nil {
			return nil, err
		}
		incAny, excAny, incAll := activityLabelsFromScope(labelsScope)
		act := fleet.ActivityAddedAppStoreApp{
			SoftwareTitle:       added.Name,
			SoftwareTitleId:     added.TitleID,
			SoftwareDisplayName: ptr.ValOrZero(added.DisplayName),
			AppStoreID:          added.AdamID,
			TeamName:            teamName,
			TeamID:              teamID,
			Platform:            added.Platform,
			SelfService:         added.SelfService,
			LabelsIncludeAny:    incAny,
			LabelsExcludeAny:    excAny,
			LabelsIncludeAll:    incAll,
			AutoUpdateEnabled:   added.AutoUpdateEnabled,
			AutoUpdateStartTime: added.AutoUpdateStartTime,
			AutoUpdateEndTime:   added.AutoUpdateEndTime,
			VersionName:         added.VersionName,
			VPPToken:            activityTokenFromDatabase(token),
		}
		if len(team.Configuration) > 0 {
			act.Configuration = team.Configuration
		}
		if err := svc.NewActivity(ctx, authz.UserFromContext(ctx), act); err != nil {
			return nil, err
		}
		if policy := added.AddedAutomaticInstallPolicy; policy != nil {
			teamIDValue := int64(ptr.ValOrZero(teamID))
			var policyTeamName *string
			if teamIDValue != 0 {
				policyTeamName = teamName
			}
			if err := svc.NewActivity(ctx, authz.UserFromContext(ctx), fleet.ActivityTypeCreatedPolicy{
				ID:       policy.ID,
				Name:     policy.Name,
				TeamID:   &teamIDValue,
				TeamName: policyTeamName,
			}); err != nil {
				return nil, err
			}
		}
	}
	return added, nil
}

//////////////////////////////////////////////////////////////////////////////
// Update App Store apps
//////////////////////////////////////////////////////////////////////////////

type updateAppStoreAppRequest struct {
	TitleID uint `url:"title_id"`
	// PathVersionID is the version id from the per-item URL; nil on the deprecated route, which reads version_id from
	// the body.
	PathVersionID     *uint           `url:"version_id,optional" json:"-"`
	TeamID            *uint           `json:"fleet_id"`
	VersionID         *uint           `json:"version_id"`
	Name              *string         `json:"name"`
	SelfService       *bool           `json:"self_service"`
	LabelsIncludeAny  []string        `json:"labels_include_any"`
	LabelsExcludeAny  []string        `json:"labels_exclude_any"`
	LabelsIncludeAll  []string        `json:"labels_include_all"`
	Categories        []string        `json:"categories"`
	Configuration     json.RawMessage `json:"configuration,omitempty"`
	DisplayName       *string         `json:"display_name"`
	AutoUpdateEnabled *bool           `json:"auto_update_enabled,omitempty"`
	// AutoUpdateStartTime is the beginning of the maintenance window for the software title.
	// This is only applicable when viewing a title in the context of a team.
	AutoUpdateStartTime *string `json:"auto_update_window_start,omitempty"`
	// AutoUpdateStartTime is the end of the maintenance window for the software title.
	// If the end time is less than the start time, the window wraps to the next day.
	// This is only applicable when viewing a title in the context of a team.
	AutoUpdateEndTime *string `json:"auto_update_window_end,omitempty"`
	InstallScript     *string `json:"install_script"`
	UninstallScript   *string `json:"uninstall_script"`
	PreInstallQuery   *string `json:"pre_install_query"` //nolint:apiparamcheck // SQL precondition for install
	PostInstallScript *string `json:"post_install_script"`
}

type updateAppStoreAppResponse struct {
	AppStoreApp *fleet.VPPAppStoreApp `json:"app_store_app,omitempty"`
	Err         error                 `json:"error,omitempty"`
}

func (r updateAppStoreAppResponse) Error() error { return r.Err }

func updateAppStoreAppEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*updateAppStoreAppRequest)

	versionID := req.PathVersionID
	if versionID == nil {
		versionID = req.VersionID
		logDeprecatedSoftwarePath(ctx, "PATCH /software/titles/:title_id/app_store_app",
			"PATCH /software/titles/:software_title_id/app_store_apps/:version_id")
	}
	updatedApp, activity, err := svc.UpdateAppStoreApp(ctx, req.TitleID, req.TeamID, fleet.AppStoreAppUpdatePayload{
		VersionID:        versionID,
		VersionName:      req.Name,
		SelfService:      req.SelfService,
		LabelsIncludeAny: req.LabelsIncludeAny,
		LabelsExcludeAny: req.LabelsExcludeAny,
		LabelsIncludeAll: req.LabelsIncludeAll,
		Categories:       req.Categories,
		Configuration:    req.Configuration,
		DisplayName:      req.DisplayName,
		SoftwareAutoUpdateConfig: fleet.SoftwareAutoUpdateConfig{
			AutoUpdateEnabled:   req.AutoUpdateEnabled,
			AutoUpdateStartTime: req.AutoUpdateStartTime,
			AutoUpdateEndTime:   req.AutoUpdateEndTime,
		},
		InstallScript:     req.InstallScript,
		UninstallScript:   req.UninstallScript,
		PreInstallQuery:   req.PreInstallQuery,
		PostInstallScript: req.PostInstallScript,
	})
	if err != nil {
		return updateAppStoreAppResponse{Err: err}, nil
	}

	if err := svc.NewActivity(ctx, authz.UserFromContext(ctx), activity); err != nil {
		return updateAppStoreAppResponse{Err: err}, nil
	}

	return updateAppStoreAppResponse{AppStoreApp: updatedApp}, nil
}

func (svc *Service) UpdateAppStoreApp(ctx context.Context, titleID uint, teamID *uint, payload fleet.AppStoreAppUpdatePayload) (*fleet.VPPAppStoreApp, *fleet.ActivityEditedAppStoreApp, error) {
	if err := svc.authz.Authorize(ctx, &fleet.VPPApp{TeamID: teamID}, fleet.ActionWrite); err != nil {
		return nil, nil, err
	}
	if err := svc.ensureTeamExists(ctx, teamID); err != nil {
		return nil, nil, err
	}
	teamIDValue := ptr.ValOrZero(teamID)
	versions, err := svc.ds.GetAppStoreAppVersionsByTeamAndTitleID(ctx, teamIDValue, titleID)
	if err != nil {
		if !fleet.IsNotFound(err) {
			return nil, nil, ctxerr.Wrap(ctx, err, "get App Store app versions")
		}
		return nil, nil, ctxerr.Wrap(ctx, newNotFoundError(), "App Store app title not found")
	}
	var selected *fleet.VPPAppStoreApp
	if payload.VersionID != nil {
		for _, v := range versions {
			if v.VPPAppsTeamsID == *payload.VersionID {
				selected = v
				break
			}
		}
		if selected == nil {
			return nil, nil, ctxerr.Wrap(ctx, newNotFoundError(), "App Store app version not found")
		}
	} else if len(versions) == 1 {
		selected = versions[0]
	} else if len(versions) > 1 {
		return nil, nil, fleet.NewInvalidArgumentError("version_id", "version_id is required when the app has multiple versions").WithStatus(http.StatusBadRequest)
	} else {
		return nil, nil, ctxerr.Wrap(ctx, newNotFoundError(), "App Store app not found")
	}
	if softwareInstallerScriptFieldPresent(payload.InstallScript, payload.UninstallScript, payload.PreInstallQuery, payload.PostInstallScript) && selected.Platform != fleet.WindowsPlatform {
		field := firstSoftwareInstallerScriptField(payload.InstallScript, payload.UninstallScript, payload.PreInstallQuery, payload.PostInstallScript)
		return nil, nil, fleet.NewInvalidArgumentError(field, fleet.AppStoreAppScriptFieldUnsupportedMessage(field, selected.Platform, false)).WithStatus(http.StatusBadRequest)
	}
	existing, err := svc.ds.GetVPPAppByTeamAndTitleID(ctx, teamID, titleID, selected.VPPAppsTeamsID)
	if err != nil {
		return nil, nil, ctxerr.Wrap(ctx, err, "get App Store app")
	}
	updated := *existing
	updated.Name = selected.Name
	updated.LatestVersion = selected.LatestVersion
	if selected.IconURL != nil {
		updated.IconURL = *selected.IconURL
	}
	updated.VPPAppTeam.AppTeamID = selected.VPPAppsTeamsID
	updated.TitleID = titleID
	updated.InstallScript = selected.InstallScript
	updated.UninstallScript = selected.UninstallScript
	updated.PreInstallQuery = selected.PreInstallQuery
	updated.PostInstallScript = selected.PostInstallScript
	if err := svc.applyUpdateAppStoreScriptFields(ctx, selected.Platform, &updated, payload); err != nil {
		return nil, nil, err
	}
	if payload.VersionName != nil {
		name := vppVersionName(*payload.VersionName)
		if strings.TrimSpace(*payload.VersionName) == "" {
			return nil, nil, fleet.NewInvalidArgumentError("name", "Version name cannot be empty.").WithStatus(http.StatusUnprocessableEntity)
		}
		if err := svc.validateVPPConfigString(name); err != nil {
			return nil, nil, err
		}
		updated.VersionName = name
	} else if updated.VersionName == "" {
		updated.VersionName = vppVersionName(selected.VersionName)
	}
	if selected.Platform == fleet.AndroidPlatform {
		updated.SelfService = true
	} else if payload.SelfService != nil {
		updated.SelfService = *payload.SelfService
	}
	if payload.DisplayName != nil {
		if len(*payload.DisplayName) > fleet.SoftwareTitleDisplayNameMaxLength {
			return nil, nil, &fleet.BadRequestError{Message: "The maximum display name length is 255 characters."}
		}
		if *payload.DisplayName != "" && strings.TrimSpace(*payload.DisplayName) == "" {
			return nil, nil, fleet.NewInvalidArgumentError("display_name", "Cannot have a display name that is all whitespace.").WithStatus(http.StatusUnprocessableEntity)
		}
		updated.DisplayName = payload.DisplayName
	} else if selected.DisplayName != "" {
		updated.DisplayName = &selected.DisplayName
	}
	labelsChanged := payload.LabelsIncludeAny != nil || payload.LabelsExcludeAny != nil || payload.LabelsIncludeAll != nil
	var includedHostsBefore map[uint]struct{}
	if labelsChanged {
		labelsScope, err := svc.labelsScopeForSoftware(ctx, teamID, payload.LabelsIncludeAny, payload.LabelsExcludeAny, payload.LabelsIncludeAll)
		if err != nil {
			return nil, nil, err
		}
		updated.LabelsIncludeAny = payload.LabelsIncludeAny
		updated.LabelsExcludeAny = payload.LabelsExcludeAny
		updated.LabelsIncludeAll = payload.LabelsIncludeAll
		updated.ValidatedLabels = labelsScope
		includedHostsBefore, err = svc.ds.GetIncludedHostIDMapForVPPApp(ctx, selected.VPPAppsTeamsID)
		if err != nil {
			return nil, nil, ctxerr.Wrap(ctx, err, "get included hosts before VPP app label update")
		}
	} else {
		updated.ValidatedLabels = nil
	}
	if payload.Categories != nil {
		categories := translateSoftwareCategoryNames(payload.Categories)
		ids, err := svc.vppCategoryIDs(ctx, teamID, categories)
		if err != nil {
			return nil, nil, err
		}
		updated.Categories = categories
		updated.CategoryIDs = ids
	} else {
		updated.CategoryIDs = nil
	}
	if selected.Platform == fleet.AndroidPlatform {
		if len(payload.Configuration) > 0 && string(payload.Configuration) != "null" {
			if isAndroidWebAppID(selected.AdamID) {
				return nil, nil, fleet.NewInvalidArgumentError("configuration", androidWebAppConfigurationReason).WithStatus(http.StatusUnprocessableEntity)
			}
			cfg, err := svc.validateAndroidAppConfiguration(ctx, payload.Configuration)
			if err != nil {
				return nil, nil, err
			}
			updated.Configuration = cfg
		} else {
			updated.Configuration = nil
		}
	} else {
		cfg, cfgProvided, err := decodeVPPConfiguration(selected.Platform, json.RawMessage(payload.Configuration))
		if err != nil {
			return nil, nil, err
		}
		if cfgProvided {
			if err := svc.validateVPPConfigVitalRefs(ctx, selected.Platform, cfg); err != nil {
				return nil, nil, err
			}
			updated.Configuration = cfg
		} else {
			updated.Configuration = nil
		}
	}
	if payload.AutoUpdateEnabled != nil {
		updated.AutoUpdateEnabled = payload.AutoUpdateEnabled
	} else {
		updated.AutoUpdateEnabled = selected.AutoUpdateEnabled
	}
	if payload.AutoUpdateStartTime != nil {
		updated.AutoUpdateStartTime = payload.AutoUpdateStartTime
	} else {
		updated.AutoUpdateStartTime = selected.AutoUpdateStartTime
	}
	if payload.AutoUpdateEndTime != nil {
		updated.AutoUpdateEndTime = payload.AutoUpdateEndTime
	} else {
		updated.AutoUpdateEndTime = selected.AutoUpdateEndTime
	}
	autoUpdateEnabled, autoUpdateStart, autoUpdateEnd, err := normalizeVPPAutoUpdateConfig(
		updated.Platform, updated.AutoUpdateEnabled, updated.AutoUpdateStartTime, updated.AutoUpdateEndTime,
	)
	if err != nil {
		return nil, nil, err
	}
	updated.AutoUpdateEnabled = autoUpdateEnabled
	updated.AutoUpdateStartTime = autoUpdateStart
	updated.AutoUpdateEndTime = autoUpdateEnd
	res, err := svc.ds.InsertVPPAppWithTeam(ctx, &updated, teamID, &selected.VPPAppsTeamsID)
	if err != nil {
		return nil, nil, err
	}
	if labelsChanged {
		includedHostsAfter, err := svc.ds.GetIncludedHostIDMapForVPPApp(ctx, selected.VPPAppsTeamsID)
		if err != nil {
			return nil, nil, ctxerr.Wrap(ctx, err, "get included hosts after VPP app label update")
		}
		var newlyIncluded []uint
		for hostID := range includedHostsAfter {
			if _, ok := includedHostsBefore[hostID]; !ok {
				newlyIncluded = append(newlyIncluded, hostID)
			}
		}
		if len(newlyIncluded) > 0 {
			if err := svc.ds.ClearVPPAppAutoInstallPolicyStatusForHosts(ctx, selected.VPPAppsTeamsID, newlyIncluded); err != nil {
				return nil, nil, ctxerr.Wrap(ctx, err, "clear auto install policy status for newly in-scope hosts")
			}
		}
	}
	var refreshed *fleet.VPPAppStoreApp
	if versionsAfter, err := svc.ds.GetAppStoreAppVersionsByTeamAndTitleID(ctx, teamIDValue, titleID); err == nil {
		for _, v := range versionsAfter {
			if v.VPPAppsTeamsID == selected.VPPAppsTeamsID {
				refreshed = v
				break
			}
		}
	}
	if refreshed == nil {
		refreshed = &fleet.VPPAppStoreApp{
			VPPAppID:       fleet.VPPAppID{AdamID: res.AdamID, Platform: res.Platform},
			Name:           res.Name,
			LatestVersion:  res.LatestVersion,
			SelfService:    res.SelfService,
			VPPAppsTeamsID: res.VPPAppTeam.AppTeamID,
			VPPTokenID:     res.VPPTokenID,
			VersionName:    res.VersionName,
			TitleID:        titleID,
			AddedAt:        selected.AddedAt,
		}
		if res.DisplayName != nil {
			refreshed.DisplayName = *res.DisplayName
		}
		if res.Configuration != nil {
			refreshed.Configuration = res.Configuration
		}
	}
	if refreshed != nil && len(refreshed.Configuration) > 0 && refreshed.Platform.SupportsManagedAppConfiguration() {
		wrapped, err := json.Marshal(string(refreshed.Configuration))
		if err != nil {
			return nil, nil, ctxerr.Wrap(ctx, err, "wrapping VPP configuration for response")
		}
		refreshed.Configuration = wrapped
	}
	teamName, err := svc.vppTeamName(ctx, teamID)
	if err != nil {
		return nil, nil, err
	}
	if selected.Platform == fleet.AndroidPlatform && teamName == nil {
		teamName = ptr.String("")
	}
	var token *fleet.VPPTokenDB
	if res.VPPTokenID != nil {
		token, _ = svc.ds.GetVPPToken(ctx, *res.VPPTokenID)
	}
	incAny, excAny, incAll := activityLabelsFromScope(updated.ValidatedLabels)
	if refreshed != nil && (len(refreshed.LabelsIncludeAny) > 0 || len(refreshed.LabelsExcludeAny) > 0 || len(refreshed.LabelsIncludeAll) > 0) {
		incAny, excAny, incAll = activityLabelsFromVPP(refreshed.LabelsIncludeAny, refreshed.LabelsExcludeAny, refreshed.LabelsIncludeAll)
	}
	if refreshed.VPPToken == nil && token != nil {
		refreshed.VPPToken = &fleet.VPPTokenSummary{ID: token.ID, OrgName: token.OrgName, Location: token.Location, CountryCode: token.CountryCode}
	}
	var iconURL *string
	if res.IconURL != "" {
		iconURL = &res.IconURL
	}
	act := &fleet.ActivityEditedAppStoreApp{
		SoftwareTitle:       res.Name,
		SoftwareTitleID:     titleID,
		AppStoreID:          res.AdamID,
		TeamName:            teamName,
		TeamID:              teamID,
		Platform:            res.Platform,
		SelfService:         res.SelfService,
		SoftwareIconURL:     iconURL,
		LabelsIncludeAny:    incAny,
		LabelsExcludeAny:    excAny,
		LabelsIncludeAll:    incAll,
		SoftwareDisplayName: ptr.ValOrZero(res.DisplayName),
		AutoUpdateEnabled:   res.AutoUpdateEnabled,
		VersionName:         res.VersionName,
		VPPToken:            activityTokenFromDatabase(token),
	}
	if ptr.ValOrZero(res.AutoUpdateEnabled) {
		act.AutoUpdateStartTime = res.AutoUpdateStartTime
		act.AutoUpdateEndTime = res.AutoUpdateEndTime
	}
	if len(payload.Configuration) > 0 {
		act.Configuration = json.RawMessage(payload.Configuration)
	}
	return refreshed, act, nil
}

////////////////////////////////////////////////////////////////////////////////
// POST /api/_version_/vpp_tokens
////////////////////////////////////////////////////////////////////////////////

type uploadVPPTokenRequest struct {
	File *multipart.FileHeader
}

func (uploadVPPTokenRequest) DecodeRequest(ctx context.Context, r *http.Request) (interface{}, error) {
	decoded := uploadVPPTokenRequest{}

	err := r.ParseMultipartForm(platform_http.MaxMultipartFormSize)
	if err != nil {
		return nil, &fleet.BadRequestError{
			Message:     "failed to parse multipart form",
			InternalErr: err,
		}
	}

	if len(r.MultipartForm.File["token"]) == 0 {
		return nil, &fleet.BadRequestError{
			Message:     "token multipart field is required",
			InternalErr: err,
		}
	}

	decoded.File = r.MultipartForm.File["token"][0]

	return &decoded, nil
}

type uploadVPPTokenResponse struct {
	Err   error             `json:"error,omitempty"`
	Token *fleet.VPPTokenDB `json:"token,omitempty"`
}

func (r uploadVPPTokenResponse) Status() int { return http.StatusAccepted }

func (r uploadVPPTokenResponse) Error() error {
	return r.Err
}

func uploadVPPTokenEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*uploadVPPTokenRequest)
	file, err := req.File.Open()
	if err != nil {
		return uploadVPPTokenResponse{Err: err}, nil
	}
	defer file.Close()

	tok, err := svc.UploadVPPToken(ctx, file)
	if err != nil {
		return uploadVPPTokenResponse{Err: err}, nil
	}

	return uploadVPPTokenResponse{Token: tok}, nil
}

func (svc *Service) UploadVPPToken(ctx context.Context, file io.ReadSeeker) (*fleet.VPPTokenDB, error) {
	if err := svc.authz.Authorize(ctx, &fleet.AppleMDM{}, fleet.ActionWrite); err != nil {
		return nil, err
	}
	data, err := svc.vppTokenDataFromFile(ctx, file)
	if err != nil {
		return nil, err
	}
	tok, err := svc.ds.InsertVPPToken(ctx, data)
	if err != nil {
		return nil, err
	}
	if svc.activitySvc != nil {
		if err := svc.NewActivity(ctx, authz.UserFromContext(ctx), fleet.ActivityEnabledVPP{Location: tok.Location}); err != nil {
			return nil, err
		}
	}
	return tok, nil
}

////////////////////////////////////////////////////
// PATCH /api/_version_/fleet/vpp_tokens/%d/renew //
////////////////////////////////////////////////////

type patchVPPTokenRenewRequest struct {
	ID   uint `url:"id"`
	File *multipart.FileHeader
}

func (patchVPPTokenRenewRequest) DecodeRequest(ctx context.Context, r *http.Request) (interface{}, error) {
	decoded := patchVPPTokenRenewRequest{}

	err := r.ParseMultipartForm(platform_http.MaxMultipartFormSize)
	if err != nil {
		return nil, &fleet.BadRequestError{
			Message:     "failed to parse multipart form",
			InternalErr: err,
		}
	}

	if len(r.MultipartForm.File["token"]) == 0 {
		return nil, &fleet.BadRequestError{
			Message:     "token multipart field is required",
			InternalErr: err,
		}
	}

	decoded.File = r.MultipartForm.File["token"][0]

	id, err := endpointer.UintFromRequest(r, "id")
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "failed to parse vpp token id")
	}

	decoded.ID = uint(id) //nolint:gosec // dismiss G115

	return &decoded, nil
}

type patchVPPTokenRenewResponse struct {
	Err   error             `json:"error,omitempty"`
	Token *fleet.VPPTokenDB `json:"token,omitempty"`
}

func (r patchVPPTokenRenewResponse) Status() int { return http.StatusAccepted }

func (r patchVPPTokenRenewResponse) Error() error {
	return r.Err
}

func patchVPPTokenRenewEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*patchVPPTokenRenewRequest)
	file, err := req.File.Open()
	if err != nil {
		return patchVPPTokenRenewResponse{Err: err}, nil
	}
	defer file.Close()

	tok, err := svc.UpdateVPPToken(ctx, req.ID, file)
	if err != nil {
		return patchVPPTokenRenewResponse{Err: err}, nil
	}

	return patchVPPTokenRenewResponse{Token: tok}, nil
}

func (svc *Service) UpdateVPPToken(ctx context.Context, tokenID uint, token io.ReadSeeker) (*fleet.VPPTokenDB, error) {
	if err := svc.authz.Authorize(ctx, &fleet.AppleMDM{}, fleet.ActionWrite); err != nil {
		return nil, err
	}
	data, err := svc.vppTokenDataFromFile(ctx, token)
	if err != nil {
		return nil, err
	}
	return svc.ds.UpdateVPPToken(ctx, tokenID, data)
}

/////////////////////////////////////////////////////
// PATCH /api/_version_/fleet/vpp_tokens/%d/fleets //
/////////////////////////////////////////////////////

type patchVPPTokensTeamsRequest struct {
	ID      uint   `url:"id"`
	TeamIDs []uint `json:"fleets"`
}

type patchVPPTokensTeamsResponse struct {
	Token *fleet.VPPTokenDB `json:"token,omitempty"`
	Err   error             `json:"error,omitempty"`
}

func (r patchVPPTokensTeamsResponse) Error() error { return r.Err }

func patchVPPTokensTeams(ctx context.Context, request any, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*patchVPPTokensTeamsRequest)

	tok, err := svc.UpdateVPPTokenTeams(ctx, req.ID, req.TeamIDs)
	if err != nil {
		return patchVPPTokensTeamsResponse{Err: err}, nil
	}
	return patchVPPTokensTeamsResponse{Token: tok}, nil
}

func (svc *Service) UpdateVPPTokenTeams(ctx context.Context, tokenID uint, teamIDs []uint) (*fleet.VPPTokenDB, error) {
	if err := svc.authz.Authorize(ctx, &fleet.AppleMDM{}, fleet.ActionWrite); err != nil {
		return nil, err
	}
	if _, err := svc.ds.GetVPPToken(ctx, tokenID); err != nil {
		if fleet.IsNotFound(err) {
			return nil, fleet.NewInvalidArgumentError("id", fmt.Sprintf("Couldn't edit. VPP token with ID %d doesn't exist.", tokenID)).WithStatus(http.StatusNotFound)
		}
		return nil, err
	}
	for _, id := range teamIDs {
		if id == 0 {
			continue
		}
		exists, err := svc.ds.TeamExists(ctx, id)
		if err != nil {
			return nil, ctxerr.Wrap(ctx, err, "checking if fleet exists")
		}
		if !exists {
			return nil, fleet.NewInvalidArgumentError("fleets", fmt.Sprintf("Couldn't edit. Fleet with ID %d doesn't exist.", id)).WithStatus(http.StatusNotFound)
		}
	}
	tok, err := svc.ds.UpdateVPPTokenTeams(ctx, tokenID, teamIDs)
	if err != nil {
		return nil, err
	}
	return tok, nil
}

/////////////////////////////////////////
// GET /api/_version_/fleet/vpp_tokens //
/////////////////////////////////////////

type getVPPTokensRequest struct{}

type getVPPTokensResponse struct {
	Tokens []*fleet.VPPTokenDB `json:"vpp_tokens"`
	Err    error               `json:"error,omitempty"`
}

func (r getVPPTokensResponse) Error() error { return r.Err }

func getVPPTokens(ctx context.Context, request any, svc fleet.Service) (fleet.Errorer, error) {
	tokens, err := svc.GetVPPTokens(ctx)
	if err != nil {
		return getVPPTokensResponse{Err: err}, nil
	}

	if tokens == nil {
		tokens = []*fleet.VPPTokenDB{}
	}

	return getVPPTokensResponse{Tokens: tokens}, nil
}

func (svc *Service) firstTeamForVPPAuth(ctx context.Context) *uint {
	var teamID uint
	if v, ok := viewer.FromContext(ctx); ok && v.User != nil && len(v.User.Teams) > 0 {
		teamID = v.User.Teams[0].ID
	}
	return &teamID
}

func (svc *Service) GetVPPTokens(ctx context.Context) ([]*fleet.VPPTokenDB, error) {
	if err := svc.authz.Authorize(ctx, &fleet.VPPApp{TeamID: svc.firstTeamForVPPAuth(ctx)}, fleet.ActionRead); err != nil {
		return nil, err
	}
	tokens, err := svc.ds.ListVPPTokens(ctx)
	if err != nil {
		return nil, err
	}
	if tokens == nil {
		tokens = []*fleet.VPPTokenDB{}
	}
	return tokens, nil
}

///////////////////////////////////////////////
// DELETE /api/_version_/fleet/vpp_tokens/%d //
///////////////////////////////////////////////

type deleteVPPTokenRequest struct {
	ID uint `url:"id"`
}

type deleteVPPTokenResponse struct {
	Err error `json:"error,omitempty"`
}

func (r deleteVPPTokenResponse) Error() error { return r.Err }

func (r deleteVPPTokenResponse) Status() int { return http.StatusNoContent }

func deleteVPPToken(ctx context.Context, request any, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*deleteVPPTokenRequest)

	err := svc.DeleteVPPToken(ctx, req.ID)
	if err != nil {
		return deleteVPPTokenResponse{Err: err}, nil
	}

	return deleteVPPTokenResponse{}, nil
}

func (svc *Service) DeleteVPPToken(ctx context.Context, tokenID uint) error {
	if err := svc.authz.Authorize(ctx, &fleet.AppleMDM{}, fleet.ActionWrite); err != nil {
		return err
	}
	tok, err := svc.ds.GetVPPToken(ctx, tokenID)
	if err != nil {
		return err
	}
	if err := svc.ds.DeleteVPPToken(ctx, tokenID); err != nil {
		return err
	}
	if svc.activitySvc != nil {
		if err := svc.NewActivity(ctx, authz.UserFromContext(ctx), fleet.ActivityDisabledVPP{Location: tok.Location}); err != nil {
			return err
		}
	}
	return nil
}

////////////////////////////////////////////////////////////////////////////////
// POST /api/_version_/software/web_apps
////////////////////////////////////////////////////////////////////////////////

type createAndroidWebAppRequest struct {
	Title string
	URL   string
	Icon  *multipart.FileHeader
}

func (createAndroidWebAppRequest) DecodeRequest(ctx context.Context, r *http.Request) (any, error) {
	decoded := createAndroidWebAppRequest{}

	err := r.ParseMultipartForm(platform_http.MaxMultipartFormSize)
	if err != nil {
		return nil, &fleet.BadRequestError{
			Message:     "failed to parse multipart form",
			InternalErr: err,
		}
	}

	title := r.FormValue("title")
	if title == "" {
		return nil, &fleet.BadRequestError{Message: "title multipart field is required"}
	}
	decoded.Title = title

	url := r.FormValue("url")
	if url == "" {
		return nil, &fleet.BadRequestError{Message: "url multipart field is required"}
	}
	decoded.URL = url

	if len(r.MultipartForm.File["icon"]) > 0 {
		decoded.Icon = r.MultipartForm.File["icon"][0]
	}

	return &decoded, nil
}

type createAndroidWebAppResponse struct {
	AppStoreID string `json:"app_store_id"`
	Err        error  `json:"error,omitempty"`
}

func (r createAndroidWebAppResponse) Error() error { return r.Err }

func createAndroidWebAppEndpoint(ctx context.Context, request any, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*createAndroidWebAppRequest)

	var iconReader io.Reader
	if req.Icon != nil {
		f, err := req.Icon.Open()
		if err != nil {
			return createAndroidWebAppResponse{Err: err}, nil
		}
		defer f.Close()
		iconReader = f
	}

	appID, err := svc.CreateAndroidWebApp(ctx, req.Title, req.URL, iconReader)
	if err != nil {
		return createAndroidWebAppResponse{Err: err}, nil
	}
	return createAndroidWebAppResponse{AppStoreID: appID}, nil
}

func (svc *Service) CreateAndroidWebApp(ctx context.Context, title, startURL string, icon io.Reader) (string, error) {
	if err := svc.authz.Authorize(ctx, &fleet.VPPApp{TeamID: svc.firstTeamForVPPAuth(ctx)}, fleet.ActionWrite); err != nil {
		return "", err
	}
	return svc.createAndroidWebApp(ctx, title, startURL, icon)
}
