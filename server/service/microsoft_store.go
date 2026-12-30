package service

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/Heretek-AI/noosphere/server/contexts/ctxerr"
	"github.com/Heretek-AI/noosphere/server/fleet"
	"github.com/Heretek-AI/noosphere/server/mdm/msstore"
	"github.com/Heretek-AI/noosphere/server/ptr"
)

const msStoreMaxPreInstallQueryBytes = 65535

func isMicrosoftStorePayload(p fleet.VPPBatchPayload) bool {
	return p.Platform == fleet.WindowsPlatform || (p.Platform == "" && msstore.LooksLikeStoreID(p.AppStoreID))
}

func softwareInstallerScriptFieldPresent(install, uninstall, pre, post *string) bool {
	return install != nil || uninstall != nil || pre != nil || post != nil
}

func firstSoftwareInstallerScriptField(install, uninstall, pre, post *string) string {
	switch {
	case install != nil:
		return "install_script"
	case uninstall != nil:
		return "uninstall_script"
	case pre != nil:
		return "pre_install_query"
	case post != nil:
		return "post_install_script"
	default:
		return ""
	}
}

func (svc *Service) validateWindowsStoreScripts(ctx context.Context, install, uninstall, pre, post *string) (installOut, uninstallOut, preOut, postOut *string, err error) {
	installOut, uninstallOut = install, uninstall
	if installOut == nil || strings.TrimSpace(*installOut) == "" {
		v := msstore.DefaultInstallScript
		installOut = &v
	}
	if uninstallOut == nil || strings.TrimSpace(*uninstallOut) == "" {
		v := msstore.DefaultUninstallScript
		uninstallOut = &v
	}
	if pre != nil && len(*pre) > msStoreMaxPreInstallQueryBytes {
		return nil, nil, nil, nil, fleet.NewInvalidArgumentError("pre_install_query", "pre_install_query can't be longer than 65535 bytes").WithStatus(http.StatusBadRequest)
	}
	if post != nil && len(*post) > msStoreMaxPreInstallQueryBytes {
		return nil, nil, nil, nil, fleet.NewInvalidArgumentError("post_install_script", "post_install_script can't be longer than 65535 bytes").WithStatus(http.StatusBadRequest)
	}
	preOut = pre
	if preOut == nil {
		v := ""
		preOut = &v
	}
	postOut = post
	if postOut == nil {
		v := ""
		postOut = &v
	}
	if err := svc.validateInstallerScripts(ctx, string(fleet.WindowsPlatform), "exe", ptr.ValOrZero(installOut), ptr.ValOrZero(uninstallOut), ptr.ValOrZero(postOut)); err != nil {
		return nil, nil, nil, nil, err
	}
	return installOut, uninstallOut, preOut, postOut, nil
}

func msStoreGitOpsError(id, message string) error {
	return fleet.NewInvalidArgumentError("apps", fleet.GitOpsAppStoreAppError(id, strings.TrimPrefix(message, "Couldn't add. "))).WithStatus(http.StatusUnprocessableEntity)
}

func mapMSStoreGitOpsError(id string, err error) error {
	var classic *msstore.ClassicAppError
	switch {
	case errors.Is(err, msstore.ErrNoListing):
		return msStoreGitOpsError(id, fleet.MicrosoftStoreNoListingMessage)
	case errors.Is(err, msstore.ErrNoPackage):
		return msStoreGitOpsError(id, fleet.MicrosoftStoreNoPackageMessage)
	case errors.As(err, &classic):
		return msStoreGitOpsError(id, fmt.Sprintf(fleet.MicrosoftStoreClassicAppMessage, classic.Name))
	case errors.Is(err, msstore.ErrUnreachable):
		return fleet.NewBadGatewayError(fleet.GitOpsAppStoreAppError(id, strings.TrimPrefix(fleet.MicrosoftStoreUnreachableMessage, "Couldn't add. ")), nil)
	default:
		return fleet.NewBadGatewayError(fleet.GitOpsAppStoreAppError(id, strings.TrimPrefix(fleet.MicrosoftStoreUnreachableMessage, "Couldn't add. ")), nil)
	}
}

func mapMSStoreAddError(err error) error {
	var classic *msstore.ClassicAppError
	switch {
	case errors.Is(err, msstore.ErrNoListing):
		return fleet.NewInvalidArgumentError("app_store_id", fleet.MicrosoftStoreNoListingMessage).WithStatus(http.StatusUnprocessableEntity)
	case errors.Is(err, msstore.ErrNoPackage):
		return fleet.NewInvalidArgumentError("app_store_id", fleet.MicrosoftStoreNoPackageMessage).WithStatus(http.StatusUnprocessableEntity)
	case errors.As(err, &classic):
		return fleet.NewInvalidArgumentError("app_store_id", fmt.Sprintf(fleet.MicrosoftStoreClassicAppMessage, classic.Name)).WithStatus(http.StatusUnprocessableEntity)
	default:
		return fleet.NewBadGatewayError(fleet.MicrosoftStoreUnreachableMessage, nil)
	}
}

func msStoreAlreadyAddedConflict(appName, teamName string) error {
	return fleet.ConflictError{Message: fmt.Sprintf(fleet.AppStoreAppAlreadyAddedMessage, appName, "a Microsoft Store app", teamName)}
}

func msStoreVersionConflict(versionName string) error {
	return fleet.ConflictError{Message: fmt.Sprintf("Couldn't add software. A version named %q already exists for this app in this fleet.", versionName)}
}

// addMicrosoftStoreApp implements adding a Microsoft Store (Windows) app
// version through the single-app endpoint.
func (svc *Service) addMicrosoftStoreApp(ctx context.Context, teamID *uint, team fleet.VPPAppTeam) (*fleet.VPPApp, error) {
	if team.Platform == "" {
		return nil, fleet.NewInvalidArgumentError("platform", fleet.MicrosoftStorePlatformRequiredMessage).WithStatus(http.StatusUnprocessableEntity)
	}
	if team.VPPTokenID != nil {
		return nil, fleet.NewInvalidArgumentError("vpp_token_id", "vpp_token_id: VPP tokens are not supported for Microsoft Store apps.").WithStatus(http.StatusUnprocessableEntity)
	}
	if !msstore.IsValidStoreID(team.AdamID) {
		return nil, fleet.NewInvalidArgumentError("app_store_id", fleet.MicrosoftStoreInvalidIDMessage).WithStatus(http.StatusUnprocessableEntity)
	}
	if err := svc.ensureTeamExists(ctx, teamID); err != nil {
		return nil, err
	}
	storeID := strings.ToUpper(team.AdamID)
	app, err := msstore.GetApp(ctx, storeID)
	if err != nil {
		return nil, mapMSStoreAddError(err)
	}
	storeID = app.StoreID
	platform := fleet.WindowsPlatform
	versionName := vppVersionName(team.VersionName)
	if err := svc.validateVPPConfigString(versionName); err != nil {
		return nil, err
	}
	teamName, err := svc.vppTeamName(ctx, teamID)
	if err != nil {
		return nil, err
	}
	teamNameValue := ptr.ValOrZero(teamName)
	if existing, err := svc.ds.GetVPPAppMetadataByAdamIDPlatformTeamID(ctx, storeID, platform, teamID); err == nil {
		count, versionExists, err := svc.ds.GetAppStoreAppVersionCount(ctx, teamID, fleet.VPPAppID{AdamID: storeID, Platform: platform}, versionName)
		if err != nil {
			return nil, ctxerr.Wrap(ctx, err, "check Microsoft Store app version count")
		}
		if versionExists {
			if existing.Name != "" {
				app.Name = existing.Name
			}
			if versionName == fleet.DefaultAppStoreAppVersionName {
				return nil, msStoreAlreadyAddedConflict(app.Name, teamNameValue)
			}
			return nil, msStoreVersionConflict(versionName)
		}
		if count >= fleet.MaxAppStoreAppVersions {
			return nil, fleet.NewInvalidArgumentError("name", fmt.Sprintf("App Store apps can have at most %d versions per fleet.", fleet.MaxAppStoreAppVersions)).WithStatus(http.StatusBadRequest)
		}
	} else if !fleet.IsNotFound(err) {
		return nil, ctxerr.Wrap(ctx, err, "check existing Microsoft Store app")
	}
	labelsScope, err := svc.labelsScopeForSoftware(ctx, teamID, team.LabelsIncludeAny, team.LabelsExcludeAny, team.LabelsIncludeAll)
	if err != nil {
		return nil, err
	}
	categoryIDs, err := svc.vppCategoryIDs(ctx, teamID, team.Categories)
	if err != nil {
		return nil, err
	}
	install, uninstall, pre, post, err := svc.validateWindowsStoreScripts(ctx, team.InstallScript, team.UninstallScript, team.PreInstallQuery, team.PostInstallScript)
	if err != nil {
		return nil, err
	}
	added, err := svc.ds.InsertVPPAppWithTeam(ctx, &fleet.VPPApp{
		VPPAppTeam: fleet.VPPAppTeam{
			VPPAppID:           fleet.VPPAppID{AdamID: storeID, Platform: platform},
			SelfService:        team.SelfService,
			VersionName:        versionName,
			InstallDuringSetup: team.InstallDuringSetup,
			LabelsIncludeAny:   team.LabelsIncludeAny,
			LabelsExcludeAny:   team.LabelsExcludeAny,
			LabelsIncludeAll:   team.LabelsIncludeAll,
			ValidatedLabels:    labelsScope,
			Categories:         fleet.TranslateLegacySoftwareCategoryNames(team.Categories),
			CategoryIDs:        categoryIDs,
			DisplayName:        team.DisplayName,
			InstallScript:      install,
			UninstallScript:    uninstall,
			PreInstallQuery:    pre,
			PostInstallScript:  post,
		},
		BundleIdentifier: app.PackageFamilyName,
		IconURL:          app.IconURL,
		Name:             app.Name,
	}, teamID, nil)
	if err != nil {
		return nil, err
	}
	if svc.activitySvc != nil {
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
			VersionName:         added.VersionName,
		}
		if err := svc.NewActivity(ctx, userFromContext(ctx), act); err != nil {
			return nil, err
		}
	}
	return added, nil
}

// validateUpdateAppStoreScriptFields validates and applies the Microsoft Store
// script and query fields on an update payload.
func (svc *Service) applyUpdateAppStoreScriptFields(
	ctx context.Context,
	platform fleet.InstallableDevicePlatform,
	updated *fleet.VPPApp,
	payload fleet.AppStoreAppUpdatePayload,
) error {
	if softwareInstallerScriptFieldPresent(payload.InstallScript, payload.UninstallScript, payload.PreInstallQuery, payload.PostInstallScript) && platform != fleet.WindowsPlatform {
		field := firstSoftwareInstallerScriptField(payload.InstallScript, payload.UninstallScript, payload.PreInstallQuery, payload.PostInstallScript)
		return fleet.NewInvalidArgumentError(field, fleet.AppStoreAppScriptFieldUnsupportedMessage(field, platform, false)).WithStatus(http.StatusBadRequest)
	}
	if platform != fleet.WindowsPlatform {
		return nil
	}
	install := updated.InstallScript
	uninstall := updated.UninstallScript
	pre := updated.PreInstallQuery
	post := updated.PostInstallScript
	if payload.InstallScript != nil {
		if strings.TrimSpace(*payload.InstallScript) == "" {
			return fleet.NewInvalidArgumentError("install_script", "An install_script cannot be empty.").WithStatus(http.StatusUnprocessableEntity)
		}
		install = payload.InstallScript
	}
	if payload.UninstallScript != nil {
		if strings.TrimSpace(*payload.UninstallScript) == "" {
			return fleet.NewInvalidArgumentError("uninstall_script", "An uninstall_script cannot be empty.").WithStatus(http.StatusUnprocessableEntity)
		}
		uninstall = payload.UninstallScript
	}
	if payload.PreInstallQuery != nil {
		if len(*payload.PreInstallQuery) > msStoreMaxPreInstallQueryBytes {
			return fleet.NewInvalidArgumentError("pre_install_query", "pre_install_query can't be longer than 65535 bytes").WithStatus(http.StatusBadRequest)
		}
		pre = payload.PreInstallQuery
	}
	if payload.PostInstallScript != nil {
		post = payload.PostInstallScript
	}
	installOut, uninstallOut, preOut, postOut, err := svc.validateWindowsStoreScripts(ctx, install, uninstall, pre, post)
	if err != nil {
		return err
	}
	updated.InstallScript = installOut
	updated.UninstallScript = uninstallOut
	updated.PreInstallQuery = preOut
	updated.PostInstallScript = postOut
	return nil
}

// batchAssociateMicrosoftStoreApps implements batch association for Windows
// Microsoft Store apps.
func (svc *Service) batchAssociateMicrosoftStoreApps(ctx context.Context, teamName string, payloads []fleet.VPPBatchPayload, dryRun bool) ([]fleet.VPPAppResponse, []string, error) {
	// Validate payload shape up front so dry runs against a missing fleet still
	// report shape or store errors rather than a missing fleet error.
	for _, p := range payloads {
		if p.Platform == "" {
			svc.authz.SkipAuthorization(ctx)
			return nil, nil, msStoreGitOpsError(p.AppStoreID, "platform is required for Microsoft Store apps.")
		}
		if p.Platform != fleet.WindowsPlatform {
			if softwareInstallerScriptFieldPresent(p.InstallScript, p.UninstallScript, p.PreInstallQuery, p.PostInstallScript) {
				field := firstSoftwareInstallerScriptField(p.InstallScript, p.UninstallScript, p.PreInstallQuery, p.PostInstallScript)
				svc.authz.SkipAuthorization(ctx)
				return nil, nil, fleet.NewInvalidArgumentError("apps", fleet.GitOpsAppStoreAppError(p.AppStoreID, fleet.AppStoreAppScriptFieldUnsupportedMessage(field, p.Platform, true))).WithStatus(http.StatusBadRequest)
			}
		}
		if p.Platform == fleet.WindowsPlatform {
			if !msstore.IsValidStoreID(p.AppStoreID) {
				svc.authz.SkipAuthorization(ctx)
				return nil, nil, msStoreGitOpsError(p.AppStoreID, fleet.MicrosoftStoreInvalidIDMessage)
			}
			if softwareInstallerScriptFieldPresent(p.InstallScript, p.UninstallScript, p.PreInstallQuery, p.PostInstallScript) {
				// Script validation is performed per payload below.
			}
		}
	}

	var teamID *uint
	if teamName != "" {
		tm, err := svc.ds.TeamByName(ctx, teamName)
		if err != nil {
			if !dryRun {
				// Run the payload/store validation first so bad payloads report
				// their own validation errors.
				if verr := svc.validateMicrosoftStoreBatchPayloads(ctx, nil, payloads); verr != nil {
					return nil, nil, verr
				}
				svc.authz.SkipAuthorization(ctx)
				return nil, nil, err
			}
		} else {
			id := tm.ID
			teamID = &id
		}
	}
	if err := svc.authz.Authorize(ctx, &fleet.VPPApp{TeamID: teamID}, fleet.ActionWrite); err != nil {
		return nil, nil, err
	}

	// Nothing to associate on a dry run for a missing fleet once validation passed.
	if err := svc.validateMicrosoftStoreBatchPayloads(ctx, teamID, payloads); err != nil {
		return nil, nil, err
	}
	if dryRun && teamName != "" && teamID == nil {
		return nil, nil, nil
	}

	type preparedApp struct {
		meta   *fleet.VPPApp
		isNew  bool
		inputs []fleet.VPPBatchPayload
	}
	prepared := map[string]*preparedApp{}
	order := make([]string, 0)
	var incoming []fleet.VPPAppTeam
	allCategories := make([]string, 0)
	seenCategory := map[string]struct{}{}
	var appsToInsert []*fleet.VPPApp

	for _, p := range payloads {
		storeID := strings.ToUpper(p.AppStoreID)
		pa := prepared[storeID]
		if pa == nil {
			meta, err := svc.ds.GetVPPAppByAdamIDPlatform(ctx, storeID, fleet.WindowsPlatform)
			if err != nil && !fleet.IsNotFound(err) {
				return nil, nil, ctxerr.Wrap(ctx, err, "get Microsoft Store app metadata")
			}
			isNew := meta == nil
			if isNew {
				storeApp, err := msstore.GetApp(ctx, storeID)
				if err != nil {
					return nil, nil, mapMSStoreGitOpsError(p.AppStoreID, err)
				}
				meta = &fleet.VPPApp{
					BundleIdentifier: storeApp.PackageFamilyName,
					IconURL:          storeApp.IconURL,
					Name:             storeApp.Name,
					VPPAppTeam: fleet.VPPAppTeam{
						VPPAppID: fleet.VPPAppID{AdamID: storeApp.StoreID, Platform: fleet.WindowsPlatform},
					},
				}
			}
			pa = &preparedApp{meta: meta, isNew: isNew}
			prepared[storeID] = pa
			order = append(order, storeID)
		}
		versionName := vppVersionName(p.VersionName)
		if err := svc.validateVPPConfigString(versionName); err != nil {
			return nil, nil, err
		}
		install, uninstall, pre, post, err := svc.validateWindowsStoreScripts(ctx, p.InstallScript, p.UninstallScript, p.PreInstallQuery, p.PostInstallScript)
		if err != nil {
			return nil, nil, err
		}
		labelsScope, err := svc.labelsScopeForSoftware(ctx, teamID, p.LabelsIncludeAny, p.LabelsExcludeAny, p.LabelsIncludeAll)
		if err != nil {
			return nil, nil, err
		}
		categories := fleet.TranslateLegacySoftwareCategoryNames(p.Categories)
		categoryIDs, err := svc.vppCategoryIDs(ctx, teamID, p.Categories)
		if err != nil {
			return nil, nil, err
		}
		for _, c := range categories {
			if _, ok := seenCategory[strings.ToLower(c)]; ok {
				continue
			}
			seenCategory[strings.ToLower(c)] = struct{}{}
			allCategories = append(allCategories, c)
		}
		cfg, _, err := decodeVPPConfiguration(fleet.WindowsPlatform, p.Configuration)
		if err != nil {
			return nil, nil, err
		}
		displayName := p.DisplayName
		incoming = append(incoming, fleet.VPPAppTeam{
			VPPAppID:            fleet.VPPAppID{AdamID: storeID, Platform: fleet.WindowsPlatform},
			VersionName:         versionName,
			SelfService:         p.SelfService,
			InstallDuringSetup:  p.InstallDuringSetup,
			LabelsIncludeAny:    p.LabelsIncludeAny,
			LabelsExcludeAny:    p.LabelsExcludeAny,
			LabelsIncludeAll:    p.LabelsIncludeAll,
			ValidatedLabels:     labelsScope,
			Categories:          categories,
			CategoryIDs:         categoryIDs,
			DisplayName:         &displayName,
			Configuration:       cfg,
			AutoUpdateEnabled:   p.AutoUpdateEnabled,
			AutoUpdateStartTime: p.AutoUpdateStartTime,
			AutoUpdateEndTime:   p.AutoUpdateEndTime,
			InstallScript:       install,
			UninstallScript:     uninstall,
			PreInstallQuery:     pre,
			PostInstallScript:   post,
		})
		pa.inputs = append(pa.inputs, p)
	}

	if dryRun {
		if teamID == nil {
			return []fleet.VPPAppResponse{}, allCategories, nil
		}
		apps, err := svc.ds.GetVPPApps(ctx, teamID)
		if err != nil {
			return nil, nil, err
		}
		return apps, allCategories, nil
	}
	if teamID == nil {
		// Non-dry-run with a missing fleet is caught above before reaching here.
		return nil, nil, fmt.Errorf("fleet %q not found", teamName)
	}

	titleIDs := map[string]uint{}
	for _, storeID := range order {
		pa := prepared[storeID]
		if pa.isNew {
			appsToInsert = append(appsToInsert, pa.meta)
		}
	}
	if len(appsToInsert) > 0 {
		if err := svc.ds.BatchInsertVPPApps(ctx, appsToInsert); err != nil {
			return nil, nil, err
		}
	}
	for _, storeID := range order {
		pa := prepared[storeID]
		if pa.meta.TitleID == 0 {
			if dbMeta, err := svc.ds.GetVPPAppByAdamIDPlatform(ctx, storeID, fleet.WindowsPlatform); err == nil {
				pa.meta = dbMeta
			}
		}
		titleIDs[fleet.VPPAppID{AdamID: storeID, Platform: fleet.WindowsPlatform}.String()] = pa.meta.TitleID
	}
	if _, err := svc.ds.SetTeamVPPApps(ctx, teamID, incoming, titleIDs); err != nil {
		return nil, nil, err
	}
	apps, err := svc.ds.GetVPPApps(ctx, teamID)
	if err != nil {
		return nil, nil, err
	}
	return apps, allCategories, nil
}

func (svc *Service) validateMicrosoftStoreBatchPayloads(ctx context.Context, teamID *uint, payloads []fleet.VPPBatchPayload) error {
	for _, p := range payloads {
		if p.Platform != fleet.WindowsPlatform {
			continue
		}
		storeID := strings.ToUpper(p.AppStoreID)
		if !msstore.IsValidStoreID(storeID) {
			return msStoreGitOpsError(p.AppStoreID, fleet.MicrosoftStoreInvalidIDMessage)
		}
		if len(p.LabelsIncludeAny) > 0 && len(p.LabelsExcludeAny) > 0 ||
			len(p.LabelsIncludeAny) > 0 && len(p.LabelsIncludeAll) > 0 ||
			len(p.LabelsExcludeAny) > 0 && len(p.LabelsIncludeAll) > 0 {
			return fleet.NewInvalidArgumentError("labels", `Only one of "labels_include_all", "labels_include_any" or "labels_exclude_any" can be included.`).WithStatus(http.StatusBadRequest)
		}
		if _, err := svc.ds.GetVPPAppByAdamIDPlatform(ctx, storeID, fleet.WindowsPlatform); err != nil {
			if !fleet.IsNotFound(err) {
				return ctxerr.Wrap(ctx, err, "get Microsoft Store app metadata")
			}
			if _, err := msstore.GetApp(ctx, storeID); err != nil {
				return mapMSStoreGitOpsError(p.AppStoreID, err)
			}
		}
		if _, _, _, _, err := svc.validateWindowsStoreScripts(ctx, p.InstallScript, p.UninstallScript, p.PreInstallQuery, p.PostInstallScript); err != nil {
			return err
		}
	}
	return nil
}
