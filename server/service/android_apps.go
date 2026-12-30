package service

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image"
	_ "image/png"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/Heretek-AI/noosphere/server/authz"
	"github.com/Heretek-AI/noosphere/server/contexts/ctxerr"
	"github.com/Heretek-AI/noosphere/server/fleet"
	"github.com/Heretek-AI/noosphere/server/ptr"
	"google.golang.org/api/androidmanagement/v1"
)

var androidApplicationIDRegex = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$`)

const (
	androidInvalidApplicationIDReason = "Application ID must be a valid Android application ID."
	androidFleetAgentManuallyReason   = "The Fleet agent cannot be added manually. The Fleet agent is installed automatically when Android hosts enroll."
	androidWebAppConfigurationReason  = "Android web apps don't support configurations."
	androidWebAppNameConflictFormat   = "Couldn't add. %q already exists in this fleet. Android web apps in the same fleet must have unique names."
	androidNotAvailableInPlayFormat   = "Couldn't add software. The application ID %q isn't available in Play Store. Please find ID on the Play Store and try again."
)

func isAndroidWebAppID(id string) bool {
	return id == fleet.AndroidWebAppPrefix || strings.HasPrefix(id, fleet.AndroidWebAppPrefix+".")
}

func (svc *Service) androidAgentPackage() string {
	if svc.config.MDM.AndroidAgent.Package != "" {
		return svc.config.MDM.AndroidAgent.Package
	}
	return "com.fleetdm.agent"
}

// validateAndroidApplicationID validates the Play Store package name and
// rejects the Fleet agent package, which Fleet manages itself.
func (svc *Service) validateAndroidApplicationID(id string) error {
	if !androidApplicationIDRegex.MatchString(id) {
		return fleet.NewInvalidArgumentError("app_store_id", androidInvalidApplicationIDReason).WithStatus(http.StatusUnprocessableEntity)
	}
	return svc.validateAndroidApplicationIDNotAgent(id)
}

// validateAndroidApplicationIDNotAgent rejects the Fleet agent package
// without enforcing Play Store package-name syntax, used by batch association
// where legacy callers may pass pre-existing identifiers.
func (svc *Service) validateAndroidApplicationIDNotAgent(id string) error {
	agent := svc.androidAgentPackage()
	if id == agent || strings.HasPrefix(id, agent+".") {
		return fleet.NewInvalidArgumentError("app_store_id", androidFleetAgentManuallyReason).WithStatus(http.StatusUnprocessableEntity)
	}
	return nil
}

// validateAndroidAppConfiguration validates an Android managed application
// configuration, including referenced custom host vitals which require a
// datastore lookup.
func (svc *Service) validateAndroidAppConfiguration(ctx context.Context, raw json.RawMessage) ([]byte, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	if malformed := fleet.ContainsMalformedCustomHostVitalRefs(string(raw)); len(malformed) > 0 {
		return nil, fleet.NewInvalidArgumentError("configuration", (&fleet.InvalidCustomHostVitalRefError{Refs: malformed}).Error())
	}
	if err := svc.ds.ValidateReferencedCustomHostVitals(ctx, []string{string(raw)}); err != nil {
		if fleet.IsInvalidReferencedCustomHostVitalsError(err) {
			return nil, fleet.NewInvalidArgumentError("configuration", err.Error())
		}
		return nil, ctxerr.Wrap(ctx, err, "validating referenced custom host vitals")
	}
	if err := fleet.ValidateAndroidAppConfiguration(raw); err != nil {
		return nil, err
	}
	return append([]byte(nil), raw...), nil
}

func (svc *Service) androidEnterpriseName(ctx context.Context) (string, error) {
	enterprise, err := svc.ds.GetEnterprise(ctx)
	if err != nil {
		return "", ctxerr.Wrap(ctx, err, "get Android enterprise")
	}
	return enterprise.Name(), nil
}

// fetchAndroidAppMetadata looks up Play Store metadata for an Android
// application ID and maps a missing listing to the public validation error.
func (svc *Service) fetchAndroidAppMetadata(ctx context.Context, appID string) (*androidmanagement.Application, error) {
	enterpriseName, err := svc.androidEnterpriseName(ctx)
	if err != nil {
		return nil, err
	}
	if svc.androidSvc == nil {
		return nil, ctxerr.New(ctx, "Android MDM is not configured")
	}
	app, err := svc.androidSvc.EnterprisesApplications(ctx, enterpriseName, appID)
	if err != nil {
		if fleet.IsNotFound(err) {
			return nil, fleet.NewInvalidArgumentError("app_store_id", fmt.Sprintf(androidNotAvailableInPlayFormat, appID)).WithStatus(http.StatusUnprocessableEntity)
		}
		return nil, ctxerr.Wrap(ctx, err, "getting Android application metadata")
	}
	if app == nil {
		return nil, fleet.NewInvalidArgumentError("app_store_id", fmt.Sprintf(androidNotAvailableInPlayFormat, appID)).WithStatus(http.StatusUnprocessableEntity)
	}
	return app, nil
}

func (svc *Service) androidAPIMDMRequired() error {
	return fleet.NewInvalidArgumentError("mdm", fleet.AndroidMDMNotConfiguredMessage).WithStatus(http.StatusBadRequest)
}

// recordBatchSetupExperienceActivities emits an edited_setup_experience_software
// activity for each platform whose install-during-setup selection changed in a
// batch association.
func (svc *Service) recordBatchSetupExperienceActivities(ctx context.Context, teamName string, teamID *uint, payloads []fleet.VPPBatchPayload) error {
	platforms := map[string]struct{}{}
	for _, p := range payloads {
		if p.InstallDuringSetup == nil {
			continue
		}
		if p.Platform == "" {
			platforms[string(fleet.MacOSPlatform)] = struct{}{}
			platforms[string(fleet.IOSPlatform)] = struct{}{}
			platforms[string(fleet.IPadOSPlatform)] = struct{}{}
			continue
		}
		platforms[string(p.Platform)] = struct{}{}
	}
	if len(platforms) == 0 {
		return nil
	}
	names := make([]string, 0, len(platforms))
	for name := range platforms {
		names = append(names, name)
	}
	slices.Sort(names)
	teamIDValue := uint(0)
	if teamID != nil {
		teamIDValue = *teamID
	}
	for _, platform := range names {
		if err := svc.NewActivity(ctx, authz.UserFromContext(ctx), fleet.ActivityEditedSetupExperienceSoftware{
			Platform: platform,
			TeamID:   teamIDValue,
			TeamName: teamName,
		}); err != nil {
			return ctxerr.Wrap(ctx, err, "create edited setup experience software activity")
		}
	}
	return nil
}

func (svc *Service) addAndroidApp(ctx context.Context, teamID *uint, team fleet.VPPAppTeam) (*fleet.VPPApp, error) {
	if err := svc.ensureTeamExists(ctx, teamID); err != nil {
		return nil, err
	}
	if err := svc.validateAndroidApplicationID(team.AdamID); err != nil {
		return nil, err
	}
	versionName := vppVersionName(team.VersionName)
	if err := svc.validateVPPConfigString(versionName); err != nil {
		return nil, err
	}
	// Duplicate detection does not require the Android management connection.
	if existing, err := svc.ds.GetVPPAppMetadataByAdamIDPlatformTeamID(ctx, team.AdamID, fleet.AndroidPlatform, teamID); err == nil {
		_, versionExists, err := svc.ds.GetAppStoreAppVersionCount(ctx, teamID, fleet.VPPAppID{AdamID: team.AdamID, Platform: fleet.AndroidPlatform}, versionName)
		if err != nil {
			return nil, ctxerr.Wrap(ctx, err, "check App Store app version count")
		}
		if versionExists {
			teamName, _ := svc.vppTeamName(ctx, teamID)
			return nil, fleet.ConflictError{Message: fmt.Sprintf(fleet.AppStoreAppAlreadyAddedMessage, existing.Name, "an App Store app", ptr.ValOrZero(teamName))}
		}
	} else if !fleet.IsNotFound(err) {
		return nil, ctxerr.Wrap(ctx, err, "check existing Android app")
	}
	if err := svc.VerifyMDMAndroidConfigured(ctx); err != nil {
		return nil, err
	}
	var cfg []byte
	if len(team.Configuration) > 0 && string(team.Configuration) != "null" {
		if isAndroidWebAppID(team.AdamID) {
			return nil, fleet.NewInvalidArgumentError("configuration", androidWebAppConfigurationReason).WithStatus(http.StatusUnprocessableEntity)
		}
		var err error
		cfg, err = svc.validateAndroidAppConfiguration(ctx, team.Configuration)
		if err != nil {
			return nil, err
		}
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
	if team.AddAutoInstallPolicy {
		return nil, fleet.NewInvalidArgumentError("automatic_install", "Automatic installation is only supported for macOS App Store apps.").WithStatus(http.StatusBadRequest)
	}
	appMeta, err := svc.fetchAndroidAppMetadata(ctx, team.AdamID)
	if err != nil {
		return nil, err
	}
	if isAndroidWebAppID(team.AdamID) {
		exists, err := svc.ds.CheckAndroidWebAppNameExistsOnTeam(ctx, teamID, appMeta.Title, team.AdamID)
		if err != nil {
			return nil, ctxerr.Wrap(ctx, err, "check Android web app name")
		}
		if exists {
			return nil, fleet.ConflictError{Message: fmt.Sprintf(androidWebAppNameConflictFormat, appMeta.Title)}
		}
	}
	app := &fleet.VPPApp{
		VPPAppTeam: fleet.VPPAppTeam{
			VPPAppID:           fleet.VPPAppID{AdamID: team.AdamID, Platform: fleet.AndroidPlatform},
			SelfService:        true,
			VersionName:        versionName,
			InstallDuringSetup: team.InstallDuringSetup,
			LabelsIncludeAny:   team.LabelsIncludeAny,
			LabelsExcludeAny:   team.LabelsExcludeAny,
			LabelsIncludeAll:   team.LabelsIncludeAll,
			ValidatedLabels:    labelsScope,
			Categories:         categories,
			CategoryIDs:        categoryIDs,
			DisplayName:        team.DisplayName,
			Configuration:      cfg,
		},
		BundleIdentifier: team.AdamID,
		IconURL:          appMeta.IconUrl,
		Name:             appMeta.Title,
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
		if teamName == nil {
			teamName = ptr.String(fleet.DisplayNameNoTeam)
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
			VersionName:         added.VersionName,
		}
		if len(team.Configuration) > 0 {
			act.Configuration = team.Configuration
		}
		if err := svc.NewActivity(ctx, authz.UserFromContext(ctx), act); err != nil {
			return nil, err
		}
	}
	return added, nil
}

// validateAndroidWebAppIcon validates the optional icon for a new Android web
// app and returns its bytes.
func validateAndroidWebAppIcon(r io.Reader) ([]byte, error) {
	if r == nil {
		return nil, nil
	}
	data, err := io.ReadAll(io.LimitReader(r, 2<<20))
	if err != nil {
		return nil, ctxerr.Wrap(context.Background(), err, "read Android web app icon")
	}
	invalid := fleet.NewInvalidArgumentError("icon",
		"The icon must be a PNG file and square, with dimensions of at least 512 x 512px.").WithStatus(http.StatusBadRequest)
	cfg, format, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || format != "png" {
		return nil, invalid
	}
	if cfg.Width < 512 || cfg.Height < 512 || cfg.Width != cfg.Height {
		return nil, invalid
	}
	return data, nil
}

func (svc *Service) createAndroidWebApp(ctx context.Context, title, startURL string, icon io.Reader) (string, error) {
	if err := svc.VerifyMDMAndroidConfigured(ctx); err != nil {
		return "", err
	}
	u, err := url.ParseRequestURI(startURL)
	if err != nil || !u.IsAbs() || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", fleet.NewInvalidArgumentError("url", "The start URL must be a valid absolute URL.").WithStatus(http.StatusBadRequest)
	}
	iconData, err := validateAndroidWebAppIcon(icon)
	if err != nil {
		return "", err
	}
	enterpriseName, err := svc.androidEnterpriseName(ctx)
	if err != nil {
		return "", err
	}
	if svc.androidSvc == nil {
		return "", ctxerr.New(ctx, "Android MDM is not configured")
	}
	webApp := &androidmanagement.WebApp{Title: title, StartUrl: startURL}
	if len(iconData) > 0 {
		webApp.Icons = []*androidmanagement.WebAppIcon{{
			ImageData: base64.RawURLEncoding.EncodeToString(iconData),
		}}
	}
	created, err := svc.androidSvc.CreateAndroidWebApp(ctx, enterpriseName, webApp)
	if err != nil {
		return "", ctxerr.Wrap(ctx, err, "creating Android web app")
	}
	if created == nil || created.Name == "" {
		return "", ctxerr.New(ctx, "Android web app creation returned no package name")
	}
	appID := created.Name
	if idx := strings.LastIndex(appID, "/"); idx >= 0 {
		appID = appID[idx+1:]
	}
	if appID == "" {
		return "", ctxerr.New(ctx, "Android web app creation returned an empty package name")
	}
	return appID, nil
}
