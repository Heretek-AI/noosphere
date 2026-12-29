package service

import (
	"context"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/Heretek-AI/noosphere/pkg/file"
	"github.com/Heretek-AI/noosphere/server/authz"
	"github.com/Heretek-AI/noosphere/server/contexts/ctxerr"
	"github.com/Heretek-AI/noosphere/server/fleet"
)

const softwareInstallerTokenKeyPrefix = "software_installer_token:"

func (svc *Service) labelsScopeForSoftware(ctx context.Context, teamID *uint, includeAny, excludeAny, includeAll []string) (*fleet.LabelIdentsWithScope, error) {
	if len(includeAny) == 0 && len(excludeAny) == 0 && len(includeAll) == 0 {
		return &fleet.LabelIdentsWithScope{}, nil
	}
	return svc.validateSoftwareLabelPayload(ctx, teamID, includeAny, excludeAny, includeAll)
}

func (svc *Service) softwareInstallerTeamName(ctx context.Context, teamID *uint) (*string, error) {
	if teamID == nil || *teamID == 0 {
		return nil, nil
	}
	tm, err := svc.ds.TeamLite(ctx, *teamID)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "get fleet name")
	}
	return &tm.Name, nil
}

func activityTeamID(teamID *uint) *uint {
	if teamID != nil && *teamID == 0 {
		return nil
	}
	return teamID
}

// validateInstallerScripts validates the merged install/uninstall/post-install
// scripts for a software package. Empty scripts mean "no script" and are valid.
func (svc *Service) validateInstallerScripts(ctx context.Context, platform string, scripts ...string) error {
	var nonEmpty []string
	for _, script := range scripts {
		if script == "" {
			continue
		}
		nonEmpty = append(nonEmpty, script)
		if err := fleet.ValidateSoftwareInstallerScript(script, platform); err != nil {
			return fleet.NewInvalidArgumentError("software", err.Error()).WithStatus(400)
		}
		if err := fleet.ValidateFleetVariablesInScript(script); err != nil {
			return err
		}
	}
	if len(nonEmpty) == 0 {
		return nil
	}
	if err := fleet.ValidateEmbeddedSecretsAndCustomHostVitals(ctx, svc.ds, nonEmpty); err != nil {
		return fleet.NewInvalidArgumentError("script", err.Error())
	}
	return nil
}

// extractInstallerMetadata reads an uploaded package. Script packages (.sh,
// .ps1, .py) have their contents become the install script instead of carrying
// embedded installer metadata.
func (svc *Service) extractInstallerMetadata(
	ctx context.Context,
	payload *fleet.UploadSoftwareInstallerPayload,
	tfr *fleet.TempFileReader,
) (*file.InstallerMetadata, error) {
	ext := strings.TrimPrefix(strings.ToLower(filepath.Ext(payload.Filename)), ".")
	if ext == "" {
		return nil, fleet.NewInvalidArgumentError("software", "Couldn't add. Unsupported installer file type.").WithStatus(400)
	}
	if fleet.IsScriptPackage(ext) {
		contents, err := io.ReadAll(tfr)
		if err != nil {
			return nil, ctxerr.Wrap(ctx, err, "read script package")
		}
		if err := tfr.Rewind(); err != nil {
			return nil, ctxerr.Wrap(ctx, err, "rewind script package")
		}
		payload.InstallScript = string(contents)
		title := payload.Title
		if title == "" {
			title = strings.TrimSuffix(payload.Filename, filepath.Ext(payload.Filename))
			payload.Title = title
		}
		return &file.InstallerMetadata{Name: title, Extension: ext}, nil
	}
	meta, err := file.ExtractInstallerMetadata(tfr)
	if err != nil {
		if errors.Is(err, file.ErrUnsupportedType) || errors.Is(err, file.ErrInvalidInstaller) || errors.Is(err, file.ErrInvalidTarball) {
			return nil, fleet.NewInvalidArgumentError("software", "Couldn't add. The file is not a supported or valid installer.").WithStatus(400)
		}
		return nil, ctxerr.Wrap(ctx, err, "extract installer metadata")
	}
	if meta == nil {
		return nil, fleet.NewInvalidArgumentError("software", "Couldn't add. The file is not a supported installer.").WithStatus(400)
	}
	if meta.Extension == "" {
		meta.Extension = ext
	}
	if err := tfr.Rewind(); err != nil {
		return nil, ctxerr.Wrap(ctx, err, "rewind installer")
	}
	return meta, nil
}

func applyExtractedInstallerMetadata(payload *fleet.UploadSoftwareInstallerPayload, meta *file.InstallerMetadata) error {
	if payload.Title == "" {
		payload.Title = meta.Name
	}
	if payload.Title == "" {
		payload.Title = strings.TrimSuffix(payload.Filename, filepath.Ext(payload.Filename))
	}
	if payload.Version == "" {
		payload.Version = meta.Version
	}
	if payload.Extension == "" {
		payload.Extension = meta.Extension
	}
	if payload.BundleIdentifier == "" {
		payload.BundleIdentifier = meta.BundleIdentifier
	}
	if len(payload.PackageIDs) == 0 {
		payload.PackageIDs = meta.PackageIDs
	}
	if payload.UpgradeCode == "" {
		payload.UpgradeCode = meta.UpgradeCode
	}
	if payload.Platform == "" {
		platform, err := fleet.SoftwareInstallerPlatformFromExtension(payload.Extension)
		if err != nil {
			return fleet.NewInvalidArgumentError("software", err.Error()).WithStatus(400)
		}
		payload.Platform = platform
	} else {
		payload.Platform = fleet.CanonicalPlatform(payload.Platform)
	}
	if payload.Source == "" {
		source, err := fleet.SofwareInstallerSourceFromExtensionAndName(payload.Extension, payload.Filename)
		if err != nil {
			return fleet.NewInvalidArgumentError("software", err.Error()).WithStatus(400)
		}
		payload.Source = source
	}
	return nil
}

func activityLabelsFromInstaller(inst *fleet.SoftwareInstaller) (includeAny, excludeAny, includeAll []fleet.ActivitySoftwareLabel) {
	if inst == nil {
		return nil, nil, nil
	}
	convert := func(in []fleet.SoftwareScopeLabel) []fleet.ActivitySoftwareLabel {
		if len(in) == 0 {
			return nil
		}
		out := make([]fleet.ActivitySoftwareLabel, 0, len(in))
		for _, l := range in {
			out = append(out, fleet.ActivitySoftwareLabel{Name: l.LabelName, ID: l.LabelID})
		}
		return out
	}
	return convert(inst.LabelsIncludeAny), convert(inst.LabelsExcludeAny), convert(inst.LabelsIncludeAll)
}

func (svc *Service) installerFromUploadPayload(ctx context.Context, payload *fleet.UploadSoftwareInstallerPayload) (*fleet.SoftwareInstaller, error) {
	if svc.softwareInstallStore == nil {
		return nil, ctxerr.New(ctx, "software installer store is not configured")
	}
	if payload.InstallerFile == nil {
		if payload.StagedUploadID == "" {
			return nil, fleet.NewInvalidArgumentError("software", "software file is required").WithStatus(400)
		}
		if svc.stagedUploadStore == nil {
			return nil, fleet.NewInvalidArgumentError("upload_id", "Staged uploads are not enabled").WithStatus(400)
		}
		rc, _, err := svc.stagedUploadStore.Get(ctx, payload.StagedUploadID)
		if err != nil {
			return nil, fleet.NewInvalidArgumentError("upload_id", "Upload not found").WithStatus(400)
		}
		tfr, err := fleet.NewTempFileReader(rc, nil)
		_ = rc.Close()
		if err != nil {
			return nil, ctxerr.Wrap(ctx, err, "read staged upload")
		}
		payload.InstallerFile = tfr
		defer tfr.Close()
	}
	if payload.Filename == "" {
		return nil, fleet.NewInvalidArgumentError("software", "filename is required").WithStatus(400)
	}
	if payload.FromMaintainedApp() && payload.Extension != "" {
		// Fleet-maintained apps carry their metadata in the signed catalog
		// manifest; their installer formats (dmg, zip, exe, ...) don't always
		// have extractable package metadata.
		meta := &file.InstallerMetadata{
			Name:             payload.Title,
			Version:          payload.Version,
			Extension:        payload.Extension,
			BundleIdentifier: payload.BundleIdentifier,
			PackageIDs:       payload.PackageIDs,
			UpgradeCode:      payload.UpgradeCode,
		}
		if err := applyExtractedInstallerMetadata(payload, meta); err != nil {
			return nil, err
		}
	} else {
		meta, err := svc.extractInstallerMetadata(ctx, payload, payload.InstallerFile)
		if err != nil {
			return nil, err
		}
		if err := applyExtractedInstallerMetadata(payload, meta); err != nil {
			return nil, err
		}
	}
	if err := svc.validateInstallerScripts(ctx, payload.Platform, payload.InstallScript, payload.PostInstallScript, payload.UninstallScript); err != nil {
		return nil, err
	}
	labelsScope, err := svc.labelsScopeForSoftware(ctx, payload.TeamID, payload.LabelsIncludeAny, payload.LabelsExcludeAny, payload.LabelsIncludeAll)
	if err != nil {
		return nil, err
	}
	payload.ValidatedLabels = labelsScope
	if payload.Categories != nil {
		ids, err := svc.vppCategoryIDs(ctx, payload.TeamID, payload.Categories)
		if err != nil {
			return nil, err
		}
		payload.CategoryIDs = ids
	}
	sha, err := file.SHA256FromTempFileReader(payload.InstallerFile)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "hash installer")
	}
	payload.StorageID = sha
	exists, err := svc.softwareInstallStore.Exists(ctx, sha)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "check installer store")
	}
	if !exists {
		if err := payload.InstallerFile.Rewind(); err != nil {
			return nil, ctxerr.Wrap(ctx, err, "rewind installer")
		}
		if err := svc.softwareInstallStore.Put(ctx, sha, payload.InstallerFile); err != nil {
			return nil, ctxerr.Wrap(ctx, err, "store installer")
		}
	}
	if user := userFromContext(ctx); user != nil {
		payload.UserID = user.ID
	}
	installerID, titleID, err := svc.ds.MatchOrCreateSoftwareInstaller(ctx, payload)
	if err != nil {
		return nil, err
	}
	if payload.StagedUploadID != "" && svc.stagedUploadStore != nil {
		_ = svc.stagedUploadStore.Delete(ctx, payload.StagedUploadID)
	}
	installer, err := svc.ds.GetSoftwareInstallerMetadataByTeamTitleAndInstallerID(ctx, payload.TeamID, titleID, installerID, true)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "get created software installer")
	}
	if svc.activitySvc != nil {
		teamName, err := svc.softwareInstallerTeamName(ctx, payload.TeamID)
		if err != nil {
			return nil, err
		}
		incAny, excAny, incAll := activityLabelsFromScope(labelsScope)
		act := fleet.ActivityTypeAddedSoftware{
			SoftwareTitle:       payload.Title,
			SoftwarePackage:     payload.Filename,
			TeamName:            teamName,
			TeamID:              activityTeamID(payload.TeamID),
			SelfService:         payload.SelfService,
			SoftwareTitleID:     titleID,
			SoftwareDisplayName: installer.DisplayName,
			LabelsIncludeAny:    incAny,
			LabelsExcludeAny:    excAny,
			LabelsIncludeAll:    incAll,
		}
		if err := svc.NewActivity(ctx, userFromContext(ctx), act); err != nil {
			return nil, err
		}
	}
	return installer, nil
}

func (svc *Service) updateInstallerActivity(
	ctx context.Context,
	installer *fleet.SoftwareInstaller,
	titleID uint,
	teamID *uint,
	pinnedVersion *string,
) *fleet.ActivityTypeEditedSoftware {
	teamName, _ := svc.softwareInstallerTeamName(ctx, teamID)
	incAny, excAny, incAll := activityLabelsFromInstaller(installer)
	filename := installer.Name
	return &fleet.ActivityTypeEditedSoftware{
		SoftwareTitle:       installer.SoftwareTitle,
		SoftwarePackage:     &filename,
		TeamName:            teamName,
		TeamID:              activityTeamID(teamID),
		SelfService:         installer.SelfService,
		SoftwareIconURL:     nil,
		LabelsIncludeAny:    incAny,
		LabelsExcludeAny:    excAny,
		LabelsIncludeAll:    incAll,
		SoftwareTitleID:     titleID,
		SoftwareDisplayName: installer.DisplayName,
		PinnedVersion:       pinnedVersion,
	}
}

func userFromContext(ctx context.Context) *fleet.User {
	return authz.UserFromContext(ctx)
}

// installSoftwareTitleForHost queues an install for either a software package
// or a VPP/Microsoft Store app, enforcing self-service and label scoping.
func (svc *Service) installSoftwareTitleForHost(ctx context.Context, host *fleet.Host, titleID uint, selfService bool) (bool, error) {
	if host == nil {
		return false, fleet.NewInvalidArgumentError("host", "host is required").WithStatus(400)
	}
	pkgs, err := svc.ds.GetSoftwarePackagesByTeamAndTitleID(ctx, host.TeamID, titleID)
	if err != nil {
		return false, ctxerr.Wrap(ctx, err, "get software packages")
	}
	if len(pkgs) > 0 {
		pkg := pkgs[0]
		if selfService {
			found := false
			for _, p := range pkgs {
				if p.SelfService {
					pkg = p
					found = true
					break
				}
			}
			if !found {
				return false, fleet.NewInvalidArgumentError("software", "Couldn't install software. This software title is not available for self-service.").WithStatus(http.StatusBadRequest)
			}
		}
		if len(pkg.LabelsIncludeAny) > 0 || len(pkg.LabelsExcludeAny) > 0 || len(pkg.LabelsIncludeAll) > 0 {
			included, err := svc.ds.GetIncludedHostIDMapForSoftwareInstaller(ctx, pkg.InstallerID)
			if err != nil {
				return false, ctxerr.Wrap(ctx, err, "get included hosts for software installer")
			}
			if _, ok := included[host.ID]; !ok {
				return false, fleet.NewInvalidArgumentError("software", "Couldn't install. Host isn't member of the labels defined for this software title.").WithStatus(http.StatusBadRequest)
			}
		}
		opts := fleet.HostSoftwareInstallOptions{SelfService: selfService, WithRetries: true}
		if user := userFromContext(ctx); user != nil && !selfService {
			id := user.ID
			opts.UserID = &id
		}
		if _, err := svc.ds.InsertSoftwareInstallRequest(ctx, host.ID, pkg.InstallerID, opts); err != nil {
			return false, err
		}
		return true, nil
	}

	appMeta, err := svc.ds.GetVPPAppMetadataByTeamAndTitleID(ctx, host.TeamID, titleID)
	if err != nil {
		if fleet.IsNotFound(err) {
			return false, fleet.NewInvalidArgumentError("software", "Couldn't install software. Software title is not available for install. Please add software package or App Store app to install.").WithStatus(http.StatusBadRequest)
		}
		return false, ctxerr.Wrap(ctx, err, "get App Store app title")
	}
	if selfService && !appMeta.SelfService {
		return false, fleet.NewInvalidArgumentError("software", "Couldn't install software. This software title is not available for self-service.").WithStatus(http.StatusBadRequest)
	}
	vppApp, err := svc.ds.GetVPPAppByTeamAndTitleID(ctx, host.TeamID, titleID, appMeta.VPPAppsTeamsID)
	if err != nil {
		return false, ctxerr.Wrap(ctx, err, "get App Store app")
	}
	vppApp.Name = appMeta.Name
	vppApp.LatestVersion = appMeta.LatestVersion
	if appMeta.VPPTokenID != nil {
		vppApp.VPPTokenID = appMeta.VPPTokenID
	}
	opts := fleet.HostSoftwareInstallOptions{SelfService: selfService, WithRetries: true}
	if user := userFromContext(ctx); user != nil && !selfService {
		id := user.ID
		opts.UserID = &id
	}
	if _, err := svc.InstallVPPAppPostValidation(ctx, host, vppApp, opts); err != nil {
		return false, err
	}
	return true, nil
}

func activityLabelsFromVPP(includeAny, excludeAny, includeAll []fleet.SoftwareScopeLabel) ([]fleet.ActivitySoftwareLabel, []fleet.ActivitySoftwareLabel, []fleet.ActivitySoftwareLabel) {
	convert := func(in []fleet.SoftwareScopeLabel) []fleet.ActivitySoftwareLabel {
		if len(in) == 0 {
			return nil
		}
		out := make([]fleet.ActivitySoftwareLabel, 0, len(in))
		for _, l := range in {
			out = append(out, fleet.ActivitySoftwareLabel{Name: l.LabelName, ID: l.LabelID})
		}
		return out
	}
	return convert(includeAny), convert(excludeAny), convert(includeAll)
}
