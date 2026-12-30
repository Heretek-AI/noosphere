package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Heretek-AI/noosphere/pkg/file"
	"github.com/Heretek-AI/noosphere/server/authz"
	"github.com/Heretek-AI/noosphere/server/contexts/ctxerr"
	"github.com/Heretek-AI/noosphere/server/fleet"
	"github.com/Heretek-AI/noosphere/server/ptr"
	"github.com/google/uuid"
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
func (svc *Service) validateInstallerScripts(ctx context.Context, platform, extension, installScript, uninstallScript, postInstallScript string) error {
	return svc.validateScriptSet(ctx, platform, extension, installScript, uninstallScript, postInstallScript)
}

func (svc *Service) validateScriptSet(ctx context.Context, platform, extension, installScript, uninstallScript, postInstallScript string) error {
	errs := &fleet.InvalidArgumentError{}
	hasSyntaxErr := false
	validate := func(field, body string, isInstall bool) {
		if body == "" {
			return
		}
		if isInstall && strings.EqualFold(extension, "py") {
			if err := fleet.ValidateHostScriptContents(body, true); err != nil {
				errs.Append(field, "Script validation failed: "+err.Error())
				hasSyntaxErr = true
				return
			}
			kind, direct, err := fleet.ShebangInfo(body)
			if err != nil || !direct || kind != fleet.ShebangPython {
				errs.Append(field, `Script validation failed: Python scripts must start with a python shebang (for example, "#!/usr/bin/env python3").`)
				hasSyntaxErr = true
				return
			}
		} else if err := fleet.ValidateSoftwareInstallerScript(body, platform); err != nil {
			errs.Append(field, err.Error())
			hasSyntaxErr = true
			return
		}
		if err := fleet.ValidateFleetVariablesInScript(body); err != nil {
			msg := err.Error()
			if idx := strings.Index(msg, "Fleet variable "); idx >= 0 {
				msg = msg[idx:]
			}
			errs.Append(field, msg)
			return
		}
		if err := fleet.ValidateEmbeddedSecretsAndCustomHostVitals(ctx, svc.ds, []string{body}); err != nil {
			errs.Append(field, err.Error())
		}
	}
	validate("install script", installScript, true)
	validate("post-install script", postInstallScript, false)
	validate("uninstall script", uninstallScript, false)
	if errs.HasErrors() {
		if hasSyntaxErr {
			return errs.WithStatus(http.StatusBadRequest)
		}
		return errs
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
	if ext == "pkg" && meta.BundleIdentifier == "" {
		return nil, fleet.NewInvalidArgumentError("software", "Unable to extract necessary metadata.").WithStatus(http.StatusBadRequest)
	}
	return meta, nil
}

func applyExtractedInstallerMetadata(payload *fleet.UploadSoftwareInstallerPayload, meta *file.InstallerMetadata) error {
	if payload.Title == "" {
		payload.Title = meta.Name
	}
	if payload.Extension == "" {
		payload.Extension = meta.Extension
	}
	if payload.Title == "" {
		if strings.EqualFold(payload.Extension, "tar.gz") {
			payload.Title = payload.Filename
		} else {
			payload.Title = strings.TrimSuffix(payload.Filename, filepath.Ext(payload.Filename))
		}
	}
	if payload.Version == "" {
		payload.Version = meta.Version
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
	if len(meta.Platforms) > 0 && (payload.Platform == "" || payload.Extension == "ipa") {
		payload.Platform = string(meta.Platforms[0])
	} else if payload.Platform == "" {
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
		if payload.Extension == "pkg" && payload.BundleIdentifier != "" {
			source = "apps"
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

// substituteInstallerIdentifiers replaces the package and upgrade code
// placeholders in an installer script with safely quoted values.
func substituteInstallerIdentifiers(script, extension string, packageIDs []string, upgradeCode string) string {
	if script == "" {
		return ""
	}
	quoted := make([]string, 0, len(packageIDs))
	for _, id := range packageIDs {
		quoted = append(quoted, "'"+id+"'")
	}
	if len(quoted) > 0 {
		var replacement string
		switch extension {
		case "pkg":
			replacement = "(\n  " + strings.Join(quoted, "\n  ") + "\n)"
		case "msi":
			if len(quoted) > 1 {
				replacement = "@(" + strings.Join(quoted, ",") + ")"
			} else {
				replacement = quoted[0]
			}
		default:
			replacement = quoted[0]
		}
		script = file.PackageIDRegex.ReplaceAllString(script, replacement+"${suffix}")
	}
	if upgradeCode != "" {
		script = file.UpgradeCodeRegex.ReplaceAllString(script, "'"+upgradeCode+"'${suffix}")
	}
	return script
}

// finalizeSoftwareInstallerPayload applies Fleet's default install and uninstall
// scripts, enforces the .exe script requirement and package-identifier format,
// substitutes package placeholders, and validates the resulting scripts.
func (svc *Service) finalizeSoftwareInstallerPayload(ctx context.Context, payload *fleet.UploadSoftwareInstallerPayload) error {
	if payload == nil {
		return fleet.NewInvalidArgumentError("software", "installer payload is required").WithStatus(http.StatusBadRequest)
	}
	if err := file.ValidatePackageIdentifiers(payload.PackageIDs, payload.UpgradeCode); err != nil {
		return fleet.NewInvalidArgumentError("software", err.Error()).WithStatus(http.StatusBadRequest)
	}
	ext := strings.ToLower(payload.Extension)
	if payload.InstallScript == "" {
		switch ext {
		case "exe":
			return fleet.NewInvalidArgumentError("software", "Couldn't edit. Install script is required for .exe packages.").WithStatus(http.StatusBadRequest)
		case "pkg":
			if file.IsFleetdPkg(payload.PackageIDs) {
				payload.InstallScript = file.InstallPkgFleetdScript
			} else {
				payload.InstallScript = file.GetInstallScript(ext)
			}
		default:
			payload.InstallScript = file.GetInstallScript(ext)
		}
	}
	if payload.UninstallScript == "" {
		switch ext {
		case "exe":
			return fleet.NewInvalidArgumentError("software", "Couldn't edit. Uninstall script is required for .exe packages.").WithStatus(http.StatusBadRequest)
		case "msi":
			if payload.UpgradeCode != "" {
				payload.UninstallScript = file.UninstallMsiWithUpgradeCodeScript
			} else {
				payload.UninstallScript = file.GetUninstallScript(ext)
			}
		default:
			payload.UninstallScript = file.GetUninstallScript(ext)
		}
	}
	payload.InstallScript = substituteInstallerIdentifiers(payload.InstallScript, ext, payload.PackageIDs, payload.UpgradeCode)
	payload.UninstallScript = substituteInstallerIdentifiers(payload.UninstallScript, ext, payload.PackageIDs, payload.UpgradeCode)
	payload.PostInstallScript = substituteInstallerIdentifiers(payload.PostInstallScript, ext, payload.PackageIDs, payload.UpgradeCode)
	return svc.validateScriptSet(ctx, payload.Platform, payload.Extension, payload.InstallScript, payload.UninstallScript, payload.PostInstallScript)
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
			return nil, fleet.NewInvalidArgumentError("upload_id", "Direct upload isn't available").WithStatus(400)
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
	if payload.AutomaticInstall && !payload.FromMaintainedApp() && payload.AutomaticInstallQuery == "" {
		switch payload.Extension {
		case "pkg", "msi", "deb", "rpm":
		default:
			return nil, fleet.NewInvalidArgumentError("software", fmt.Sprintf("Couldn't add. Fleet can't create a policy to detect existing installations for .%s packages. Please add the software, add a custom policy, and enable the install software policy automation.", payload.Extension)).WithStatus(http.StatusBadRequest)
		}
	}
	if payload.Extension == "ipa" && payload.Platform == string(fleet.TVOSPlatform) && payload.SelfService {
		return nil, fleet.NewInvalidArgumentError("self_service", "Self-service isn't available for tvOS. Apple TVs have no end user interface to install from.").WithStatus(http.StatusUnprocessableEntity)
	}
	if payload.Extension == "ipa" && len(payload.Configuration) > 0 {
		if err := fleet.ValidateAppleAppConfiguration(payload.Configuration); err != nil {
			return nil, err
		}
	}
	if err := svc.finalizeSoftwareInstallerPayload(ctx, payload); err != nil {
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
	var installer *fleet.SoftwareInstaller
	if payload.Extension == "ipa" {
		installer, err = svc.ds.GetInHouseAppMetadataByTeamAndTitleID(ctx, payload.TeamID, titleID)
	} else {
		installer, err = svc.ds.GetSoftwareInstallerMetadataByTeamTitleAndInstallerID(ctx, payload.TeamID, titleID, installerID, true)
	}
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "get created software installer")
	}
	if payload.Extension == "ipa" {
		if err := wrapInstallerConfigurationForAPI(installer); err != nil {
			return nil, ctxerr.Wrap(ctx, err, "wrapping in-house app configuration for response")
		}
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
			TeamID:              payload.TeamID,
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
		if policy := payload.AddedAutomaticInstallPolicy; policy != nil {
			teamIDValue := int64(0)
			if payload.TeamID != nil {
				teamIDValue = int64(*payload.TeamID)
			}
			var policyTeamName *string
			if teamIDValue != 0 {
				policyTeamName = teamName
			}
			policyAct := fleet.ActivityTypeCreatedPolicy{
				ID:       policy.ID,
				Name:     policy.Name,
				TeamID:   &teamIDValue,
				TeamName: policyTeamName,
			}
			if err := svc.NewActivity(ctx, userFromContext(ctx), policyAct); err != nil {
				return nil, err
			}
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
	if host.Platform != "" && !fleet.IsAppleMDMOnlyPlatform(host.Platform) && !fleet.IsAndroidPlatform(host.Platform) &&
		(host.OrbitNodeKey == nil || *host.OrbitNodeKey == "") {
		return false, fleet.NewInvalidArgumentError("software", "Couldn't install. This host doesn't have fleetd installed. Deploy fleetd to install software.").WithStatus(http.StatusUnprocessableEntity)
	}
	pkgs, err := svc.ds.GetSoftwarePackagesByTeamAndTitleID(ctx, host.TeamID, titleID)
	if err != nil {
		return false, ctxerr.Wrap(ctx, err, "get software packages")
	}
	if len(pkgs) > 0 {
		var pkg *fleet.SoftwareInstaller
		platformMismatch := false
		hasSelfService := false
		hasLabelScope := false
		for _, candidate := range pkgs {
			if candidate.SelfService {
				hasSelfService = true
			}
			if candidate.Platform != "" && host.Platform != "" && !installerSupportsHostPlatform(candidate, host.Platform) {
				platformMismatch = true
				continue
			}
			if selfService && !candidate.SelfService {
				continue
			}
			if len(candidate.LabelsIncludeAny) > 0 || len(candidate.LabelsExcludeAny) > 0 || len(candidate.LabelsIncludeAll) > 0 {
				hasLabelScope = true
				included, err := svc.ds.GetIncludedHostIDMapForSoftwareInstaller(ctx, candidate.InstallerID)
				if err != nil {
					return false, ctxerr.Wrap(ctx, err, "get included hosts for software installer")
				}
				if _, ok := included[host.ID]; !ok {
					continue
				}
			}
			pkg = candidate
			break
		}
		if pkg == nil {
			switch {
			case platformMismatch:
				return false, fleet.NewInvalidArgumentError("software", "Couldn't install. This software isn't supported on this host's platform.").WithStatus(http.StatusBadRequest)
			case selfService && !hasSelfService:
				return false, fleet.NewInvalidArgumentError("software", "Couldn't install software. Software title is not available through self-service and is not available for self-service.").WithStatus(http.StatusBadRequest)
			case hasLabelScope:
				return false, fleet.NewInvalidArgumentError("software", "Couldn't install. Host isn't member of the labels defined for this software title.").WithStatus(http.StatusBadRequest)
			default:
				return false, fleet.NewInvalidArgumentError("software", "Couldn't install. This software isn't supported on this host's platform.").WithStatus(http.StatusBadRequest)
			}
		}
		if host.Platform != "" {
			pending, err := svc.hostHasPendingSoftwareActivity(ctx, host.ID, pkg.InstallerID, titleID)
			if err != nil {
				return false, err
			}
			if pending {
				return false, fleet.NewInvalidArgumentError("software", "Couldn't install software. Host already has a pending install/uninstall for this software title.").WithStatus(http.StatusBadRequest)
			}
			if err := svc.ds.ResetNonPolicyInstallAttempts(ctx, host.ID, pkg.InstallerID); err != nil {
				return false, ctxerr.Wrap(ctx, err, "reset non-policy software install attempts")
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

	inHouse, inHouseErr := svc.ds.GetInHouseAppMetadataByTeamAndTitleID(ctx, host.TeamID, titleID)
	if inHouseErr == nil {
		// An iOS .ipa is packaged once for both iOS and iPadOS, so a title for
		// either platform installs on either host family.
		sameApplePhoneFamily := (host.Platform == "ios" || host.Platform == "ipados") &&
			(inHouse.Platform == "ios" || inHouse.Platform == "ipados")
		if host.Platform != "" && inHouse.Platform != "" && host.Platform != inHouse.Platform && !sameApplePhoneFamily {
			return false, fleet.NewInvalidArgumentError("software", "Couldn't install. This software isn't available for this host's platform.").WithStatus(http.StatusBadRequest)
		}
		if selfService && !inHouse.SelfService {
			return false, fleet.NewInvalidArgumentError("software", "Couldn't install software. Software title is not available through self-service and is not available for self-service.").WithStatus(http.StatusBadRequest)
		}
		if len(inHouse.LabelsIncludeAny) > 0 || len(inHouse.LabelsExcludeAny) > 0 || len(inHouse.LabelsIncludeAll) > 0 {
			scoped, err := svc.ds.IsInHouseAppLabelScoped(ctx, inHouse.InstallerID, host.ID)
			if err != nil {
				return false, ctxerr.Wrap(ctx, err, "check in-house app label scope")
			}
			if !scoped {
				if selfService {
					return false, fleet.NewInvalidArgumentError("software", "Couldn't install. This software is not available for this host.").WithStatus(http.StatusBadRequest)
				}
				return false, fleet.NewInvalidArgumentError("software", "Couldn't install. Host isn't member of the labels defined for this software title.").WithStatus(http.StatusBadRequest)
			}
		}
		opts := fleet.HostSoftwareInstallOptions{SelfService: selfService, WithRetries: true}
		if user := userFromContext(ctx); user != nil && !selfService {
			id := user.ID
			opts.UserID = &id
		}
		if err := svc.ds.InsertHostInHouseAppInstall(ctx, host.ID, inHouse.InstallerID, titleID, uuid.NewString(), opts); err != nil {
			return false, err
		}
		return true, nil
	} else if !fleet.IsNotFound(inHouseErr) {
		return false, ctxerr.Wrap(ctx, inHouseErr, "get in-house app title")
	}

	hostVersions, err := svc.ds.ListHostAppStoreAppVersions(ctx, host)
	if err != nil {
		return false, ctxerr.Wrap(ctx, err, "list host App Store app versions")
	}
	hostVersion, ok := hostVersions[titleID]
	if !ok {
		return false, fleet.NewInvalidArgumentError("software", "Couldn't install software. Software title is not available for install. Please add software package or App Store app to install.").WithStatus(http.StatusBadRequest)
	}
	versions, err := svc.ds.GetAppStoreAppVersionsByTeamAndTitleID(ctx, ptr.ValOrZero(host.TeamID), titleID)
	if err != nil {
		if fleet.IsNotFound(err) {
			return false, fleet.NewInvalidArgumentError("software", "Couldn't install software. Software title is not available for install. Please add software package or App Store app to install.").WithStatus(http.StatusBadRequest)
		}
		return false, ctxerr.Wrap(ctx, err, "get App Store app versions")
	}
	var appMeta *fleet.VPPAppStoreApp
	for _, v := range versions {
		if v.VPPAppsTeamsID == hostVersion.VPPAppTeamID {
			appMeta = v
			break
		}
	}
	if appMeta == nil {
		return false, fleet.NewInvalidArgumentError("software", "Couldn't install software. Software title is not available for install. Please add software package or App Store app to install.").WithStatus(http.StatusBadRequest)
	}
	if selfService && !appMeta.SelfService {
		return false, fleet.NewInvalidArgumentError("software", "Couldn't install software. Software title is not available through self-service and is not available for self-service.").WithStatus(http.StatusBadRequest)
	}
	if !hostVersion.InScope {
		if selfService {
			return false, fleet.NewInvalidArgumentError("software", "Couldn't install. This software is not available for this host.").WithStatus(http.StatusBadRequest)
		}
		return false, fleet.NewInvalidArgumentError("software", "Couldn't install. This host isn't a member of the labels defined for this software title.").WithStatus(http.StatusBadRequest)
	}
	vppApp, err := svc.ds.GetVPPAppByTeamAndTitleID(ctx, host.TeamID, titleID, appMeta.VPPAppsTeamsID)
	if err != nil {
		return false, ctxerr.Wrap(ctx, err, "get App Store app")
	}
	vppApp.Name = appMeta.Name
	vppApp.LatestVersion = appMeta.LatestVersion
	vppApp.Configuration = appMeta.Configuration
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

// installerSupportsHostPlatform reports whether a package can be installed on
// a host platform. Script packages are cross-platform where their interpreter
// is available (.sh and .py on macOS/Linux, .ps1 on Windows).
func installerSupportsHostPlatform(pkg *fleet.SoftwareInstaller, hostPlatform string) bool {
	hostPlatform = fleet.PlatformFromHost(hostPlatform)
	if pkg.Platform == hostPlatform {
		return true
	}
	if fleet.IsScriptPackage(pkg.Extension) {
		return slices.Contains(fleet.AllowedSetupExperiencePlatforms(pkg.Extension, pkg.Platform), hostPlatform)
	}
	return false
}

// hostHasPendingSoftwareActivity reports whether the host has a queued or
// active software install/uninstall for the package's title.
func (svc *Service) hostHasPendingSoftwareActivity(ctx context.Context, hostID, softwareInstallerID, titleID uint) (bool, error) {
	pending, err := svc.ds.HostHasPendingSoftwareActivity(ctx, hostID, softwareInstallerID, titleID)
	if err != nil {
		return false, ctxerr.Wrap(ctx, err, "check pending software activity")
	}
	return pending, nil
}
