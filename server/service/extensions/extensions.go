// Package extensions holds the MIT-clean replacements for the deleted
// proprietary service extensions. Feature behavior is rebuilt in the
// corresponding clean-room milestones; the wrappers here keep the server
// wiring compiling and provide FOSS defaults for the enterprise override
// hooks so unlocked paths behave sensibly without a license.
package extensions

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/Heretek-AI/noosphere/pkg/file"
	"github.com/Heretek-AI/noosphere/pkg/fleethttp"
	"github.com/Heretek-AI/noosphere/pkg/optjson"
	"github.com/Heretek-AI/noosphere/server/authz"
	"github.com/Heretek-AI/noosphere/server/contexts/ctxerr"
	"github.com/Heretek-AI/noosphere/server/contexts/viewer"
	"github.com/Heretek-AI/noosphere/server/dev_mode"
	"github.com/Heretek-AI/noosphere/server/fleet"
	fleetmdm "github.com/Heretek-AI/noosphere/server/mdm"
	"github.com/Heretek-AI/noosphere/server/mdm/apple/mobileconfig"
	maintained_apps "github.com/Heretek-AI/noosphere/server/mdm/maintainedapps"
	"github.com/Heretek-AI/noosphere/server/microsoft/msgraph"
	"github.com/Heretek-AI/noosphere/server/worker"
	"github.com/google/uuid"
)

// NewService wraps svc with the extended service implementation. Until the
// clean-room feature packages land, it installs MIT-clean default enterprise
// overrides (team lookups, team MDM disk encryption/host name templates, and
// no-op defaults for unimplemented hooks) and returns svc unchanged.
func NewService(svc fleet.Service, args ...any) (fleet.Service, error) {
	if svc == nil {
		return nil, nil
	}
	var ds fleet.Datastore
	for _, arg := range args {
		if d, ok := arg.(fleet.Datastore); ok && d != nil {
			ds = d
			break
		}
	}
	if ds == nil {
		return svc, nil
	}
	// The file storage interfaces are structurally identical, so they must be
	// matched by their fixed argument position rather than by type assertion.
	if len(args) > 8 {
		if store, ok := args[8].(fleet.SoftwareInstallerStore); ok && store != nil {
			if setter, ok := svc.(interface {
				SetSoftwareInstallerStore(fleet.SoftwareInstallerStore)
			}); ok {
				setter.SetSoftwareInstallerStore(store)
			}
		}
	}
	if len(args) > 9 {
		if store, ok := args[9].(fleet.MDMBootstrapPackageStore); ok && store != nil {
			if setter, ok := svc.(interface {
				SetBootstrapPackageStore(fleet.MDMBootstrapPackageStore)
			}); ok {
				setter.SetBootstrapPackageStore(store)
			}
		}
	}
	if len(args) > 10 {
		if store, ok := args[10].(fleet.SoftwareTitleIconStore); ok && store != nil {
			if setter, ok := svc.(interface {
				SetSoftwareTitleIconStore(fleet.SoftwareTitleIconStore)
			}); ok {
				setter.SetSoftwareTitleIconStore(store)
			}
		}
	}
	if len(args) > 11 {
		if store, ok := args[11].(fleet.StagedUploadStore); ok && store != nil {
			if setter, ok := svc.(interface {
				SetStagedUploadStore(fleet.StagedUploadStore)
			}); ok {
				setter.SetStagedUploadStore(store)
			}
		}
	}
	for _, arg := range args {
		if s, ok := arg.(fleet.EJBCAService); ok && s != nil {
			if setter, ok := svc.(interface{ SetEJBCAService(fleet.EJBCAService) }); ok {
				setter.SetEJBCAService(s)
			}
		}
		if s, ok := arg.(fleet.SCEPEnrollmentClient); ok && s != nil {
			if setter, ok := svc.(interface {
				SetSCEPEnrollmentClient(fleet.SCEPEnrollmentClient)
			}); ok {
				setter.SetSCEPEnrollmentClient(s)
			}
		}
		if s, ok := arg.(fleet.ESTService); ok && s != nil {
			if setter, ok := svc.(interface{ SetESTService(fleet.ESTService) }); ok {
				setter.SetESTService(s)
			}
		}
		if s, ok := arg.(fleet.GoogleCASService); ok && s != nil {
			if setter, ok := svc.(interface{ SetGoogleCASService(fleet.GoogleCASService) }); ok {
				setter.SetGoogleCASService(s)
			}
		}
		if factory, ok := arg.(msgraph.ClientFactory); ok && factory != nil {
			if setter, ok := svc.(interface {
				SetMicrosoftGraphClientFactory(msgraph.ClientFactory)
			}); ok {
				setter.SetMicrosoftGraphClientFactory(factory)
			}
		}
		if store, ok := arg.(fleet.PSSONonceStore); ok && store != nil {
			if setter, ok := svc.(interface {
				SetPSSONonceStore(fleet.PSSONonceStore)
			}); ok {
				setter.SetPSSONonceStore(store)
			}
		}
		if lock, ok := arg.(fleet.Lock); ok && lock != nil {
			if setter, ok := svc.(interface {
				SetDistributedLock(fleet.Lock)
			}); ok {
				setter.SetDistributedLock(lock)
			}
		}
	}

	applyHostNameTemplateChange := func(ctx context.Context, teamID *uint, teamName *string, nameTemplate string) error {
		if nameTemplate == "" {
			if err := ds.DeleteHostDeviceNameEnforcementForTeam(ctx, teamID); err != nil {
				return err
			}
		} else {
			if err := ds.BulkUpsertHostDeviceNameEnforcement(ctx, teamID); err != nil {
				return err
			}
		}
		var tmpl *string
		if nameTemplate != "" {
			tmpl = &nameTemplate
		}
		var user *fleet.User
		if v, ok := viewer.FromContext(ctx); ok {
			user = v.User
		}
		return svc.NewActivity(ctx, user, fleet.ActivityTypeEditedHostNameTemplate{
			FleetID:          teamID,
			FleetName:        teamName,
			HostNameTemplate: tmpl,
		})
	}

	reconcileFileVaultProfile := func(ctx context.Context, teamID *uint) error {
		var cfg fleet.DiskEncryptionConfig
		if teamID == nil {
			appConfig, err := ds.AppConfig(ctx)
			if err != nil {
				return err
			}
			cfg = appConfig.MDM.DiskEncryptionConfig()
		} else {
			teamMDM, err := ds.TeamMDMConfig(ctx, *teamID)
			if err != nil {
				return err
			}
			cfg = teamMDM.DiskEncryptionConfig()
		}

		if !cfg.MacOSEnabled && !cfg.MacOSEscrowEnabled {
			return ds.DeleteMDMAppleConfigProfileByTeamAndIdentifier(ctx, teamID, mobileconfig.FleetFileVaultPayloadIdentifier)
		}

		profile := fleet.MDMAppleConfigProfile{
			TeamID:                         teamID,
			Identifier:                     mobileconfig.FleetFileVaultPayloadIdentifier,
			Name:                           fleetmdm.FleetFileVaultProfileName,
			Scope:                          fleet.PayloadScopeSystem,
			Mobileconfig:                   buildFleetFileVaultMobileconfig(cfg),
			HasFileVaultPayload:            cfg.MacOSEnabled,
			HasFDERecoveryKeyEscrowPayload: cfg.MacOSEscrowEnabled,
		}
		return ds.UpsertMDMAppleFleetConfigProfile(ctx, profile)
	}

	svc.SetEnterpriseOverrides(fleet.EnterpriseOverrides{
		HostFeatures: func(ctx context.Context, host *fleet.Host) (*fleet.Features, error) {
			if host != nil && host.TeamID != nil {
				return ds.TeamFeatures(ctx, *host.TeamID)
			}
			appConfig, err := ds.AppConfig(ctx)
			if err != nil {
				return nil, err
			}
			return &appConfig.Features, nil
		},
		TeamByIDOrName: func(ctx context.Context, id *uint, name *string) (*fleet.Team, error) {
			if id != nil && *id > 0 {
				return ds.TeamWithExtras(ctx, *id)
			}
			if name != nil && *name != "" {
				return ds.TeamByName(ctx, *name)
			}
			return nil, ctxerr.New(ctx, "team id or name is required")
		},
		UpdateTeamMDMDiskEncryption: func(ctx context.Context, tm *fleet.Team, changes fleet.DiskEncryptionSettingsChanges, requireBitLockerPIN *bool) error {
			if tm == nil {
				return ctxerr.New(ctx, "nil team")
			}
			oldConfig := tm.Config.MDM.DiskEncryptionConfig()
			changed := false
			apply := func(dst *optjson.Bool, v *bool) bool {
				if v == nil || dst.Value == *v {
					return false
				}
				*dst = optjson.SetBool(*v)
				changed = true
				return true
			}
			macOSChanged := apply(&tm.Config.MDM.MacOSSettings.EnableDiskEncryption, changes.MacOSEnable)
			macOSChanged = apply(&tm.Config.MDM.MacOSSettings.EnableEscrowDiskEncryptionKey, changes.MacOSEscrow) || macOSChanged
			windowsChanged := apply(&tm.Config.MDM.WindowsSettings.EnableDiskEncryption, changes.WindowsEnable)
			linuxChanged := apply(&tm.Config.MDM.LinuxSettings.EnableEscrowDiskEncryptionKey, changes.LinuxEscrow)
			if requireBitLockerPIN != nil {
				if tm.Config.MDM.DiskEncryptionConfig().BitLockerPINRequired != *requireBitLockerPIN {
					windowsChanged = true
					changed = true
				}
				tm.Config.MDM.RequireBitLockerPIN = *requireBitLockerPIN
				tm.Config.MDM.WindowsSettings.RequireBitLockerPIN = optjson.SetBool(*requireBitLockerPIN)
			}
			if !changed {
				return nil
			}
			newConfig := tm.Config.MDM.DiskEncryptionConfig()
			if field, msg := fleet.BitLockerPINRequirementError(oldConfig.WindowsEnabled, newConfig); msg != "" {
				return ctxerr.Wrap(ctx, fleet.NewInvalidArgumentError(field, msg))
			}
			if _, msg, err := fleet.DiskEncryptionSettingsConflict(ctx, ds, tm.ID, oldConfig, newConfig); err != nil {
				return ctxerr.Wrap(ctx, err, "check custom disk encryption profiles")
			} else if msg != "" {
				return ctxerr.Wrap(ctx, &fleet.BadRequestError{Message: msg})
			}
			tm.Config.MDM.EnableDiskEncryption = newConfig.MacOSEnabled && newConfig.MacOSEscrowEnabled &&
				newConfig.WindowsEnabled && newConfig.LinuxEscrowEnabled
			if _, err := ds.SaveTeam(ctx, tm); err != nil {
				return err
			}
			if macOSChanged {
				appCfg, err := ds.AppConfig(ctx)
				if err != nil {
					return ctxerr.Wrap(ctx, err, "get app config for team filevault reconcile")
				}
				if appCfg.MDM.EnabledAndConfigured {
					if err := reconcileFileVaultProfile(ctx, &tm.ID); err != nil {
						return ctxerr.Wrap(ctx, err, "reconcile team filevault profile")
					}
				}
			}
			teamID := tm.ID
			teamName := tm.Name
			for _, pc := range []struct {
				platform string
				changed  bool
			}{
				{"macos", macOSChanged},
				{"windows", windowsChanged},
				{"linux", linuxChanged},
			} {
				if !pc.changed {
					continue
				}
				if err := svc.NewActivity(ctx, authz.UserFromContext(ctx), fleet.ActivityTypeEditedDiskEncryptionSettings{
					FleetID:   &teamID,
					FleetName: &teamName,
					Platform:  pc.platform,
				}); err != nil {
					return ctxerr.Wrap(ctx, err, "create activity for team disk encryption settings")
				}
			}
			return nil
		},
		UpdateTeamMDMHostNameTemplate: func(ctx context.Context, tm *fleet.Team, nameTemplate string) error {
			if tm == nil {
				return ctxerr.New(ctx, "nil team")
			}
			if tm.Config.MDM.HostNameTemplate == nameTemplate {
				return nil
			}
			tm.Config.MDM.HostNameTemplate = nameTemplate
			if _, err := ds.SaveTeam(ctx, tm); err != nil {
				return err
			}
			teamID := tm.ID
			teamName := tm.Name
			return applyHostNameTemplateChange(ctx, &teamID, &teamName, nameTemplate)
		},
		ApplyHostNameTemplateChange: func(ctx context.Context, team *fleet.Team, nameTemplate string) error {
			if team == nil {
				return applyHostNameTemplateChange(ctx, nil, nil, nameTemplate)
			}
			teamID := team.ID
			teamName := team.Name
			return applyHostNameTemplateChange(ctx, &teamID, &teamName, nameTemplate)
		},
		MDMAppleReconcileFileVaultProfile: reconcileFileVaultProfile,
		DeleteMDMAppleSetupAssistant: func(ctx context.Context, teamID *uint) error {
			return svc.DeleteMDMAppleSetupAssistant(ctx, teamID)
		},
		MDMAppleSyncDEPProfiles: func(ctx context.Context) error {
			job, err := worker.NewMacosSetupAssistantJob(worker.MacosSetupAssistantUpdateAllProfiles, nil)
			if err != nil {
				return err
			}
			_, err = ds.NewJob(ctx, job)
			return err
		},
		DeleteMDMAppleBootstrapPackage: func(ctx context.Context, teamID *uint, dryRun bool) error {
			return svc.DeleteMDMAppleBootstrapPackage(ctx, teamID, dryRun)
		},
		MDMWindowsEnableOSUpdates: func(ctx context.Context, teamID *uint, updates fleet.WindowsUpdates) error {
			return applyWindowsOSUpdatesProfile(ctx, ds, teamID, updates)
		},
		MDMWindowsDisableOSUpdates: func(ctx context.Context, teamID *uint) error {
			return applyWindowsOSUpdatesProfile(ctx, ds, teamID, fleet.WindowsUpdates{})
		},
		MDMAppleEditedAppleOSUpdates: func(ctx context.Context, teamID *uint, appleDevice fleet.AppleDevice, updates fleet.AppleOSUpdateSettings) error {
			return applyAppleOSUpdatesDeclaration(ctx, ds, teamID, appleDevice, updates)
		},
		SetupExperienceNextStep: func(ctx context.Context, host *fleet.Host) (bool, error) {
			return svc.SetupExperienceNextStep(ctx, host)
		},
		CheckCanInstallVPPApps: func(ctx context.Context, appleDevice bool, host *fleet.Host) error {
			return svc.CheckCanInstallVPPApps(ctx, appleDevice, host)
		},
		InstallVPPAppPostValidation: func(ctx context.Context, host *fleet.Host, vppApp *fleet.VPPApp, opts fleet.HostSoftwareInstallOptions) (string, error) {
			return svc.InstallVPPAppPostValidation(ctx, host, vppApp, opts)
		},
		VerifyAppleAccountProvisioning: verifyAppleAccountProvisioning,
	})
	return svc, nil
}

func buildFleetFileVaultMobileconfig(cfg fleet.DiskEncryptionConfig) mobileconfig.Mobileconfig {
	var payloads string
	if cfg.MacOSEnabled {
		payloads += fmt.Sprintf(`<dict>
		<key>PayloadType</key>
		<string>%s</string>
		<key>PayloadIdentifier</key>
		<string>%s.fv</string>
		<key>PayloadUUID</key>
		<string>%s</string>
		<key>PayloadDisplayName</key>
		<string>FileVault</string>
		<key>PayloadVersion</key>
		<integer>1</integer>
		<key>ForceEnableInSetupAssistant</key>
		<true/>
		<key>Enable</key>
		<string>On</string>
		<key>Defer</key>
		<false/>
		<key>UserEntersMissingInfo</key>
		<false/>
		<key>UseRecoveryKey</key>
		<true/>
		<key>ShowRecoveryKey</key>
		<false/>
		<key>UseKeychain</key>
		<true/>
	</dict>`, mobileconfig.FleetFileVaultPayloadType, mobileconfig.FleetFileVaultPayloadIdentifier, uuid.NewString())
	}
	if cfg.MacOSEscrowEnabled {
		payloads += fmt.Sprintf(`<dict>
		<key>PayloadType</key>
		<string>%s</string>
		<key>PayloadIdentifier</key>
		<string>%s.escrow</string>
		<key>PayloadUUID</key>
		<string>%s</string>
		<key>PayloadDisplayName</key>
		<string>FileVault Recovery Key Escrow</string>
		<key>PayloadVersion</key>
		<integer>1</integer>
	</dict>`, mobileconfig.FleetRecoveryKeyEscrowPayloadType, mobileconfig.FleetFileVaultPayloadIdentifier, uuid.NewString())
	}
	return mobileconfig.Mobileconfig(fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadContent</key>
	<array>%s</array>
	<key>PayloadType</key>
	<string>Configuration</string>
	<key>PayloadIdentifier</key>
	<string>%s</string>
	<key>PayloadUUID</key>
	<string>%s</string>
	<key>PayloadDisplayName</key>
	<string>%s</string>
	<key>PayloadVersion</key>
	<integer>1</integer>
	<key>PayloadScope</key>
	<string>System</string>
</dict>
</plist>`, payloads, mobileconfig.FleetFileVaultPayloadIdentifier, uuid.NewString(), fleetmdm.FleetFileVaultProfileName))
}

// substituteSoftwareInstallerIdentifiers replaces the package and upgrade code
// placeholders in an installer script with safely quoted values.
func substituteSoftwareInstallerIdentifiers(script, extension string, packageIDs []string, upgradeCode string) string {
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

// UninstallSoftwareMigration backfills package identifiers, extension, and
// uninstall scripts for legacy software installers whose metadata was not
// captured at upload time.
func UninstallSoftwareMigration(ctx context.Context, ds fleet.Datastore, storeArg any, logger *slog.Logger) error {
	store, ok := storeArg.(fleet.SoftwareInstallerStore)
	if !ok || store == nil {
		return fmt.Errorf("software installer store is required")
	}
	installers, err := ds.GetSoftwareInstallersPendingUninstallScriptPopulation(ctx)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "get software installers pending uninstall script population")
	}
	for installerID, storageID := range installers {
		if err := ctx.Err(); err != nil {
			return err
		}
		rc, _, err := store.Get(ctx, storageID)
		if err != nil {
			if logger != nil {
				logger.WarnContext(ctx, "skipping unreadable installer", "installer_id", installerID,
					"storage_id", storageID, "err", err)
			}
			continue
		}
		tfr, err := fleet.NewTempFileReader(rc, nil)
		_ = rc.Close()
		if err != nil {
			if logger != nil {
				logger.WarnContext(ctx, "reading installer for uninstall script migration", "installer_id", installerID,
					"storage_id", storageID, "err", err)
			}
			continue
		}
		meta, err := file.ExtractInstallerMetadata(tfr)
		_ = tfr.Close()
		if err != nil || meta == nil {
			if logger != nil {
				logger.WarnContext(ctx, "extracting installer metadata for uninstall script migration",
					"installer_id", installerID, "storage_id", storageID, "err", err)
			}
			continue
		}
		uninstallScript := file.GetUninstallScript(meta.Extension)
		if uninstallScript == "" {
			continue
		}
		uninstallScript = substituteSoftwareInstallerIdentifiers(uninstallScript, meta.Extension, meta.PackageIDs, meta.UpgradeCode)
		payload := fleet.UploadSoftwareInstallerPayload{
			PackageIDs:      meta.PackageIDs,
			Extension:       meta.Extension,
			UninstallScript: uninstallScript,
			UpgradeCode:     meta.UpgradeCode,
		}
		if err := ds.UpdateSoftwareInstallerWithoutPackageIDs(ctx, installerID, payload); err != nil {
			return ctxerr.Wrapf(ctx, err, "updating software installer %d uninstall script", installerID)
		}
	}
	return nil
}

// UpgradeCodeMigration updates upgrade codes for MSI packages.
func UpgradeCodeMigration(ctx context.Context, ds fleet.Datastore, storeArg any, logger *slog.Logger) error {
	store, ok := storeArg.(fleet.SoftwareInstallerStore)
	if !ok || store == nil {
		return fmt.Errorf("software installer store is required")
	}
	installers, err := ds.GetMSIInstallersWithoutUpgradeCode(ctx)
	if err != nil {
		return err
	}
	upgradeCodes := make(map[string]string)
	for installerID, storageID := range installers {
		code, seen := upgradeCodes[storageID]
		if !seen {
			rc, _, err := store.Get(ctx, storageID)
			if err != nil {
				if logger != nil {
					logger.WarnContext(ctx, "skipping unreadable installer", "installer_id", installerID, "storage_id", storageID, "err", err)
				}
				upgradeCodes[storageID] = ""
				continue
			}
			tfr, err := fleet.NewTempFileReader(rc, nil)
			_ = rc.Close()
			if err != nil {
				if logger != nil {
					logger.WarnContext(ctx, "reading installer for upgrade code", "installer_id", installerID, "err", err)
				}
				upgradeCodes[storageID] = ""
				continue
			}
			meta, err := file.ExtractMSIMetadata(tfr)
			_ = tfr.Close()
			if err != nil {
				if logger != nil {
					logger.WarnContext(ctx, "extracting MSI metadata", "installer_id", installerID, "err", err)
				}
				upgradeCodes[storageID] = ""
				continue
			}
			code = meta.UpgradeCode
			upgradeCodes[storageID] = code
		}
		if code == "" {
			continue
		}
		if err := ds.UpdateInstallerUpgradeCode(ctx, installerID, code); err != nil {
			return err
		}
	}
	return nil
}

// AutoUpdateFleetMaintainedApps updates maintained app installers.
func AutoUpdateFleetMaintainedApps(ctx context.Context, ds fleet.Datastore, storeArg any, logger *slog.Logger) error {
	store, ok := storeArg.(fleet.SoftwareInstallerStore)
	if !ok || store == nil {
		return fmt.Errorf("software installer store is required")
	}
	if logger == nil {
		logger = slog.Default()
	}
	candidates, err := ds.ListFleetMaintainedAppActiveInstallers(ctx)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "list active fleet-maintained app installers")
	}
	clientTimeout := maintained_apps.InstallerTimeout
	if raw := dev_mode.Env("FLEET_DEV_MAINTAINED_APPS_INSTALLER_TIMEOUT"); raw != "" {
		if d, parseErr := time.ParseDuration(raw); parseErr == nil && d > 0 {
			clientTimeout = d
		}
	}
	client := fleethttp.NewClient(fleethttp.WithTimeout(clientTimeout))
	for _, cand := range candidates {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := autoUpdateFleetMaintainedApp(ctx, ds, store, client, cand, logger); err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			logger.WarnContext(ctx, "auto-updating Fleet-maintained app failed",
				"team_id", cand.TeamID, "title_id", cand.TitleID, "slug", cand.Slug, "err", err)
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ds.SyncPatchPolicyQueries(ctx); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return ctxerr.Wrap(ctx, err, "sync patch policy queries")
	}
	return nil
}

func autoUpdateFleetMaintainedApp(
	ctx context.Context,
	ds fleet.Datastore,
	store fleet.SoftwareInstallerStore,
	client *http.Client,
	cand fleet.FMAAutoUpdateCandidate,
	logger *slog.Logger,
) error {
	app, err := ds.GetMaintainedAppByID(ctx, cand.FleetMaintainedAppID, cand.TeamID)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "get maintained app")
	}
	app, err = maintained_apps.Hydrate(ctx, app, "", cand.TeamID, ds)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "hydrate maintained app")
	}

	pin := ""
	if pinned, err := ds.GetPinnedVersion(ctx, cand.TeamID, cand.TitleID); err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			return ctxerr.Wrap(ctx, err, "get pinned version")
		}
	} else if pinned != nil {
		pin = *pinned
	}
	if pin != "" {
		if strings.HasPrefix(pin, "^") {
			if !strings.HasPrefix(app.Version, strings.TrimPrefix(pin, "^")+".") && app.Version != strings.TrimPrefix(pin, "^") {
				return nil
			}
		} else if app.Version != pin {
			return nil
		}
	}

	active, err := ds.GetSoftwareInstallerMetadataByTeamTitleAndInstallerID(ctx, cand.TeamID, cand.TitleID, cand.InstallerID, true)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "get active maintained app installer")
	}

	if active.Version == app.Version {
		if !maintainedAppSHAKnown(app.SHA256) || app.SHA256 == active.StorageID {
			// Same version and same bytes: refresh scripts/queries in place. This is a
			// no-op (including not cancelling queued installs) when nothing changed.
			if err := refreshMaintainedAppMetadata(ctx, ds, cand.TeamID, cand.TitleID, active.InstallerID, app); err != nil {
				return err
			}
			return nil
		}
		// Same version rebuilt with new bytes: fall through to download and update in place.
	}

	// Check whether the manifest's target version is already cached for this team.
	targetID := uint(0)
	cachedStorageID := ""
	if active.Version != app.Version {
		var err error
		targetID, cachedStorageID, err = findCachedFMAInstaller(ctx, ds, cand.TeamID, cand.TitleID, cand.FleetMaintainedAppID, app.Version)
		if err != nil {
			return err
		}
	}
	if targetID != 0 && cachedStorageID != "" {
		exists, err := store.Exists(ctx, cachedStorageID)
		if err != nil {
			return ctxerr.Wrap(ctx, err, "check cached maintained app installer")
		}
		if exists && (!maintainedAppSHAKnown(app.SHA256) || app.SHA256 == cachedStorageID) {
			if err := ds.MarkFleetMaintainedAppVersionCurrent(ctx, targetID); err != nil {
				return ctxerr.Wrap(ctx, err, "mark maintained app version current")
			}
			if err := ds.SetFleetMaintainedAppActiveInstaller(ctx, &fleet.UpdateSoftwareInstallerPayload{
				TitleID: cand.TitleID,
				TeamID:  cand.TeamID,
			}, targetID); err != nil {
				return ctxerr.Wrap(ctx, err, "activate cached maintained app version")
			}
			if err := refreshMaintainedAppMetadata(ctx, ds, cand.TeamID, cand.TitleID, targetID, app); err != nil {
				return err
			}
			return nil
		}
	}

	// Download and store the installer bytes unless they are already in the
	// store under the manifest's digest.
	storageID := app.SHA256
	filename := ""
	extension := ""
	var packageIDs []string
	upgradeCode := app.UpgradeCode
	haveBytes := false
	if maintainedAppSHAKnown(app.SHA256) {
		exists, err := store.Exists(ctx, app.SHA256)
		if err != nil {
			return ctxerr.Wrap(ctx, err, "check maintained app installer store")
		}
		if exists {
			haveBytes = true
			meta, err := ds.GetSoftwareInstallerMetadataByStorageID(ctx, app.SHA256)
			if err != nil {
				return ctxerr.Wrap(ctx, err, "get installer metadata by storage id")
			}
			filename = meta.Filename
			extension = meta.Extension
			packageIDs = meta.PackageIDs
			if upgradeCode == "" {
				upgradeCode = meta.UpgradeCode
			}
		}
	}
	if !haveBytes {
		tfr, downloadedName, err := maintained_apps.DownloadInstaller(ctx, app.InstallerURL, client)
		if err != nil {
			return ctxerr.Wrap(ctx, err, "download maintained app installer")
		}
		defer tfr.Close()
		sha, err := file.SHA256FromTempFileReader(tfr)
		if err != nil {
			return ctxerr.Wrap(ctx, err, "hash maintained app installer")
		}
		if maintainedAppSHAKnown(app.SHA256) && sha != app.SHA256 {
			return ctxerr.New(ctx, "mismatch in maintained app SHA256 hash")
		}
		storageID = sha
		filename = downloadedName
		if err := tfr.Rewind(); err != nil {
			return ctxerr.Wrap(ctx, err, "rewind maintained app installer")
		}
		exists, err := store.Exists(ctx, sha)
		if err != nil {
			return ctxerr.Wrap(ctx, err, "check maintained app installer store")
		}
		if !exists {
			if err := store.Put(ctx, sha, tfr); err != nil {
				return ctxerr.Wrap(ctx, err, "store maintained app installer")
			}
		}
		meta, err := ds.GetSoftwareInstallerMetadataByStorageID(ctx, sha)
		if err != nil {
			return ctxerr.Wrap(ctx, err, "get installer metadata by storage id")
		}
		if meta.Filename != "" {
			filename = meta.Filename
		}
		if meta.Extension != "" {
			extension = meta.Extension
		}
		if len(meta.PackageIDs) > 0 {
			packageIDs = meta.PackageIDs
		}
		if upgradeCode == "" {
			upgradeCode = meta.UpgradeCode
		}
	}
	if filename == "" {
		if u, err := url.Parse(app.InstallerURL); err == nil && u.Path != "" {
			filename = path.Base(u.Path)
		}
		if filename == "" || filename == "." || filename == "/" {
			filename = app.Name
		}
	}
	if extension == "" {
		extension = maintainedAppExtension(app.InstallerURL, filename)
	}

	payload := &fleet.UploadSoftwareInstallerPayload{
		StorageID:       storageID,
		Filename:        filename,
		Extension:       extension,
		Version:         app.Version,
		URL:             app.InstallerURL,
		UpgradeCode:     upgradeCode,
		PatchQuery:      app.PatchQuery,
		AppOpenQuery:    app.AppOpenQuery,
		PackageIDs:      packageIDs,
		InstallScript:   app.InstallScript,
		UninstallScript: app.UninstallScript,
	}
	installerID, err := ds.InsertFleetMaintainedAppVersion(ctx, cand.InstallerID, payload)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "cache maintained app version")
	}
	if err := ds.MarkFleetMaintainedAppVersionCurrent(ctx, installerID); err != nil {
		return ctxerr.Wrap(ctx, err, "mark maintained app version current")
	}
	if err := ds.SetFleetMaintainedAppActiveInstaller(ctx, &fleet.UpdateSoftwareInstallerPayload{
		TitleID: cand.TitleID,
		TeamID:  cand.TeamID,
	}, installerID); err != nil {
		return ctxerr.Wrap(ctx, err, "activate maintained app version")
	}
	if err := refreshMaintainedAppMetadata(ctx, ds, cand.TeamID, cand.TitleID, installerID, app); err != nil {
		return err
	}
	_ = logger
	return nil
}

func refreshMaintainedAppMetadata(
	ctx context.Context,
	ds fleet.Datastore,
	teamID *uint,
	titleID uint,
	installerID uint,
	app *fleet.MaintainedApp,
) error {
	active, err := ds.GetSoftwareInstallerMetadataByTeamTitleAndInstallerID(ctx, teamID, titleID, installerID, true)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "get maintained app installer metadata")
	}
	desiredInstall := app.InstallScript
	if active.InstallScriptEdited {
		desiredInstall = active.InstallScript
	}
	desiredUninstall := app.UninstallScript
	if active.UninstallScriptEdited {
		desiredUninstall = active.UninstallScript
	}
	if active.InstallScript == desiredInstall &&
		active.UninstallScript == desiredUninstall &&
		active.PatchQuery == app.PatchQuery &&
		active.AppOpenQuery == app.AppOpenQuery {
		return nil
	}
	if err := ds.UpdateInstallerScriptsAndQueries(ctx, installerID, app.Version, app.InstallScript, app.UninstallScript, app.PatchQuery, app.AppOpenQuery); err != nil {
		return ctxerr.Wrap(ctx, err, "refresh maintained app scripts and queries")
	}
	return nil
}

func maintainedAppSHAKnown(sha string) bool {
	return sha != "" && sha != "no_check"
}

func findCachedFMAInstaller(
	ctx context.Context,
	ds fleet.Datastore,
	teamID *uint,
	titleID uint,
	fmaID uint,
	version string,
) (uint, string, error) {
	versions, err := ds.GetFleetMaintainedVersionsByTitleID(ctx, teamID, titleID)
	if err != nil {
		return 0, "", ctxerr.Wrap(ctx, err, "list cached maintained app versions")
	}
	for _, v := range versions {
		if v.Version != version {
			continue
		}
		meta, err := ds.GetSoftwareInstallerMetadataByTeamTitleAndInstallerID(ctx, teamID, titleID, v.ID, false)
		if err != nil {
			return 0, "", ctxerr.Wrap(ctx, err, "get cached maintained app installer")
		}
		if meta.FleetMaintainedAppID != nil && *meta.FleetMaintainedAppID == fmaID {
			return v.ID, meta.StorageID, nil
		}
	}
	return 0, "", nil
}

func maintainedAppExtension(installerURL, filename string) string {
	for _, candidate := range []string{filename, installerURL} {
		if candidate == "" {
			continue
		}
		parsed := candidate
		if u, err := url.Parse(candidate); err == nil && u.Path != "" {
			parsed = u.Path
		}
		if ext := strings.TrimPrefix(strings.ToLower(path.Ext(parsed)), "."); ext != "" {
			return ext
		}
	}
	return ""
}

// ReconcileAppStoreAppConfigurations sends a new install command to iOS and
// iPadOS hosts whose in-scope App Store app version or managed configuration
// changed since their latest install.
func ReconcileAppStoreAppConfigurations(ctx context.Context, ds fleet.Datastore, installerArg any, retryCounterArg any, logger *slog.Logger) error {
	installer, ok := installerArg.(fleet.AppleMDMVPPInstaller)
	if !ok || installer == nil {
		return nil
	}
	if logger == nil {
		logger = slog.Default()
	}
	_ = retryCounterArg

	const (
		hostBatchSize = 100
	)
	platforms := []fleet.InstallableDevicePlatform{fleet.IOSPlatform, fleet.IPadOSPlatform}
	versionsByFleet, err := ds.GetAppStoreAppVersionsByFleetAndTitle(ctx, platforms)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "get App Store app versions by fleet and title")
	}

	cursor, err := ds.GetAppStoreAppConfigurationReconcileCursor(ctx)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "get App Store app configuration reconcile cursor")
	}

	for {
		hosts, err := ds.ListIOSAndIPadOSMDMHostsAfterID(ctx, cursor, hostBatchSize)
		if err != nil {
			return ctxerr.Wrap(ctx, err, "list iOS and iPadOS MDM hosts to reconcile")
		}
		if len(hosts) == 0 {
			break
		}

		// Group hosts by fleet so the install lookup is done in one query per fleet.
		hostsByFleet := make(map[uint][]*fleet.Host)
		fleetIDs := make([]uint, 0)
		for _, host := range hosts {
			fleetID := uint(0)
			if host.TeamID != nil {
				fleetID = *host.TeamID
			}
			if _, ok := hostsByFleet[fleetID]; !ok {
				fleetIDs = append(fleetIDs, fleetID)
			}
			hostsByFleet[fleetID] = append(hostsByFleet[fleetID], host)
		}

		for _, fleetID := range fleetIDs {
			fleetHosts := hostsByFleet[fleetID]
			hostIDs := make([]uint, 0, len(fleetHosts))
			for _, host := range fleetHosts {
				hostIDs = append(hostIDs, host.ID)
			}
			installByHostIDByTitle, err := ds.ListHostAppStoreAppInstallVersions(ctx, fleetID, hostIDs, platforms)
			if err != nil {
				return ctxerr.Wrap(ctx, err, "list host App Store app install versions")
			}
			fleetVersions := versionsByFleet[fleetID]

			for _, host := range fleetHosts {
				hostVersions, err := ds.ListHostAppStoreAppVersions(ctx, host)
				if err != nil {
					logger.WarnContext(ctx, "reconcile App Store app configurations: list host versions",
						"host_id", host.ID, "fleet_id", fleetID, "err", err)
					continue
				}
				var fullHost *fleet.Host
				for titleID, hostVersion := range hostVersions {
					if !hostVersion.InScope {
						continue
					}
					install, ok := installByHostIDByTitle[titleID][host.ID]
					if !ok {
						continue
					}
					if install.UpcomingVPPAppTeamID != nil && *install.UpcomingVPPAppTeamID == hostVersion.VPPAppTeamID {
						continue
					}
					desired := findAppStoreVersion(fleetVersions[titleID], hostVersion.VPPAppTeamID)
					if desired == nil {
						continue
					}
					shouldResend := false
					if install.VPPAppTeamID != nil && *install.VPPAppTeamID == desired.VPPAppsTeamsID {
						if install.NeedsResend {
							shouldResend = true
						}
						if desired.ConfigurationUpdatedAt != nil && desired.ConfigurationUpdatedAt.After(install.CreatedAt) {
							shouldResend = true
						}
					} else {
						if install.NeedsResend {
							shouldResend = true
						}
						var installedConfig []byte
						if install.VPPAppTeamID != nil {
							cfg, cfgErr := ds.GetVPPAppConfiguration(ctx, *install.VPPAppTeamID)
							if cfgErr == nil {
								installedConfig = cfg
							} else if !fleet.IsNotFound(cfgErr) {
								logger.WarnContext(ctx, "reconcile App Store app configurations: get installed version configuration",
									"host_id", host.ID, "title_id", titleID, "err", cfgErr)
								continue
							}
						}
						if !bytes.Equal(desired.Configuration, installedConfig) {
							shouldResend = true
						}
					}
					if !shouldResend {
						continue
					}
					if fullHost == nil {
						fullHost, err = ds.Host(ctx, host.ID)
						if err != nil {
							logger.WarnContext(ctx, "reconcile App Store app configurations: get host",
								"host_id", host.ID, "err", err)
							break
						}
					}
					vppApp := &fleet.VPPApp{
						VPPAppTeam: fleet.VPPAppTeam{
							VPPAppID:      fleet.VPPAppID{AdamID: desired.AdamID, Platform: desired.Platform},
							AppTeamID:     desired.VPPAppsTeamsID,
							VPPTokenID:    desired.VPPTokenID,
							VersionName:   desired.VersionName,
							SelfService:   desired.SelfService,
							Configuration: desired.Configuration,
						},
						TitleID:       titleID,
						Name:          desired.Name,
						LatestVersion: desired.LatestVersion,
					}
					if _, err := installer.InstallVPPAppPostValidation(ctx, fullHost, vppApp, fleet.HostSoftwareInstallOptions{
						ForConfigurationResend: true,
						VPPAppTeamID:           desired.VPPAppsTeamsID,
					}); err != nil {
						logger.WarnContext(ctx, "reconcile App Store app configurations: queue install",
							"host_id", host.ID, "title_id", titleID, "version_id", desired.VPPAppsTeamsID, "err", err)
					}
				}
			}
		}

		cursor = hosts[len(hosts)-1].ID
		if len(hosts) < hostBatchSize {
			break
		}
	}

	if cursor != 0 {
		if err := ds.SetAppStoreAppConfigurationReconcileCursor(ctx, cursor); err != nil {
			return ctxerr.Wrap(ctx, err, "set App Store app configuration reconcile cursor")
		}
	}
	return nil
}

func findAppStoreVersion(versions []*fleet.VPPAppStoreApp, vppAppsTeamsID uint) *fleet.VPPAppStoreApp {
	for _, v := range versions {
		if v.VPPAppsTeamsID == vppAppsTeamsID {
			return v
		}
	}
	return nil
}

type softwareLabelValidator interface {
	ValidateSoftwareLabels(ctx context.Context, existing any, includeAny, excludeAny, includeAll []string) (*fleet.LabelIdentsWithScope, error)
	ValidateSoftwareLabelsForUpdate(ctx context.Context, existing any, includeAny, excludeAny, includeAll []string) (bool, *fleet.LabelIdentsWithScope, error)
}

// ValidateSoftwareLabels validates label scoping for a new software installer.
func ValidateSoftwareLabels(ctx context.Context, svc fleet.Service, existing any, includeAny, excludeAny, includeAll []string) (*fleet.LabelIdentsWithScope, error) {
	v, ok := svc.(softwareLabelValidator)
	if !ok {
		return nil, fmt.Errorf("software label validation unavailable")
	}
	return v.ValidateSoftwareLabels(ctx, existing, includeAny, excludeAny, includeAll)
}

// ValidateSoftwareLabelsForUpdate validates label scoping for an updated
// software installer and reports whether the labels changed.
func ValidateSoftwareLabelsForUpdate(ctx context.Context, svc fleet.Service, existing any, includeAny, excludeAny, includeAll []string) (bool, *fleet.LabelIdentsWithScope, error) {
	v, ok := svc.(softwareLabelValidator)
	if !ok {
		return false, nil, fmt.Errorf("software label validation unavailable")
	}
	return v.ValidateSoftwareLabelsForUpdate(ctx, existing, includeAny, excludeAny, includeAll)
}

// verifyAppleAccountProvisioning checks the configured OAuth token endpoint
// accepts the client credentials. It performs a standard OAuth 2.0
// client_credentials request against the public token endpoint.
func verifyAppleAccountProvisioning(ctx context.Context, settings fleet.AppleAccountProvisioning, clientSecret string) error {
	tokenURL := settings.OAuthIdPTokenURL.Value
	clientID := settings.OAuthIdPClientID.Value
	if tokenURL == "" || clientID == "" {
		return fleet.NewInvalidArgumentError("mdm.apple_account_provisioning",
			"OAuth token URL and client ID are required.")
	}
	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {clientID},
		"client_secret": {clientSecret},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return fleet.NewInvalidArgumentError("mdm.apple_account_provisioning.oauth_idp_token_url",
			"Fleet couldn't get an OAuth response from the token URL.")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fleet.NewInvalidArgumentError("mdm.apple_account_provisioning.oauth_idp_token_url",
			"Fleet couldn't get an OAuth response from the token URL.")
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	var oauthErr struct {
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}
	_ = json.Unmarshal(body, &oauthErr)
	code := oauthErr.Error
	if code == "" {
		code = fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	return fleet.NewInvalidArgumentError("mdm.apple_account_provisioning",
		fmt.Sprintf("Your IdP rejected the client ID or client secret (%s).", code))
}
