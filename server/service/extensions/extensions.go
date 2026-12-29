// Package extensions holds the MIT-clean replacements for the deleted
// proprietary service extensions. Feature behavior is rebuilt in the
// corresponding clean-room milestones; the wrappers here keep the server
// wiring compiling and provide FOSS defaults for the enterprise override
// hooks so unlocked paths behave sensibly without a license.
package extensions

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Heretek-AI/noosphere/pkg/file"
	"github.com/Heretek-AI/noosphere/pkg/optjson"
	"github.com/Heretek-AI/noosphere/server/authz"
	"github.com/Heretek-AI/noosphere/server/contexts/ctxerr"
	"github.com/Heretek-AI/noosphere/server/contexts/viewer"
	"github.com/Heretek-AI/noosphere/server/fleet"
	fleetmdm "github.com/Heretek-AI/noosphere/server/mdm"
	"github.com/Heretek-AI/noosphere/server/mdm/apple/mobileconfig"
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
	for _, arg := range args {
		if store, ok := arg.(fleet.SoftwareInstallerStore); ok && store != nil {
			if setter, ok := svc.(interface {
				SetSoftwareInstallerStore(fleet.SoftwareInstallerStore)
			}); ok {
				setter.SetSoftwareInstallerStore(store)
			}
		}
		if store, ok := arg.(fleet.MDMBootstrapPackageStore); ok && store != nil {
			if setter, ok := svc.(interface {
				SetBootstrapPackageStore(fleet.MDMBootstrapPackageStore)
			}); ok {
				setter.SetBootstrapPackageStore(store)
			}
		}
		if store, ok := arg.(fleet.StagedUploadStore); ok && store != nil {
			if setter, ok := svc.(interface {
				SetStagedUploadStore(fleet.StagedUploadStore)
			}); ok {
				setter.SetStagedUploadStore(store)
			}
		}
		if store, ok := arg.(fleet.SoftwareTitleIconStore); ok && store != nil {
			if setter, ok := svc.(interface {
				SetSoftwareTitleIconStore(fleet.SoftwareTitleIconStore)
			}); ok {
				setter.SetSoftwareTitleIconStore(store)
			}
		}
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

// UninstallSoftwareMigration removes legacy software installations.
func UninstallSoftwareMigration(_ context.Context, _ fleet.Datastore, _ any, _ *slog.Logger) error {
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
func AutoUpdateFleetMaintainedApps(_ context.Context, _ fleet.Datastore, _ any, _ *slog.Logger) error {
	return nil
}

// ReconcileAppStoreAppConfigurations reconciles App Store app configurations.
func ReconcileAppStoreAppConfigurations(_ context.Context, _ fleet.Datastore, _ any, _ any, _ *slog.Logger) error {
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
