package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/Heretek-AI/noosphere/pkg/optjson"
	"github.com/Heretek-AI/noosphere/server/authz"
	"github.com/Heretek-AI/noosphere/server/contexts/ctxerr"
	"github.com/Heretek-AI/noosphere/server/fleet"
	apple_mdm "github.com/Heretek-AI/noosphere/server/mdm/apple"
	"golang.org/x/text/unicode/norm"
)

const (
	// teamMDMNotConfiguredFlatMessage matches the historical API error for disk
	// encryption changes when neither MDM platform is turned on.
	teamMDMNotConfiguredDiskEncryptionMessage = `Couldn't update mdm.enable_disk_encryption because neither Apple MDM nor Windows MDM is turned on in Fleet.`

	setupExperienceNeedsMDMMessage = `Couldn't update setup_experience because MDM features aren't turned on in Fleet. Use fleetctl generate mdm-apple and then fleet serve with mdm configuration to turn on MDM features.`
)

func appendInvalidArgument(dst *fleet.InvalidArgumentError, err error) bool {
	var invalid *fleet.InvalidArgumentError
	if errors.As(err, &invalid) {
		for _, e := range invalid.Errors {
			dst.AppendInvalidArgument(e)
		}
		return true
	}
	return false
}

func (svc *Service) validateTeamName(ctx context.Context, rawName string, excludeID uint) (string, error) {
	name := norm.NFC.String(strings.TrimSpace(rawName))
	if name == "" {
		return "", fleet.NewInvalidArgumentError("name", "name may not be empty")
	}
	if utf8.RuneCountInString(name) > fleet.MaxTeamNameLength {
		return "", fleet.NewInvalidArgumentError("name", fmt.Sprintf("name cannot be longer than %d characters", fleet.MaxTeamNameLength))
	}
	if reason := fleet.ReservedTeamNameReason(name); reason != "" {
		return "", fleet.NewInvalidArgumentError("name", reason)
	}
	if fleet.TeamNameKey(name) == "" {
		return "", fleet.NewInvalidArgumentError("name", fleet.TeamNameNoLetterOrNumberReason)
	}
	conflict, err := svc.ds.TeamConflictsWithName(ctx, name, excludeID)
	if err != nil {
		return "", ctxerr.Wrap(ctx, err, "check team name conflict")
	}
	if conflict != nil {
		return "", fleet.NewInvalidArgumentError("base", fleet.TeamNameConflictMessage(name, conflict.Name)).WithStatus(http.StatusConflict)
	}
	return name, nil
}

func validateTeamHostExpiry(settings fleet.HostExpirySettings) error {
	if settings.HostExpiryEnabled && settings.HostExpiryWindow < 1 {
		return fleet.NewInvalidArgumentError("host_expiry_settings.host_expiry_window", "When enabling host expiry, host expiry window must be a positive number.")
	}
	return nil
}

func validateTeamEnrollSecrets(secrets []*fleet.EnrollSecret) error {
	if len(secrets) > fleet.MaxEnrollSecretsCount {
		return fleet.NewInvalidArgumentError("secrets", fmt.Sprintf("too many secrets (maximum %d)", fleet.MaxEnrollSecretsCount))
	}
	for _, s := range secrets {
		if s == nil || strings.TrimSpace(s.Secret) == "" {
			return fleet.NewInvalidArgumentError("secrets", "enroll secret cannot be empty")
		}
	}
	return nil
}

func copyEnrollSecrets(secrets []*fleet.EnrollSecret) []*fleet.EnrollSecret {
	out := make([]*fleet.EnrollSecret, 0, len(secrets))
	for _, s := range secrets {
		if s == nil {
			continue
		}
		cp := *s
		out = append(out, &cp)
	}
	return out
}

func (svc *Service) canReadTeamEnrollSecrets(ctx context.Context, teamID uint) bool {
	return svc.authz.Authorize(ctx, &fleet.EnrollSecret{TeamID: &teamID}, fleet.ActionRead) == nil
}

func (svc *Service) maskTeamSecrets(ctx context.Context, team *fleet.Team) {
	if team == nil || len(team.Secrets) == 0 {
		return
	}
	if svc.canReadTeamEnrollSecrets(ctx, team.ID) {
		return
	}
	for _, s := range team.Secrets {
		if s != nil {
			s.Secret = fleet.MaskedPassword
		}
	}
}

func (svc *Service) maskTeamsSecrets(ctx context.Context, teams []*fleet.Team) {
	for _, team := range teams {
		svc.maskTeamSecrets(ctx, team)
	}
}

func optBoolValuePtr(b optjson.Bool) *bool {
	if !b.Valid {
		return nil
	}
	v := b.Value
	return &v
}

func teamEnrollSecretSet(secrets []*fleet.EnrollSecret) map[string]struct{} {
	set := make(map[string]struct{}, len(secrets))
	for _, s := range secrets {
		if s != nil {
			set[s.Secret] = struct{}{}
		}
	}
	return set
}

func enrollSecretSetsEqual(a, b []*fleet.EnrollSecret) bool {
	as := teamEnrollSecretSet(a)
	bs := teamEnrollSecretSet(b)
	if len(as) != len(bs) {
		return false
	}
	for k := range as {
		if _, ok := bs[k]; !ok {
			return false
		}
	}
	return true
}

// applyTeamEnrollSecretsChange replaces a team's enroll secrets and records the
// edited_enroll_secrets activity only when the set actually changes. It returns
// the secrets that were applied.
func (svc *Service) applyTeamEnrollSecretsChange(ctx context.Context, teamID uint, teamName string, newSecrets []*fleet.EnrollSecret) ([]*fleet.EnrollSecret, error) {
	oldSecrets, err := svc.ds.GetEnrollSecrets(ctx, &teamID)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "get team enroll secrets")
	}
	if enrollSecretSetsEqual(oldSecrets, newSecrets) {
		return newSecrets, nil
	}
	secrets := copyEnrollSecrets(newSecrets)
	for _, s := range secrets {
		s.TeamID = &teamID
	}
	if err := svc.ds.ApplyEnrollSecrets(ctx, &teamID, secrets); err != nil {
		return nil, ctxerr.Wrap(ctx, err, "apply team enroll secrets")
	}
	teamNameCopy := teamName
	idCopy := teamID
	if err := svc.NewActivity(ctx, authz.UserFromContext(ctx), fleet.ActivityTypeEditedEnrollSecrets{
		TeamID:   &idCopy,
		TeamName: &teamNameCopy,
	}); err != nil {
		return nil, ctxerr.Wrap(ctx, err, "create activity for edited enroll secret")
	}
	return secrets, nil
}

func mergeTeamWebhookSettings(team *fleet.Team, ws *fleet.TeamSpecWebhookSettings) {
	if ws == nil {
		return
	}
	if ws.HostStatusWebhook != nil {
		cp := *ws.HostStatusWebhook
		team.Config.WebhookSettings.HostStatusWebhook = &cp
	}
	if ws.FailingPoliciesWebhook != nil {
		team.Config.WebhookSettings.FailingPoliciesWebhook = *ws.FailingPoliciesWebhook
	}
	if ws.HostActivitiesWebhook != nil {
		cp := *ws.HostActivitiesWebhook
		team.Config.WebhookSettings.HostActivitiesWebhook = &cp
	}
}

func mergeTeamIntegrations(team *fleet.Team, incoming *fleet.TeamIntegrations) {
	if incoming == nil {
		return
	}
	if incoming.Jira != nil {
		team.Config.Integrations.Jira = incoming.Jira
	}
	if incoming.Zendesk != nil {
		team.Config.Integrations.Zendesk = incoming.Zendesk
	}
	if incoming.GoogleCalendar != nil {
		cp := *incoming.GoogleCalendar
		team.Config.Integrations.GoogleCalendar = &cp
	}
	if incoming.ConditionalAccessEnabled.Set {
		team.Config.Integrations.ConditionalAccessEnabled = incoming.ConditionalAccessEnabled
	}
}

func validateTeamHostStatusWebhook(wh *fleet.HostStatusWebhookSettings, invalid *fleet.InvalidArgumentError) {
	if wh == nil || !wh.Enable {
		return
	}
	if wh.DestinationURL == "" {
		invalid.Append("host_status_webhook.destination_url", "destination_url is required to enable the host status webhook")
		return
	}
	if u, err := url.ParseRequestURI(wh.DestinationURL); err != nil {
		invalid.Append("host_status_webhook.destination_url", err.Error())
	} else if (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		invalid.Append("host_status_webhook.destination_url", "destination_url must be https or http, and have a host")
	}
}

func (svc *Service) validateTeamWebhooksAndIntegrations(
	ctx context.Context,
	team *fleet.Team,
	oldConditionalAccess bool,
	conditionalAccessProvided bool,
	appCfg *fleet.AppConfig,
	invalid *fleet.InvalidArgumentError,
) error {
	if err := team.Config.Integrations.Validate(); err != nil {
		invalid.Append("integrations", err.Error())
	}
	if _, err := team.Config.Integrations.MatchWithIntegrations(appCfg.Integrations); err != nil {
		invalid.Append("integrations", err.Error())
	}

	if gcal := team.Config.Integrations.GoogleCalendar; gcal != nil && gcal.Enable {
		if len(appCfg.Integrations.GoogleCalendar) == 0 {
			invalid.Append("integrations.google_calendar", "Google Calendar integration is not configured.")
		}
		if gcal.WebhookURL == "" {
			invalid.Append("integrations.google_calendar.webhook_url", "webhook_url is required")
		} else if u, err := url.ParseRequestURI(gcal.WebhookURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			invalid.Append("integrations.google_calendar.webhook_url", "webhook_url must be a valid http or https URL")
		}
	}

	if conditionalAccessProvided {
		if err := fleet.ValidateConditionalAccessIntegration(
			ctx,
			svc,
			appCfg.ConditionalAccess,
			oldConditionalAccess,
			team.Config.Integrations.ConditionalAccessEnabled.Value,
		); err != nil {
			if !appendInvalidArgument(invalid, err) {
				return err
			}
		}
	}

	validateTeamHostStatusWebhook(team.Config.WebhookSettings.HostStatusWebhook, invalid)
	if wh := team.Config.WebhookSettings.HostActivitiesWebhook; wh != nil {
		fleet.ValidateEnabledHostActivitiesWebhook(*wh, invalid)
	}
	fleet.ValidateEnabledFailingPoliciesTeamIntegrations(
		team.Config.WebhookSettings.FailingPoliciesWebhook,
		team.Config.Integrations,
		invalid,
	)
	return nil
}

func applyTeamFeaturesPayload(features *fleet.Features, payload *fleet.TeamPayloadFeatures) (oldHD fleet.HistoricalDataSettings, historicalChanged bool) {
	oldHD = features.HistoricalData
	if payload == nil {
		return oldHD, false
	}
	if payload.EnableSoftwareInventory.Valid {
		features.EnableSoftwareInventory = payload.EnableSoftwareInventory.Value
	}
	if payload.HistoricalData != nil {
		if payload.HistoricalData.Uptime.Valid {
			features.HistoricalData.Uptime = payload.HistoricalData.Uptime.Value
		}
		if payload.HistoricalData.Vulnerabilities.Valid {
			features.HistoricalData.Vulnerabilities = payload.HistoricalData.Vulnerabilities.Value
		}
	}
	return oldHD, oldHD != features.HistoricalData
}

type teamDiskEncryptionChanges struct {
	oldCfg         fleet.DiskEncryptionConfig
	newCfg         fleet.DiskEncryptionConfig
	macOSChanged   bool
	windowsChanged bool
	linuxChanged   bool
}

type teamDiskEncryptionInput struct {
	flat        *bool
	macEnable   *bool
	macEscrow   *bool
	winEnable   *bool
	winPIN      *bool
	topPIN      *bool
	linuxEscrow *bool
}

func (in teamDiskEncryptionInput) any() bool {
	return in.flat != nil || in.macEnable != nil || in.macEscrow != nil || in.winEnable != nil ||
		in.winPIN != nil || in.topPIN != nil || in.linuxEscrow != nil
}

func teamDiskEncryptionInputFromPayload(m *fleet.TeamPayloadMDM) teamDiskEncryptionInput {
	in := teamDiskEncryptionInput{
		flat:   optBoolValuePtr(m.EnableDiskEncryption),
		topPIN: optBoolValuePtr(m.RequireBitLockerPIN),
	}
	if m.MacOSSettings != nil {
		in.macEnable = optBoolValuePtr(m.MacOSSettings.EnableDiskEncryption)
		in.macEscrow = optBoolValuePtr(m.MacOSSettings.EnableEscrowDiskEncryptionKey)
	}
	if m.WindowsSettings != nil {
		in.winEnable = optBoolValuePtr(m.WindowsSettings.EnableDiskEncryption)
		in.winPIN = optBoolValuePtr(m.WindowsSettings.RequireBitLockerPIN)
	}
	if m.LinuxSettings != nil {
		in.linuxEscrow = optBoolValuePtr(m.LinuxSettings.EnableEscrowDiskEncryptionKey)
	}
	return in
}

func teamPayloadHasDiskEncryptionInput(m *fleet.TeamPayloadMDM) bool {
	return m != nil && (m.EnableDiskEncryption.Valid ||
		m.RequireBitLockerPIN.Valid ||
		(m.WindowsSettings != nil && m.WindowsSettings.RequireBitLockerPIN.Valid) ||
		(m.MacOSSettings != nil && (m.MacOSSettings.EnableDiskEncryption.Valid || m.MacOSSettings.EnableEscrowDiskEncryptionKey.Valid)) ||
		(m.WindowsSettings != nil && m.WindowsSettings.EnableDiskEncryption.Valid) ||
		(m.LinuxSettings != nil && m.LinuxSettings.EnableEscrowDiskEncryptionKey.Valid))
}

// applyTeamDiskEncryptionPayload resolves and validates the disk encryption
// fields of a team PATCH. It mutates mdm only after all validation succeeds.
func (svc *Service) applyTeamDiskEncryptionPayload(
	ctx context.Context,
	teamID uint,
	mdm *fleet.TeamMDM,
	m *fleet.TeamPayloadMDM,
	appCfg *fleet.AppConfig,
	invalid *fleet.InvalidArgumentError,
	specMode bool,
	checkProfiles bool,
) (teamDiskEncryptionChanges, error) {
	in := teamDiskEncryptionInputFromPayload(m)
	var res teamDiskEncryptionChanges
	if !in.any() {
		res.oldCfg = mdm.DiskEncryptionConfig()
		res.newCfg = res.oldCfg
		return res, nil
	}

	oldCfg := mdm.DiskEncryptionConfig()
	old := [4]bool{
		oldCfg.MacOSEnabled,
		oldCfg.MacOSEscrowEnabled,
		oldCfg.WindowsEnabled,
		oldCfg.LinuxEscrowEnabled,
	}

	type platformChange struct {
		idx int
		val bool
	}
	var rawProvided []platformChange
	var changes []platformChange
	for _, c := range []struct {
		idx int
		v   *bool
	}{
		{0, in.macEnable},
		{1, in.macEscrow},
		{2, in.winEnable},
		{3, in.linuxEscrow},
	} {
		if c.v == nil {
			continue
		}
		rawProvided = append(rawProvided, platformChange{idx: c.idx, val: *c.v})
		if *c.v != old[c.idx] {
			changes = append(changes, platformChange{idx: c.idx, val: *c.v})
		}
	}

	target := old
	flatApplied := false
	if in.flat != nil {
		flatVal := *in.flat
		oldFlat := oldCfg.AllEnabled()
		if flatVal != oldFlat {
			for _, c := range changes {
				if c.val != flatVal {
					invalid.Append("mdm.enable_disk_encryption", "conflicts with per-platform disk encryption settings")
					return res, nil
				}
			}
			target = [4]bool{flatVal, flatVal, flatVal, flatVal}
			flatApplied = true
		} else if len(rawProvided) > 0 {
			for _, c := range rawProvided {
				target[c.idx] = c.val
			}
		} else {
			target = [4]bool{flatVal, flatVal, flatVal, flatVal}
			flatApplied = true
		}
	} else {
		for _, c := range rawProvided {
			target[c.idx] = c.val
		}
	}

	macChanged := target[0] != old[0] || target[1] != old[1]
	winChanged := target[2] != old[2]
	linuxChanged := target[3] != old[3]

	if !specMode {
		mdmEnabled := appCfg.MDM.EnabledAndConfigured || appCfg.MDM.WindowsEnabledAndConfigured
		if !mdmEnabled && (macChanged || winChanged || (flatApplied && linuxChanged)) {
			invalid.Append("mdm.enable_disk_encryption", teamMDMNotConfiguredDiskEncryptionMessage)
			return res, nil
		}
	}

	mdm.MacOSSettings.EnableDiskEncryption = optjson.SetBool(target[0])
	mdm.MacOSSettings.EnableEscrowDiskEncryptionKey = optjson.SetBool(target[1])
	mdm.WindowsSettings.EnableDiskEncryption = optjson.SetBool(target[2])
	mdm.LinuxSettings.EnableEscrowDiskEncryptionKey = optjson.SetBool(target[3])

	topPIN := optjson.Bool{}
	if in.topPIN != nil {
		topPIN = optjson.SetBool(*in.topPIN)
	}
	canonicalPIN := optjson.Bool{}
	if in.winPIN != nil {
		canonicalPIN = optjson.SetBool(*in.winPIN)
	}
	resolvedPIN, err := fleet.ResolveBitLockerPINAlias(topPIN, canonicalPIN)
	if err != nil {
		appendInvalidArgument(invalid, err)
		return res, nil
	}
	if resolvedPIN.Valid {
		mdm.RequireBitLockerPIN = resolvedPIN.Value
		mdm.WindowsSettings.RequireBitLockerPIN = optjson.SetBool(resolvedPIN.Value)
	}

	newCfg := mdm.DiskEncryptionConfig()
	if field, msg := fleet.BitLockerPINRequirementError(oldCfg.WindowsEnabled, newCfg); msg != "" {
		invalid.Append(field, msg)
		return res, nil
	}

	res = teamDiskEncryptionChanges{
		oldCfg:         oldCfg,
		newCfg:         newCfg,
		macOSChanged:   oldCfg.MacOSEnabled != newCfg.MacOSEnabled || oldCfg.MacOSEscrowEnabled != newCfg.MacOSEscrowEnabled,
		windowsChanged: oldCfg.WindowsEnabled != newCfg.WindowsEnabled || oldCfg.BitLockerPINRequired != newCfg.BitLockerPINRequired,
		linuxChanged:   oldCfg.LinuxEscrowEnabled != newCfg.LinuxEscrowEnabled,
	}
	if checkProfiles && (res.macOSChanged || res.windowsChanged || res.linuxChanged) {
		if field, msg, err := fleet.DiskEncryptionSettingsConflict(ctx, svc.ds, teamID, oldCfg, newCfg); err != nil {
			return res, ctxerr.Wrap(ctx, err, "check custom disk encryption profiles")
		} else if msg != "" {
			invalid.Append(field, msg)
			return res, nil
		}
	}
	mdm.EnableDiskEncryption = newCfg.AllEnabled()
	return res, nil
}

func optStringFieldsEqual(a, b optjson.String) bool {
	if a.Valid != b.Valid {
		return false
	}
	return !a.Valid || a.Value == b.Value
}

func optBoolFieldsEqual(a, b optjson.Bool) bool {
	if a.Valid != b.Valid {
		return false
	}
	return !a.Valid || a.Value == b.Value
}

func optIntFieldsEqual(a, b optjson.Int) bool {
	if a.Valid != b.Valid {
		return false
	}
	return !a.Valid || a.Value == b.Value
}

func appleOSUpdateSettingsEqual(a, b fleet.AppleOSUpdateSettings) bool {
	return optStringFieldsEqual(a.MinimumVersion, b.MinimumVersion) &&
		optStringFieldsEqual(a.Deadline, b.Deadline) &&
		optIntFieldsEqual(a.DeadlineDays, b.DeadlineDays) &&
		optBoolFieldsEqual(a.UpdateNewHosts, b.UpdateNewHosts)
}

type appleOSUpdateEffect struct {
	device fleet.AppleDevice
	old    fleet.AppleOSUpdateSettings
	new    fleet.AppleOSUpdateSettings
}

type teamMDMUpdateEffects struct {
	disk            teamDiskEncryptionChanges
	appleUpdates    []appleOSUpdateEffect
	windowsChanged  bool
	windowsUpdates  fleet.WindowsUpdates
	recoveryChanged bool
	recoveryEnabled bool

	hostNameTemplateChanged bool
	hostNameTemplate        string

	euaChanged             bool
	euaEnabled             bool
	managedAccountChanged  bool
	managedAccountEnabled  bool
	managedAccountPlatform string
}

func (svc *Service) applyTeamMDMPayload(
	ctx context.Context,
	teamID uint,
	mdm *fleet.TeamMDM,
	m *fleet.TeamPayloadMDM,
	appCfg *fleet.AppConfig,
	invalid *fleet.InvalidArgumentError,
	specMode bool,
	checkProfiles bool,
	specHasBootstrapPackage bool,
) (teamMDMUpdateEffects, error) {
	var effects teamMDMUpdateEffects
	if m == nil {
		return effects, nil
	}
	appleEnabled := appCfg.MDM.EnabledAndConfigured
	windowsEnabled := appCfg.MDM.WindowsEnabledAndConfigured

	if teamPayloadHasDiskEncryptionInput(m) {
		disk, err := svc.applyTeamDiskEncryptionPayload(ctx, teamID, mdm, m, appCfg, invalid, specMode, checkProfiles)
		if err != nil {
			return effects, err
		}
		effects.disk = disk
		if invalid.HasErrors() {
			return effects, nil
		}
	}

	// Apple OS updates.
	type appleField struct {
		device fleet.AppleDevice
		field  string
		in     *fleet.AppleOSUpdateSettings
		dst    *fleet.AppleOSUpdateSettings
		old    fleet.AppleOSUpdateSettings
	}
	fields := []appleField{
		{fleet.MacOS, "macos_updates", m.MacOSUpdates, &mdm.MacOSUpdates, mdm.MacOSUpdates},
		{fleet.IOS, "ios_updates", m.IOSUpdates, &mdm.IOSUpdates, mdm.IOSUpdates},
		{fleet.IPadOS, "ipados_updates", m.IPadOSUpdates, &mdm.IPadOSUpdates, mdm.IPadOSUpdates},
		{fleet.TvOS, "tvos_updates", m.TvOSUpdates, &mdm.TvOSUpdates, mdm.TvOSUpdates},
	}
	deviceFields := map[fleet.AppleDevice]string{
		fleet.MacOS:  "macos_updates.minimum_version",
		fleet.IOS:    "ios_updates.minimum_version",
		fleet.IPadOS: "ipados_updates.minimum_version",
		fleet.TvOS:   "tvos_updates.minimum_version",
	}
	for _, af := range fields {
		if af.in == nil {
			continue
		}
		if err := af.in.Validate(); err != nil {
			invalid.Append(af.field, err.Error())
			continue
		}
		if appleOSUpdateSettingsEqual(af.old, *af.in) {
			continue
		}
		if !invalid.HasErrors() {
			if af.in.MinimumVersion.Value != "" && af.in.MinimumVersion.Value != af.old.MinimumVersion.Value && !af.in.EnforcesLatestVersion() {
				unsupported, err := apple_mdm.ValidateMDMSettingsAppleSupportedOSVersion(*mdm, false)
				if err != nil {
					invalid.Append("mdm", fmt.Sprintf("validating Apple OS versions: %v", err))
					continue
				}
				key := map[fleet.AppleDevice]string{
					fleet.MacOS: "macos", fleet.IOS: "ios", fleet.IPadOS: "ipados", fleet.TvOS: "tvos",
				}[af.device]
				if msg, ok := unsupported[key]; ok && msg != "" {
					invalid.Append(deviceFields[af.device], msg)
					continue
				}
			}
		}
		if invalid.HasErrors() {
			continue
		}
		*af.dst = *af.in
		effects.appleUpdates = append(effects.appleUpdates, appleOSUpdateEffect{
			device: af.device,
			old:    af.old,
			new:    *af.in,
		})
	}

	if invalid.HasErrors() {
		return effects, nil
	}

	// Windows OS updates.
	if m.WindowsUpdates != nil {
		if err := m.WindowsUpdates.Validate(); err != nil {
			invalid.Append("windows_updates", err.Error())
		} else if !mdm.WindowsUpdates.Equal(*m.WindowsUpdates) {
			mdm.WindowsUpdates = *m.WindowsUpdates
			effects.windowsChanged = true
			effects.windowsUpdates = *m.WindowsUpdates
		}
	}

	// Recovery lock passwords.
	if m.EnableRecoveryLockPassword.Set && m.EnableRecoveryLockPassword.Valid {
		newVal := m.EnableRecoveryLockPassword.Value
		if newVal != mdm.EnableRecoveryLockPassword {
			if newVal && !appleEnabled {
				invalid.Append("mdm.macos_recovery_lock_password_enabled", `Couldn't enable macos_recovery_lock_password_enabled because MDM features aren't turned on in Fleet.`)
			} else {
				mdm.EnableRecoveryLockPassword = newVal
				effects.recoveryChanged = true
				effects.recoveryEnabled = newVal
			}
		}
	}

	// Setup experience.
	if m.MacOSSetup != nil {
		oldSetup := mdm.MacOSSetup
		newSetup := oldSetup
		p := m.MacOSSetup
		if p.EnableEndUserAuthentication.Valid {
			newSetup.EnableEndUserAuthentication = p.EnableEndUserAuthentication.Value
		}
		if p.LockEndUserInfo.Valid {
			newSetup.LockEndUserInfo = p.LockEndUserInfo
		} else if p.EnableEndUserAuthentication.Valid &&
			p.EnableEndUserAuthentication.Value != oldSetup.EnableEndUserAuthentication {
			// When EUA changes and LockEndUserInfo is not explicitly set, keep
			// LockEndUserInfo in step with EUA.
			newSetup.LockEndUserInfo = optjson.SetBool(p.EnableEndUserAuthentication.Value)
		}
		if p.EnableReleaseDeviceManually.Valid {
			newSetup.EnableReleaseDeviceManually = p.EnableReleaseDeviceManually
		}
		if p.ManualAgentInstall.Valid {
			newSetup.ManualAgentInstall = p.ManualAgentInstall
		}
		if p.EnableManagedLocalAccount.Valid {
			newSetup.EnableManagedLocalAccount = p.EnableManagedLocalAccount
		}
		if p.EnableManagedLocalAccountWindows.Valid {
			newSetup.EnableManagedLocalAccountWindows = p.EnableManagedLocalAccountWindows
		}
		if p.EndUserLocalAccountType.Valid {
			newSetup.EndUserLocalAccountType = p.EndUserLocalAccountType
		}
		if p.Software.Valid {
			newSetup.Software = p.Software
		}
		newSetup.RequireAllSoftware = p.RequireAllSoftware
		newSetup.RequireAllSoftwareWindows = p.RequireAllSoftwareWindows
		newSetup.MacOSEnableBootstrapPackageDuringManualEnrollment = p.MacOSEnableBootstrapPackageDuringManualEnrollment
		newSetup.MacOSEnableBootstrapPackageDuringMigration = p.MacOSEnableBootstrapPackageDuringMigration

		needsBootstrapCheck := (p.ManualAgentInstall.Valid && p.ManualAgentInstall.Value) ||
			(newSetup.MacOSEnableBootstrapPackageDuringManualEnrollment && !oldSetup.MacOSEnableBootstrapPackageDuringManualEnrollment) ||
			(newSetup.MacOSEnableBootstrapPackageDuringMigration && !oldSetup.MacOSEnableBootstrapPackageDuringMigration)
		hasBootstrapPackage := specHasBootstrapPackage
		if !hasBootstrapPackage && needsBootstrapCheck && teamID != 0 {
			if _, err := svc.ds.GetMDMAppleBootstrapPackageMeta(ctx, teamID); err == nil {
				hasBootstrapPackage = true
			} else if !fleet.IsNotFound(err) {
				return effects, ctxerr.Wrap(ctx, err, "checking bootstrap package")
			}
		}

		if newSetup.EnableReleaseDeviceManually.Valid && newSetup.EnableReleaseDeviceManually.Value &&
			newSetup.EnableReleaseDeviceManually.Value != oldSetup.EnableReleaseDeviceManually.Value && !appleEnabled {
			invalid.Append("setup_experience.apple_enable_release_device_manually", setupExperienceNeedsMDMMessage)
		}
		if newSetup.RequireAllSoftware && !appleEnabled {
			invalid.Append("setup_experience.macos_require_all_software",
				`Couldn't update setup_experience.macos_require_all_software because MDM features aren't turned on in Fleet.`)
		}
		if newSetup.RequireAllSoftwareWindows && !windowsEnabled {
			invalid.Append("setup_experience.windows_require_all_software",
				`Couldn't update setup_experience.windows_require_all_software because MDM features aren't turned on in Fleet.`)
		}
		if newSetup.MacOSEnableBootstrapPackageDuringManualEnrollment && !oldSetup.MacOSEnableBootstrapPackageDuringManualEnrollment && !appleEnabled {
			invalid.Append("setup_experience.macos_enable_bootstrap_package_during_manual_enrollment", setupExperienceNeedsMDMMessage)
		}
		if newSetup.MacOSEnableBootstrapPackageDuringMigration && !oldSetup.MacOSEnableBootstrapPackageDuringMigration && !appleEnabled {
			invalid.Append("setup_experience.macos_enable_bootstrap_package_during_migration", setupExperienceNeedsMDMMessage)
		}
		if newSetup.EnableManagedLocalAccount.Value && !oldSetup.EnableManagedLocalAccount.Value && !appleEnabled {
			invalid.Append("setup_experience.macos_managed_local_account_enabled", setupExperienceNeedsMDMMessage)
		}
		if newSetup.EnableManagedLocalAccountWindows.Value && !oldSetup.EnableManagedLocalAccountWindows.Value && !windowsEnabled {
			invalid.Append("setup_experience.windows_managed_local_account_enabled",
				"Couldn’t enable setup_experience.windows_managed_local_account_enabled. "+fleet.WindowsMDMNotTurnedOnMessage)
		}
		if err := newSetup.ValidateAgainst(oldSetup, hasBootstrapPackage); err != nil {
			if !appendInvalidArgument(invalid, err) {
				invalid.Append("setup_experience", err.Error())
			}
		}
		if newSetup.EnableEndUserAuthentication && !oldSetup.EnableEndUserAuthentication {
			if !appleEnabled {
				invalid.Append("setup_experience.enable_end_user_authentication", setupExperienceNeedsMDMMessage)
			} else if !specMode && appCfg.MDM.EndUserAuthentication.IsEmpty() {
				invalid.Append("setup_experience.enable_end_user_authentication",
					`Couldn't enable setup_experience.enable_end_user_authentication because no IdP is configured for MDM features.`)
			} else if teamID != 0 {
				hasCustomURL, err := svc.HasCustomSetupAssistantConfigurationWebURL(ctx, &teamID)
				if err != nil {
					return effects, ctxerr.Wrap(ctx, err, "checking setup assistant configuration web url")
				}
				if hasCustomURL {
					invalid.Append("end_user_authentication", fleet.EndUserAuthDEPWebURLConfiguredErrMsg)
				}
			}
		}
		if newSetup.LockEndUserInfo.Valid && newSetup.LockEndUserInfo.Value && !newSetup.EnableEndUserAuthentication {
			invalid.Append("setup_experience.lock_end_user_info",
				`"enable_end_user_authentication" must be set to "true" in order to enable "lock_end_user_info".`)
		}
		if !invalid.HasErrors() {
			mdm.MacOSSetup = newSetup
			if oldSetup.EnableEndUserAuthentication != newSetup.EnableEndUserAuthentication {
				effects.euaChanged = true
				effects.euaEnabled = newSetup.EnableEndUserAuthentication
			}
			if oldSetup.EnableManagedLocalAccount.Value != newSetup.EnableManagedLocalAccount.Value {
				effects.managedAccountChanged = true
				effects.managedAccountEnabled = newSetup.EnableManagedLocalAccount.Value
				effects.managedAccountPlatform = "darwin"
			} else if oldSetup.EnableManagedLocalAccountWindows.Value != newSetup.EnableManagedLocalAccountWindows.Value {
				effects.managedAccountChanged = true
				effects.managedAccountEnabled = newSetup.EnableManagedLocalAccountWindows.Value
				effects.managedAccountPlatform = "windows"
			}
		}
	}

	// Host name template.
	if m.HostNameTemplate.Set && m.HostNameTemplate.Valid {
		tmpl := m.HostNameTemplate.Value
		if tmpl != "" {
			canReferenceSecrets := svc.authz.CanWriteSecretVariables(ctx) || strings.TrimSpace(tmpl) == mdm.HostNameTemplate
			validated, err := fleet.ValidateHostNameTemplateWithSecrets(ctx, svc.ds, tmpl, canReferenceSecrets)
			if err != nil {
				if !appendInvalidArgument(invalid, err) {
					return effects, ctxerr.Wrap(ctx, err, "validate host name template")
				}
			} else {
				tmpl = validated
			}
		}
		if !invalid.HasErrors() && mdm.HostNameTemplate != tmpl {
			mdm.HostNameTemplate = tmpl
			effects.hostNameTemplateChanged = true
			effects.hostNameTemplate = tmpl
		}
	}

	return effects, nil
}

func (svc *Service) applyTeamMDMEffects(
	ctx context.Context,
	team *fleet.Team,
	effects teamMDMUpdateEffects,
	appCfg *fleet.AppConfig,
) error {
	teamID := team.ID
	teamName := team.Name

	if effects.disk.macOSChanged && appCfg.MDM.EnabledAndConfigured {
		if svc.EnterpriseOverrides != nil && svc.EnterpriseOverrides.MDMAppleReconcileFileVaultProfile != nil {
			if err := svc.EnterpriseOverrides.MDMAppleReconcileFileVaultProfile(ctx, &teamID); err != nil {
				return ctxerr.Wrap(ctx, err, "reconcile team filevault profile")
			}
		}
	}
	for _, pc := range []struct {
		platform string
		changed  bool
	}{
		{"macos", effects.disk.macOSChanged},
		{"windows", effects.disk.windowsChanged},
		{"linux", effects.disk.linuxChanged},
	} {
		if !pc.changed {
			continue
		}
		idCopy, nameCopy := teamID, teamName
		if err := svc.NewActivity(ctx, authz.UserFromContext(ctx), fleet.ActivityTypeEditedDiskEncryptionSettings{
			FleetID:   &idCopy,
			FleetName: &nameCopy,
			Platform:  pc.platform,
		}); err != nil {
			return ctxerr.Wrap(ctx, err, "create activity for team disk encryption settings")
		}
	}

	for _, au := range effects.appleUpdates {
		if svc.EnterpriseOverrides != nil && svc.EnterpriseOverrides.MDMAppleEditedAppleOSUpdates != nil {
			if err := svc.EnterpriseOverrides.MDMAppleEditedAppleOSUpdates(ctx, &teamID, au.device, au.new); err != nil {
				return ctxerr.Wrap(ctx, err, "update Apple OS updates declaration")
			}
		}
		versionChanged := au.old.MinimumVersion.Value != au.new.MinimumVersion.Value ||
			au.old.Deadline.Value != au.new.Deadline.Value ||
			au.old.DeadlineDays.Value != au.new.DeadlineDays.Value ||
			au.old.DeadlineDays.Valid != au.new.DeadlineDays.Valid
		if versionChanged {
			idCopy, nameCopy := teamID, teamName
			var act fleet.ActivityDetails
			switch au.device {
			case fleet.MacOS:
				act = fleet.ActivityTypeEditedMacOSMinVersion{
					TeamID: &idCopy, TeamName: &nameCopy,
					MinimumVersion: au.new.MinimumVersion.Value, Deadline: au.new.Deadline.Value,
				}
			case fleet.IOS:
				act = fleet.ActivityTypeEditedIOSMinVersion{
					TeamID: &idCopy, TeamName: &nameCopy,
					MinimumVersion: au.new.MinimumVersion.Value, Deadline: au.new.Deadline.Value,
				}
			case fleet.IPadOS:
				act = fleet.ActivityTypeEditedIPadOSMinVersion{
					TeamID: &idCopy, TeamName: &nameCopy,
					MinimumVersion: au.new.MinimumVersion.Value, Deadline: au.new.Deadline.Value,
				}
			case fleet.TvOS:
				act = fleet.ActivityTypeEditedTvOSMinVersion{
					TeamID: &idCopy, TeamName: &nameCopy,
					MinimumVersion: au.new.MinimumVersion.Value, Deadline: au.new.Deadline.Value,
				}
			}
			if act != nil {
				if err := svc.NewActivity(ctx, authz.UserFromContext(ctx), act); err != nil {
					return ctxerr.Wrap(ctx, err, "create activity for Apple OS updates")
				}
			}
		}
		if au.device == fleet.MacOS && au.old.UpdateNewHosts.Value != au.new.UpdateNewHosts.Value {
			idCopy, nameCopy := teamID, teamName
			var act fleet.ActivityDetails
			if au.new.UpdateNewHosts.Value {
				act = fleet.ActivityTypeEnabledMacosUpdateNewHosts{TeamID: &idCopy, TeamName: &nameCopy}
			} else {
				act = fleet.ActivityTypeDisabledMacosUpdateNewHosts{TeamID: &idCopy, TeamName: &nameCopy}
			}
			if err := svc.NewActivity(ctx, authz.UserFromContext(ctx), act); err != nil {
				return ctxerr.Wrap(ctx, err, "create activity for macOS update new hosts")
			}
		}
	}

	if effects.windowsChanged {
		if svc.EnterpriseOverrides != nil {
			if effects.windowsUpdates.DeadlineDays.Valid {
				if svc.EnterpriseOverrides.MDMWindowsEnableOSUpdates != nil {
					if err := svc.EnterpriseOverrides.MDMWindowsEnableOSUpdates(ctx, &teamID, effects.windowsUpdates); err != nil {
						return ctxerr.Wrap(ctx, err, "update Windows OS updates profile")
					}
				}
			} else if svc.EnterpriseOverrides.MDMWindowsDisableOSUpdates != nil {
				if err := svc.EnterpriseOverrides.MDMWindowsDisableOSUpdates(ctx, &teamID); err != nil {
					return ctxerr.Wrap(ctx, err, "remove Windows OS updates profile")
				}
			}
		}
		var deadline, grace *int
		if effects.windowsUpdates.DeadlineDays.Valid {
			v := effects.windowsUpdates.DeadlineDays.Value
			deadline = &v
		}
		if effects.windowsUpdates.GracePeriodDays.Valid {
			v := effects.windowsUpdates.GracePeriodDays.Value
			grace = &v
		}
		idCopy, nameCopy := teamID, teamName
		if err := svc.NewActivity(ctx, authz.UserFromContext(ctx), fleet.ActivityTypeEditedWindowsUpdates{
			TeamID:          &idCopy,
			TeamName:        &nameCopy,
			DeadlineDays:    deadline,
			GracePeriodDays: grace,
		}); err != nil {
			return ctxerr.Wrap(ctx, err, "create activity for Windows OS updates")
		}
	}

	if effects.recoveryChanged {
		idCopy, nameCopy := teamID, teamName
		var act fleet.ActivityDetails
		if effects.recoveryEnabled {
			act = fleet.ActivityTypeEnabledRecoveryLockPasswords{TeamID: &idCopy, TeamName: &nameCopy}
		} else {
			act = fleet.ActivityTypeDisabledRecoveryLockPasswords{TeamID: &idCopy, TeamName: &nameCopy}
		}
		if err := svc.NewActivity(ctx, authz.UserFromContext(ctx), act); err != nil {
			return ctxerr.Wrap(ctx, err, "create activity for team recovery lock passwords")
		}
	}

	if effects.euaChanged {
		if svc.EnterpriseOverrides != nil && svc.EnterpriseOverrides.MDMAppleSyncDEPProfiles != nil {
			if err := svc.EnterpriseOverrides.MDMAppleSyncDEPProfiles(ctx); err != nil {
				return ctxerr.Wrap(ctx, err, "sync DEP profiles after team end user authentication change")
			}
		}
		idCopy, nameCopy := teamID, teamName
		var act fleet.ActivityDetails
		if effects.euaEnabled {
			act = fleet.ActivityTypeEnabledMacosSetupEndUserAuth{TeamID: &idCopy, TeamName: &nameCopy}
		} else {
			act = fleet.ActivityTypeDisabledMacosSetupEndUserAuth{TeamID: &idCopy, TeamName: &nameCopy}
		}
		if err := svc.NewActivity(ctx, authz.UserFromContext(ctx), act); err != nil {
			return ctxerr.Wrap(ctx, err, "create activity for team end user authentication")
		}
	}
	if effects.managedAccountChanged {
		idCopy, nameCopy := teamID, teamName
		var act fleet.ActivityDetails
		if effects.managedAccountEnabled {
			act = fleet.ActivityTypeEnabledManagedLocalAccount{TeamID: &idCopy, TeamName: &nameCopy, Platform: effects.managedAccountPlatform}
		} else {
			act = fleet.ActivityTypeDisabledManagedLocalAccount{TeamID: &idCopy, TeamName: &nameCopy, Platform: effects.managedAccountPlatform}
		}
		if err := svc.NewActivity(ctx, authz.UserFromContext(ctx), act); err != nil {
			return ctxerr.Wrap(ctx, err, "create activity for team managed local account")
		}
	}

	if effects.hostNameTemplateChanged {
		if svc.EnterpriseOverrides != nil && svc.EnterpriseOverrides.ApplyHostNameTemplateChange != nil {
			if err := svc.EnterpriseOverrides.ApplyHostNameTemplateChange(ctx, team, effects.hostNameTemplate); err != nil {
				return ctxerr.Wrap(ctx, err, "apply team host name template")
			}
		}
	}
	return nil
}

func copyAgentOptions(raw *json.RawMessage) *json.RawMessage {
	if raw == nil {
		return nil
	}
	cp := make(json.RawMessage, len(*raw))
	copy(cp, *raw)
	return &cp
}

func appleOSUpdatesSpecProvided(u fleet.AppleOSUpdateSettings) bool {
	return u.UpdateNewHosts.Set || u.MinimumVersion.Set || u.Deadline.Set || u.DeadlineDays.Set
}

func windowsUpdatesSpecProvided(w fleet.WindowsUpdates) bool {
	return w.DeadlineDays.Set || w.GracePeriodDays.Set
}

func teamSpecSetupRelevant(spec *fleet.TeamSpec) bool {
	s := spec.MDM.MacOSSetup
	if spec.MDMSetupExperienceSet || s.EnableEndUserAuthentication || s.BootstrapPackage.Set {
		return true
	}
	if s.LockEndUserInfo.Set || s.EnableReleaseDeviceManually.Set || s.ManualAgentInstall.Set ||
		s.EnableManagedLocalAccount.Set || s.EnableManagedLocalAccountWindows.Set ||
		s.EndUserLocalAccountType.Set || s.Software.Set {
		return true
	}
	return s.RequireAllSoftware || s.RequireAllSoftwareWindows ||
		s.MacOSEnableBootstrapPackageDuringManualEnrollment || s.MacOSEnableBootstrapPackageDuringMigration
}

func teamSpecMDMPayload(spec *fleet.TeamSpec) (*fleet.TeamPayloadMDM, bool, bool, error) {
	m := &spec.MDM
	payload := &fleet.TeamPayloadMDM{
		EnableDiskEncryption:       m.EnableDiskEncryption,
		EnableRecoveryLockPassword: m.EnableRecoveryLockPassword,
		RequireBitLockerPIN:        m.RequireBitLockerPIN,
		HostNameTemplate:           m.HostNameTemplate,
	}
	if appleOSUpdatesSpecProvided(m.MacOSUpdates) {
		v := m.MacOSUpdates
		payload.MacOSUpdates = &v
	}
	if appleOSUpdatesSpecProvided(m.IOSUpdates) {
		v := m.IOSUpdates
		payload.IOSUpdates = &v
	}
	if appleOSUpdatesSpecProvided(m.IPadOSUpdates) {
		v := m.IPadOSUpdates
		payload.IPadOSUpdates = &v
	}
	if appleOSUpdatesSpecProvided(m.TvOSUpdates) {
		v := m.TvOSUpdates
		payload.TvOSUpdates = &v
	}
	if windowsUpdatesSpecProvided(m.WindowsUpdates) {
		v := m.WindowsUpdates
		payload.WindowsUpdates = &v
	}
	if m.MacOSSettings != nil {
		var ms fleet.MacOSSettings
		set, err := ms.FromMap(m.MacOSSettings)
		if err != nil {
			return nil, false, false, err
		}
		if len(set) > 0 {
			pmac := &fleet.TeamPayloadMacOSSettings{}
			if set["enable_disk_encryption"] {
				pmac.EnableDiskEncryption = ms.EnableDiskEncryption
			}
			if set["enable_escrow_disk_encryption_key"] {
				pmac.EnableEscrowDiskEncryptionKey = ms.EnableEscrowDiskEncryptionKey
			}
			payload.MacOSSettings = pmac
		}
	}
	if m.WindowsSettings.EnableDiskEncryption.Valid || m.WindowsSettings.RequireBitLockerPIN.Valid {
		payload.WindowsSettings = &fleet.TeamPayloadWindowsSettings{
			EnableDiskEncryption: m.WindowsSettings.EnableDiskEncryption,
			RequireBitLockerPIN:  m.WindowsSettings.RequireBitLockerPIN,
		}
	}
	if m.LinuxSettings.EnableEscrowDiskEncryptionKey.Valid {
		payload.LinuxSettings = &fleet.TeamPayloadLinuxSettings{
			EnableEscrowDiskEncryptionKey: m.LinuxSettings.EnableEscrowDiskEncryptionKey,
		}
	}
	if teamSpecSetupRelevant(spec) {
		setup := &fleet.TeamPayloadMacOSSetup{MacOSSetup: m.MacOSSetup.MacOSSetup}
		if spec.EnableEndUserAuthenticationSet || m.MacOSSetup.EnableEndUserAuthentication {
			setup.EnableEndUserAuthentication = optjson.SetBool(m.MacOSSetup.EnableEndUserAuthentication)
		}
		payload.MacOSSetup = setup
	}
	specHasBootstrap := m.MacOSSetup.BootstrapPackage.Valid && m.MacOSSetup.BootstrapPackage.Value != ""
	relevant := payload.EnableDiskEncryption.Valid || payload.EnableRecoveryLockPassword.Valid ||
		payload.RequireBitLockerPIN.Valid || payload.MacOSUpdates != nil || payload.IOSUpdates != nil ||
		payload.IPadOSUpdates != nil || payload.TvOSUpdates != nil || payload.WindowsUpdates != nil ||
		payload.MacOSSettings != nil || payload.WindowsSettings != nil || payload.LinuxSettings != nil ||
		payload.MacOSSetup != nil || payload.HostNameTemplate.Set || specHasBootstrap
	return payload, specHasBootstrap, relevant, nil
}

func (svc *Service) applyTeamSpecMDMPayload(
	ctx context.Context,
	team *fleet.Team,
	isNew bool,
	payload *fleet.TeamPayloadMDM,
	specHasBootstrap bool,
	appCfg *fleet.AppConfig,
	invalid *fleet.InvalidArgumentError,
) (teamMDMUpdateEffects, error) {
	if specHasBootstrap && !appCfg.MDM.EnabledAndConfigured {
		invalid.Append("setup_experience.macos_bootstrap_package", setupExperienceNeedsMDMMessage)
		return teamMDMUpdateEffects{}, nil
	}
	return svc.applyTeamMDMPayload(ctx, team.ID, &team.Config.MDM, payload, appCfg, invalid, true, !isNew, specHasBootstrap)
}

func applyTeamSpecFeatures(team *fleet.Team, raw *json.RawMessage, appCfg *fleet.AppConfig, isNew bool) (oldHD fleet.HistoricalDataSettings, changed bool, err error) {
	if raw == nil {
		if isNew {
			team.Config.Features = *appCfg.Features.Copy()
		}
		return team.Config.Features.HistoricalData, false, nil
	}
	oldHD = team.Config.Features.HistoricalData
	features := fleet.Features{}
	features.ApplyDefaultsForNewInstalls()
	if err := json.Unmarshal(*raw, &features); err != nil {
		return oldHD, false, err
	}
	team.Config.Features = features
	return oldHD, oldHD != features.HistoricalData, nil
}

func applyTeamSpecSoftware(team *fleet.Team, spec *fleet.SoftwareSpec) {
	if spec == nil {
		return
	}
	if team.Config.Software == nil {
		team.Config.Software = &fleet.SoftwareSpec{}
	}
	if spec.Packages.Set {
		team.Config.Software.Packages = spec.Packages
	}
	if spec.FleetMaintainedApps.Set {
		team.Config.Software.FleetMaintainedApps = spec.FleetMaintainedApps
	}
	if spec.AppStoreApps.Set {
		team.Config.Software.AppStoreApps = spec.AppStoreApps
	}
}

func applyTeamSpecIntegrations(team *fleet.Team, spec *fleet.TeamSpecIntegrations) bool {
	changed := false
	if spec.GoogleCalendar != nil {
		cp := *spec.GoogleCalendar
		team.Config.Integrations.GoogleCalendar = &cp
	}
	if spec.ConditionalAccessEnabled != nil {
		team.Config.Integrations.ConditionalAccessEnabled = optjson.SetBool(*spec.ConditionalAccessEnabled)
		changed = true
	}
	return changed
}

func teamSpecWebhooksOrIntegrationsProvided(spec *fleet.TeamSpec) bool {
	ws := spec.WebhookSettings
	if ws.HostStatusWebhook != nil || ws.FailingPoliciesWebhook != nil || ws.HostActivitiesWebhook != nil {
		return true
	}
	return spec.Integrations.GoogleCalendar != nil || spec.Integrations.ConditionalAccessEnabled != nil
}
