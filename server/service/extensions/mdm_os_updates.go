package extensions

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Heretek-AI/noosphere/server/contexts/ctxerr"
	"github.com/Heretek-AI/noosphere/server/fleet"
	fleetmdm "github.com/Heretek-AI/noosphere/server/mdm"
	apple_mdm "github.com/Heretek-AI/noosphere/server/mdm/apple"
)

type osUpdateDeclarationPayload struct {
	TargetOSVersion     string `json:"TargetOSVersion"`
	TargetLocalDateTime string `json:"TargetLocalDateTime"`
}

type osUpdateDeclaration struct {
	Type       string                     `json:"Type"`
	Identifier string                     `json:"Identifier"`
	Payload    osUpdateDeclarationPayload `json:"Payload"`
}

func appleOSUpdateDeclarationTarget(device fleet.AppleDevice) (name, identifier string, ok bool) {
	switch device {
	case fleet.MacOS:
		return fleetmdm.FleetMacOSUpdatesProfileName, apple_mdm.MacOSDDMSoftwareUpdateIdentifier, true
	case fleet.IOS:
		return fleetmdm.FleetIOSUpdatesProfileName, apple_mdm.IOSDDMSoftwareUpdateIdentifier, true
	case fleet.IPadOS:
		return fleetmdm.FleetIPadOSUpdatesProfileName, apple_mdm.IpadOSDDMSoftwareUpdateIdentifier, true
	case fleet.TvOS:
		return fleetmdm.FleetTvOSUpdatesProfileName, apple_mdm.TvOSDDMSoftwareUpdateIdentifier, true
	default:
		return "", "", false
	}
}

// applyAppleOSUpdatesDeclaration creates, updates, or removes the reserved DDM
// software-update enforcement declaration for the given platform and scope.
func applyAppleOSUpdatesDeclaration(ctx context.Context, ds fleet.Datastore, teamID *uint, device fleet.AppleDevice, updates fleet.AppleOSUpdateSettings) error {
	name, identifier, ok := appleOSUpdateDeclarationTarget(device)
	if !ok {
		return fmt.Errorf("unsupported Apple device %d", device)
	}
	if !updates.Configured() {
		return ds.DeleteMDMAppleDeclarationByName(ctx, teamID, name)
	}

	var (
		targetVersion  string
		targetDeadline string
		usesVars       []fleet.FleetVarName
	)
	if updates.EnforcesLatestVersion() {
		targetVersion = "$FLEET_VAR_HOST_TARGET_OS_VERSION"
		targetDeadline = "${FLEET_VAR_HOST_TARGET_OS_DEADLINE}T12:00:00"
		usesVars = []fleet.FleetVarName{
			fleet.FleetVarHostTargetOSVersion,
			fleet.FleetVarHostTargetOSDeadline,
		}
	} else {
		targetVersion = updates.MinimumVersion.Value
		targetDeadline = updates.Deadline.Value + "T12:00:00"
	}

	raw, err := json.MarshalIndent(osUpdateDeclaration{
		Type:       apple_mdm.DeclarationTypeSoftwareUpdate,
		Identifier: identifier,
		Payload: osUpdateDeclarationPayload{
			TargetOSVersion:     targetVersion,
			TargetLocalDateTime: targetDeadline,
		},
	}, "", "  ")
	if err != nil {
		return ctxerr.Wrap(ctx, err, "marshal Apple OS updates declaration")
	}
	decl := &fleet.MDMAppleDeclaration{
		Name:       name,
		Identifier: identifier,
		TeamID:     teamID,
		RawJSON:    raw,
		Scope:      fleet.PayloadScopeSystem,
	}
	if _, err := ds.SetOrUpdateMDMAppleDeclaration(ctx, decl, usesVars, fleet.MDMAppleActivationApply); err != nil {
		return ctxerr.Wrap(ctx, err, "upsert Apple OS updates declaration")
	}
	return nil
}

// applyWindowsOSUpdatesProfile creates, updates, or removes Fleet's reserved
// Windows OS Updates configuration profile for the scope.
func applyWindowsOSUpdatesProfile(ctx context.Context, ds fleet.Datastore, teamID *uint, updates fleet.WindowsUpdates) error {
	if !updates.Configured() {
		return ds.DeleteMDMWindowsConfigProfileByTeamAndName(ctx, teamID, fleetmdm.FleetWindowsOSUpdatesProfileName)
	}
	syncML := windowsOSUpdatesSyncML(updates)
	return ds.SetOrUpdateMDMWindowsConfigProfile(ctx, fleet.MDMWindowsConfigProfile{
		TeamID: teamID,
		Name:   fleetmdm.FleetWindowsOSUpdatesProfileName,
		SyncML: syncML,
	})
}

func windowsOSUpdatesSyncML(updates fleet.WindowsUpdates) []byte {
	type policy struct {
		loc   string
		value int
	}
	policies := []policy{
		{"./Device/Vendor/MSFT/Policy/Config/Update/ConfigureDeadlineForFeatureUpdates", updates.DeadlineDays.Value},
		{"./Device/Vendor/MSFT/Policy/Config/Update/ConfigureDeadlineForQualityUpdates", updates.DeadlineDays.Value},
		{"./Device/Vendor/MSFT/Policy/Config/Update/ConfigureDeadlineGracePeriod", updates.GracePeriodDays.Value},
		{"./Device/Vendor/MSFT/Policy/Config/Update/ConfigureDeadlineGracePeriodForFeatureUpdates", updates.GracePeriodDays.Value},
		{"./Device/Vendor/MSFT/Policy/Config/Update/ConfigureDeadlineNoAutoRebootForQualityUpdates", 1},
		{"./Device/Vendor/MSFT/Policy/Config/Update/ConfigureDeadlineNoAutoRebootForFeatureUpdates", 1},
	}
	var b strings.Builder
	b.WriteString("<Atomic>")
	for _, p := range policies {
		b.WriteString("<Replace><Item><Target><LocURI>")
		b.WriteString(p.loc)
		b.WriteString("</LocURI></Target><Meta><Format xmlns=\"syncml:metinf\">int</Format></Meta><Data>")
		b.WriteString(fmt.Sprintf("%d", p.value))
		b.WriteString("</Data></Item></Replace>")
	}
	b.WriteString("</Atomic>")
	return []byte(b.String())
}
