package extensions

import (
	"context"
	"strings"
	"testing"

	"github.com/Heretek-AI/noosphere/pkg/optjson"
	"github.com/Heretek-AI/noosphere/server/fleet"
	"github.com/Heretek-AI/noosphere/server/mock"
	"github.com/stretchr/testify/require"
)

func TestWindowsOSUpdatesSyncML(t *testing.T) {
	updates := fleet.WindowsUpdates{
		DeadlineDays:    optjson.SetInt(5),
		GracePeriodDays: optjson.SetInt(2),
	}
	syncML := string(windowsOSUpdatesSyncML(updates))
	for _, loc := range []string{
		"ConfigureDeadlineForFeatureUpdates",
		"ConfigureDeadlineForQualityUpdates",
		"ConfigureDeadlineGracePeriod",
		"ConfigureDeadlineGracePeriodForFeatureUpdates",
		"ConfigureDeadlineNoAutoRebootForQualityUpdates",
		"ConfigureDeadlineNoAutoRebootForFeatureUpdates",
	} {
		require.Contains(t, syncML, loc)
	}
	require.Contains(t, syncML, "<Data>5</Data>")
	require.Contains(t, syncML, "<Data>2</Data>")
	require.Equal(t, 6, strings.Count(syncML, "<LocURI>"))
}

func TestApplyAppleOSUpdatesDeclaration(t *testing.T) {
	ctx := context.Background()
	ds := new(mock.Store)
	var got *fleet.MDMAppleDeclaration
	var gotVars []fleet.FleetVarName
	ds.SetOrUpdateMDMAppleDeclarationFunc = func(_ context.Context, d *fleet.MDMAppleDeclaration, vars []fleet.FleetVarName, _ fleet.MDMAppleActivationAction) (*fleet.MDMAppleDeclaration, error) {
		got = d
		gotVars = vars
		return d, nil
	}
	require.NoError(t, applyAppleOSUpdatesDeclaration(ctx, ds, nil, fleet.MacOS, fleet.AppleOSUpdateSettings{
		MinimumVersion: optjson.SetString("14.6.1"),
		Deadline:       optjson.SetString("2025-01-02"),
	}))
	require.NotNil(t, got)
	require.Equal(t, "Fleet macOS OS Updates", got.Name)
	require.Contains(t, string(got.RawJSON), `"TargetOSVersion": "14.6.1"`)
	require.Contains(t, string(got.RawJSON), `"TargetLocalDateTime": "2025-01-02T12:00:00"`)
	require.Empty(t, gotVars)

	require.NoError(t, applyAppleOSUpdatesDeclaration(ctx, ds, nil, fleet.IOS, fleet.AppleOSUpdateSettings{
		MinimumVersion: optjson.SetString("latest"),
		DeadlineDays:   optjson.SetInt(7),
	}))
	require.Equal(t, "Fleet iOS OS Updates", got.Name)
	require.Contains(t, string(got.RawJSON), "$FLEET_VAR_HOST_TARGET_OS_VERSION")
	require.Contains(t, string(got.RawJSON), "${FLEET_VAR_HOST_TARGET_OS_DEADLINE}T12:00:00")
	require.ElementsMatch(t, []fleet.FleetVarName{fleet.FleetVarHostTargetOSVersion, fleet.FleetVarHostTargetOSDeadline}, gotVars)

	deleted := false
	ds.DeleteMDMAppleDeclarationByNameFunc = func(context.Context, *uint, string) error {
		deleted = true
		return nil
	}
	require.NoError(t, applyAppleOSUpdatesDeclaration(ctx, ds, nil, fleet.MacOS, fleet.AppleOSUpdateSettings{}))
	require.True(t, deleted)
}
