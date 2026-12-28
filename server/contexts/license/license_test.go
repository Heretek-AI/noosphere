package license

import (
	"context"
	"testing"

	"github.com/Heretek-AI/noosphere/server/fleet"
	"github.com/stretchr/testify/require"
)

func TestLicenseContext(t *testing.T) {
	free := NewContext(context.Background(), &fleet.LicenseInfo{Tier: fleet.TierFree})
	got, ok := FromContext(free)
	require.True(t, ok)
	require.Equal(t, fleet.TierFree, got.GetTier())
	require.True(t, got.IsAllowDisableTelemetry())

	premium := NewContext(context.Background(), &fleet.LicenseInfo{Tier: fleet.TierPremium})
	got, ok = FromContext(premium)
	require.True(t, ok)
	require.Equal(t, fleet.TierPremium, got.GetTier())
	require.True(t, got.IsAllowDisableTelemetry())

	_, ok = FromContext(context.Background())
	require.False(t, ok)
}
