package service

import (
	"testing"

	"github.com/Heretek-AI/noosphere/server/fleet"
	"github.com/Heretek-AI/noosphere/server/mock"
	"github.com/Heretek-AI/noosphere/server/test"
	"github.com/stretchr/testify/require"
)

// TestBitLockerPINRequiresPremium checks the Free stubs. The Premium implementation is tested in ee/server/service.
func TestBitLockerPINRequiresPremium(t *testing.T) {
	svc, ctx := newTestService(t, new(mock.Store), nil, nil, &TestServerOpts{SkipCreateTestUsers: true})
	host := &fleet.Host{ID: 1, UUID: "host-uuid", Platform: "windows"}
	ctx = test.HostContext(ctx, host)

	require.ErrorIs(t, svc.SubmitBitLockerPIN(ctx, host, "123456"), fleet.ErrMissingLicense)
	_, _, err := svc.GetBitLockerPINForHost(ctx)
	require.ErrorIs(t, err, fleet.ErrMissingLicense)
	require.ErrorIs(t, svc.SetBitLockerPINOutcome(ctx, "req-1", fleet.BitLockerPINRequestSet, ""), fleet.ErrMissingLicense)

	// The My device page gets no PIN fields, so it shows the Manage BitLocker instructions.
	canSetPIN, req, err := svc.BitLockerPINStateForDevice(ctx, host)
	require.NoError(t, err)
	require.False(t, canSetPIN)
	require.Nil(t, req)
}
