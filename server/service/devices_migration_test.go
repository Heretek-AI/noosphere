package service

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Heretek-AI/noosphere/server/fleet"
	fleet_mock "github.com/Heretek-AI/noosphere/server/mock"
	"github.com/Heretek-AI/noosphere/server/ptr"
	"github.com/stretchr/testify/require"
)

func TestTriggerMigrateMDMDevice(t *testing.T) {
	var calls atomic.Int32
	var gotPayload fleet.MigrateMDMDeviceWebhookPayload
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		body, _ := io.ReadAll(r.Body)
		require.NoError(t, json.Unmarshal(body, &gotPayload))
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(webhook.Close)

	ds := new(fleet_mock.Store)
	migration := fleet.MacOSMigration{Enable: true, Mode: fleet.MacOSMigrationModeVoluntary, WebhookURL: webhook.URL}
	ds.AppConfigFunc = func(context.Context) (*fleet.AppConfig, error) {
		cfg := &fleet.AppConfig{}
		cfg.MDM.MacOSMigration = migration
		return cfg, nil
	}
	mdmInfo := &fleet.HostMDM{HostID: 10, Enrolled: true, InstalledFromDep: false, Name: "ExampleMDM"}
	ds.GetHostMDMFunc = func(context.Context, uint) (*fleet.HostMDM, error) { return mdmInfo, nil }
	var updatedUntil *time.Time
	ds.UpdateHostRefetchCriticalQueriesUntilFunc = func(_ context.Context, hostID uint, until *time.Time) error {
		require.Equal(t, uint(10), hostID)
		updatedUntil = until
		return nil
	}
	svc, ctx := newTestService(t, ds, nil, nil)

	host := &fleet.Host{
		ID: 10, UUID: "host-uuid-1", HardwareSerial: "serial-1", Hostname: "host.local",
		Platform: "darwin", OSVersion: "macOS 15.0", OsqueryHostID: ptr.String("osquery-1"),
	}
	require.NoError(t, svc.TriggerMigrateMDMDevice(ctx, host))
	require.EqualValues(t, 1, calls.Load())
	require.Equal(t, host.ID, gotPayload.Host.ID)
	require.Equal(t, host.UUID, gotPayload.Host.UUID)
	require.Equal(t, host.HardwareSerial, gotPayload.Host.HardwareSerial)
	require.NotNil(t, updatedUntil)
	require.True(t, updatedUntil.After(time.Now()))

	// A recent refetch window suppresses the webhook.
	require.NoError(t, svc.TriggerMigrateMDMDevice(ctx, host))
	require.EqualValues(t, 1, calls.Load())

	// Ineligible host (already enrolled in Fleet MDM).
	fleetMDM := &fleet.HostMDM{HostID: 10, Enrolled: true, Name: fleet.WellKnownMDMFleet, ConnectedToFleet: true}
	ds.GetHostMDMFunc = func(context.Context, uint) (*fleet.HostMDM, error) { return fleetMDM, nil }
	host.RefetchCriticalQueriesUntil = nil
	err := svc.TriggerMigrateMDMDevice(ctx, host)
	var badReq *fleet.BadRequestError
	require.ErrorAs(t, err, &badReq)
	require.EqualValues(t, 1, calls.Load())

	// Disabled configuration.
	migration.Enable = false
	ds.GetHostMDMFunc = func(context.Context, uint) (*fleet.HostMDM, error) { return mdmInfo, nil }
	err = svc.TriggerMigrateMDMDevice(ctx, host)
	require.ErrorAs(t, err, &badReq)
}
