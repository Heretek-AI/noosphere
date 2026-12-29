package service

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/Heretek-AI/noosphere/pkg/optjson"
	activity_api "github.com/Heretek-AI/noosphere/server/activity/api"
	"github.com/Heretek-AI/noosphere/server/fleet"
	"github.com/Heretek-AI/noosphere/server/mdm"
	microsoft_mdm "github.com/Heretek-AI/noosphere/server/mdm/microsoft"
	"github.com/Heretek-AI/noosphere/server/mock"
	"github.com/Heretek-AI/noosphere/server/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func bitLockerTestAppConfig() *fleet.AppConfig {
	cfg := &fleet.AppConfig{}
	cfg.MDM.WindowsSettings.EnableDiskEncryption = optjson.SetBool(true)
	cfg.MDM.WindowsSettings.RequireBitLockerPIN = optjson.SetBool(true)
	cfg.MDM.RequireBitLockerPIN = optjson.SetBool(true)
	return cfg
}

func TestBitLockerPINHandoff(t *testing.T) {
	host := &fleet.Host{ID: 1, UUID: "host-uuid", Platform: "windows", ComputerName: "win-host", Hostname: "win-host"}

	ds := new(mock.Store)
	ds.AppConfigFunc = func(ctx context.Context) (*fleet.AppConfig, error) {
		return bitLockerTestAppConfig(), nil
	}
	ds.GetMDMWindowsHostConfigStateFunc = func(ctx context.Context, hostUUID string) (*fleet.MDMWindowsHostConfigState, error) {
		return &fleet.MDMWindowsHostConfigState{FleetdBitLockerPINCapable: true}, nil
	}
	ds.GetMDMWindowsBitLockerStatusFunc = func(ctx context.Context, host *fleet.Host) (*fleet.HostMDMDiskEncryption, error) {
		return &fleet.HostMDMDiskEncryption{ActionRequired: new(fleet.ActionRequiredCreatePIN)}, nil
	}
	var queuedPIN string
	ds.QueueBitLockerPINRequestFunc = func(ctx context.Context, host *fleet.Host, encryptedPIN string) error {
		require.Equal(t, uint(1), host.ID)
		queuedPIN = encryptedPIN
		return nil
	}
	ds.GetBitLockerPINRequestFunc = func(ctx context.Context, hostID uint) (*fleet.HostBitLockerPINRequest, error) {
		return &fleet.HostBitLockerPINRequest{Status: fleet.BitLockerPINRequestPending}, nil
	}
	ds.TakeBitLockerPINRequestFunc = func(ctx context.Context, host *fleet.Host) (string, string, error) {
		return queuedPIN, "req-uuid", nil
	}
	var gotOutcome fleet.BitLockerPINRequestStatus
	var gotClientError string
	ds.SetBitLockerPINRequestOutcomeFunc = func(ctx context.Context, host *fleet.Host, requestUUID string, outcome fleet.BitLockerPINRequestStatus, clientError string) error {
		require.Equal(t, "req-uuid", requestUUID)
		gotOutcome, gotClientError = outcome, clientError
		return nil
	}
	var refetched bool
	ds.UpdateHostRefetchRequestedFunc = func(ctx context.Context, hostID uint, value bool) error {
		require.Equal(t, host.ID, hostID)
		refetched = value
		return nil
	}

	opts := &TestServerOpts{SkipCreateTestUsers: true}
	svc, ctx := newTestService(t, ds, nil, nil, opts)
	ctx = test.HostContext(ctx, host)

	require.NoError(t, svc.SubmitBitLockerPIN(ctx, host, "123456"))
	require.NotEmpty(t, queuedPIN)
	assert.NotEqual(t, "123456", queuedPIN, "the PIN must be encrypted at rest")
	decrypted, err := mdm.DecodeAndDecrypt(queuedPIN, "72414F4A688151F75D032F5CDA095FC4")
	require.NoError(t, err)
	assert.Equal(t, "123456", decrypted)

	canSet, req, err := svc.BitLockerPINStateForDevice(ctx, host)
	require.NoError(t, err)
	assert.True(t, canSet)
	require.NotNil(t, req)
	assert.Equal(t, fleet.BitLockerPINRequestPending, req.Status)

	pin, requestUUID, err := svc.GetBitLockerPINForHost(ctx)
	require.NoError(t, err)
	assert.Equal(t, "123456", pin)
	assert.Equal(t, "req-uuid", requestUUID)

	var gotActivity fleet.ActivityDetails
	var gotUser *activity_api.User
	opts.ActivityMock.NewActivityFunc = func(ctx context.Context, user *activity_api.User, activity activity_api.ActivityDetails) error {
		gotUser, gotActivity = user, activity
		return nil
	}
	require.NoError(t, svc.SetBitLockerPINOutcome(ctx, "req-uuid", fleet.BitLockerPINRequestSet, "ignored"))
	assert.Equal(t, fleet.BitLockerPINRequestSet, gotOutcome)
	assert.Empty(t, gotClientError)
	assert.True(t, refetched)
	assert.Nil(t, gotUser, "the end user set the PIN, not an admin")
	act, ok := gotActivity.(fleet.ActivityTypeCreatedDiskEncryptionPIN)
	require.True(t, ok, "got activity %T", gotActivity)
	assert.Equal(t, host.ID, act.HostID)
	assert.Equal(t, host.DisplayName(), act.HostDisplayName)
}

func TestBitLockerPINValidationAndState(t *testing.T) {
	host := &fleet.Host{ID: 1, UUID: "host-uuid", Platform: "windows"}

	t.Run("invalid pin", func(t *testing.T) {
		ds := new(mock.Store)
		ds.AppConfigFunc = func(ctx context.Context) (*fleet.AppConfig, error) { return bitLockerTestAppConfig(), nil }
		ds.GetMDMWindowsHostConfigStateFunc = func(ctx context.Context, hostUUID string) (*fleet.MDMWindowsHostConfigState, error) {
			return &fleet.MDMWindowsHostConfigState{FleetdBitLockerPINCapable: true}, nil
		}
		ds.GetMDMWindowsBitLockerStatusFunc = func(ctx context.Context, host *fleet.Host) (*fleet.HostMDMDiskEncryption, error) {
			return &fleet.HostMDMDiskEncryption{ActionRequired: new(fleet.ActionRequiredCreatePIN)}, nil
		}
		svc, ctx := newTestService(t, ds, nil, nil, &TestServerOpts{SkipCreateTestUsers: true})
		err := svc.SubmitBitLockerPIN(ctx, host, "12\t345")
		require.ErrorContains(t, err, microsoft_mdm.BitLockerPINInvalidCharsMessage)
	})

	t.Run("agent without capability", func(t *testing.T) {
		ds := new(mock.Store)
		ds.AppConfigFunc = func(ctx context.Context) (*fleet.AppConfig, error) { return bitLockerTestAppConfig(), nil }
		ds.GetMDMWindowsHostConfigStateFunc = func(ctx context.Context, hostUUID string) (*fleet.MDMWindowsHostConfigState, error) {
			return &fleet.MDMWindowsHostConfigState{}, nil
		}
		ds.GetBitLockerPINRequestFunc = func(ctx context.Context, hostID uint) (*fleet.HostBitLockerPINRequest, error) {
			return nil, newNotFoundError()
		}
		svc, ctx := newTestService(t, ds, nil, nil, &TestServerOpts{SkipCreateTestUsers: true})
		err := svc.SubmitBitLockerPIN(ctx, host, "123456")
		require.ErrorContains(t, err, "too old to set a BitLocker PIN")
		var statusErr interface{ Status() int }
		require.ErrorAs(t, err, &statusErr)
		assert.Equal(t, http.StatusBadRequest, statusErr.Status())

		canSet, req, err := svc.BitLockerPINStateForDevice(ctx, host)
		require.NoError(t, err)
		assert.False(t, canSet)
		assert.Nil(t, req)
	})

	t.Run("state includes pending request and hides not found", func(t *testing.T) {
		ds := new(mock.Store)
		ds.AppConfigFunc = func(ctx context.Context) (*fleet.AppConfig, error) { return bitLockerTestAppConfig(), nil }
		ds.GetMDMWindowsHostConfigStateFunc = func(ctx context.Context, hostUUID string) (*fleet.MDMWindowsHostConfigState, error) {
			return &fleet.MDMWindowsHostConfigState{FleetdBitLockerPINCapable: true}, nil
		}
		ds.GetBitLockerPINRequestFunc = func(ctx context.Context, hostID uint) (*fleet.HostBitLockerPINRequest, error) {
			return nil, newNotFoundError()
		}
		svc, ctx := newTestService(t, ds, nil, nil, &TestServerOpts{SkipCreateTestUsers: true})
		canSet, req, err := svc.BitLockerPINStateForDevice(ctx, host)
		require.NoError(t, err)
		assert.True(t, canSet)
		assert.Nil(t, req)
	})

	t.Run("failed outcome trims and truncates client error", func(t *testing.T) {
		ds := new(mock.Store)
		var gotErr string
		ds.SetBitLockerPINRequestOutcomeFunc = func(ctx context.Context, host *fleet.Host, requestUUID string, outcome fleet.BitLockerPINRequestStatus, clientError string) error {
			gotErr = clientError
			return nil
		}
		opts := &TestServerOpts{SkipCreateTestUsers: true}
		svc, ctx := newTestService(t, ds, nil, nil, opts)
		ctx = test.HostContext(ctx, host)
		long := strings.Repeat("x", fleet.BitLockerPINClientErrorMaxLength+50)
		require.NoError(t, svc.SetBitLockerPINOutcome(ctx, "req", fleet.BitLockerPINRequestFailed, " "+long+" "))
		assert.Len(t, gotErr, fleet.BitLockerPINClientErrorMaxLength)
		assert.False(t, opts.ActivityMock.NewActivityFuncInvoked)
	})
}
