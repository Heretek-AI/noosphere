package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	shared_mdm "github.com/Heretek-AI/noosphere/pkg/mdm"
	"github.com/Heretek-AI/noosphere/server/contexts/ctxerr"
	hostctx "github.com/Heretek-AI/noosphere/server/contexts/host"
	"github.com/Heretek-AI/noosphere/server/contexts/viewer"
	"github.com/Heretek-AI/noosphere/server/fleet"
	"github.com/Heretek-AI/noosphere/server/mock"
	mockredis "github.com/Heretek-AI/noosphere/server/mock/redis"
	common_mysql "github.com/Heretek-AI/noosphere/server/platform/mysql"
	"github.com/WatchBeam/clock"
	"github.com/stretchr/testify/require"
)

func TestSplitMDMSSOInitiator(t *testing.T) {
	for _, tc := range []struct {
		raw       string
		wantKind  string
		wantToken string
	}{
		{raw: "", wantKind: fleet.SSOInitiatorAppleMDMSSO},
		{raw: fleet.SSOInitiatorAppleMDMSSO, wantKind: fleet.SSOInitiatorAppleMDMSSO},
		{raw: fleet.SSOInitiatorOrbitSetupExperience, wantKind: fleet.SSOInitiatorOrbitSetupExperience},
		{raw: fleet.SSOInitiatorAccountDrivenEnroll, wantKind: fleet.SSOInitiatorAccountDrivenEnroll},
		{raw: fleet.SSOInitiatorAccountDrivenEnroll + ":abc123", wantKind: fleet.SSOInitiatorAccountDrivenEnroll, wantToken: "abc123"},
	} {
		kind, token := splitMDMSSOInitiator(tc.raw)
		require.Equal(t, tc.wantKind, kind, tc.raw)
		require.Equal(t, tc.wantToken, token, tc.raw)
	}
}

func TestMDMSSOBaseURL(t *testing.T) {
	appCfg := &fleet.AppConfig{
		ServerSettings: fleet.ServerSettings{ServerURL: "https://fleet.example.com"},
		MDM:            fleet.MDM{AppleServerURL: "https://mdm.example.com/path"},
	}
	for _, tc := range []struct {
		kind string
		want string
	}{
		{fleet.SSOInitiatorFleetDesktop, "https://fleet.example.com"},
		{fleet.SSOInitiatorOTAEnroll, "https://fleet.example.com"},
		{fleet.SSOInitiatorAppleMDMSSO, "https://mdm.example.com/path"},
		{fleet.SSOInitiatorOrbitSetupExperience, "https://mdm.example.com/path"},
		{fleet.SSOInitiatorAccountDrivenEnroll, "https://mdm.example.com/path"},
	} {
		require.Equal(t, tc.want, mdmSSOBaseURL(appCfg, tc.kind), tc.kind)
	}
}

func TestRequireDeviceSSOSession(t *testing.T) {
	ctx := t.Context()
	host := &fleet.Host{ID: 7, UUID: "host-uuid"}
	ds := new(mock.Store)
	kv := mockredis.NewMemKeyValueStore()
	svc, _ := newTestService(t, ds, nil, nil, &TestServerOpts{KeyValueStore: kv})
	svcImpl := svc.(validationMiddleware).Service.(*Service)

	var enabled bool
	ds.AppConfigFunc = func(context.Context) (*fleet.AppConfig, error) {
		return &fleet.AppConfig{FleetDesktop: fleet.FleetDesktopSettings{SSOEnabled: enabled}}, nil
	}
	ds.GetHostAwaitingConfigurationFunc = func(context.Context, string) (bool, error) {
		return false, ctxerr.Wrap(ctx, &common_mysql.NotFoundError{ResourceType: "HostAwaitingConfiguration"})
	}

	// Disabled: no session needed.
	require.NoError(t, svc.RequireDeviceSSOSession(ctx, host, ""))

	enabled = true
	// No cookie and no stored session.
	var requiredErr *fleet.DeviceSSORequiredError
	require.ErrorAs(t, svc.RequireDeviceSSOSession(ctx, host, ""), &requiredErr)
	require.ErrorAs(t, svc.RequireDeviceSSOSession(ctx, host, "unknown"), &requiredErr)

	// A host waiting for Setup Experience is carved out.
	ds.GetHostAwaitingConfigurationFunc = func(context.Context, string) (bool, error) { return true, nil }
	require.NoError(t, svc.RequireDeviceSSOSession(ctx, host, ""))
	ds.GetHostAwaitingConfigurationFunc = func(context.Context, string) (bool, error) {
		return false, ctxerr.Wrap(ctx, &common_mysql.NotFoundError{ResourceType: "HostAwaitingConfiguration"})
	}

	// A session minted for this host is accepted, and only for this host.
	sessionID, err := svcImpl.createDeviceSSOSession(ctx, host.ID, "idp-account")
	require.NoError(t, err)
	require.NoError(t, svc.RequireDeviceSSOSession(ctx, host, sessionID))
	otherHost := &fleet.Host{ID: host.ID + 1, UUID: "other-host-uuid"}
	require.ErrorAs(t, svc.RequireDeviceSSOSession(ctx, otherHost, sessionID), &requiredErr)

	// Expired sessions are rejected.
	expired := fleet.DeviceSSOSession{
		HostID:         host.ID,
		IdPAccountUUID: "idp-account",
		ExpiresAt:      time.Now().Add(-time.Minute),
	}
	raw, err := json.Marshal(expired)
	require.NoError(t, err)
	require.NoError(t, kv.Set(ctx, deviceSSOSessionKeyPrefix+"expired", string(raw), time.Minute))
	require.ErrorAs(t, svc.RequireDeviceSSOSession(ctx, host, "expired"), &requiredErr)

	// Store errors are reported as internal errors, not as a missing sign-in.
	badStore := &mockredis.KeyValueStore{
		GetFunc: func(context.Context, string) (*string, error) { return nil, errors.New("store unavailable") },
	}
	brokenSvc, _ := newTestService(t, ds, nil, nil, &TestServerOpts{KeyValueStore: badStore})
	err = brokenSvc.RequireDeviceSSOSession(ctx, host, "some-session")
	require.Error(t, err)
	require.NotErrorAs(t, err, &requiredErr)
}

func TestExchangeDeviceSSOCode(t *testing.T) {
	ctx := t.Context()
	ds := new(mock.Store)
	kv := mockredis.NewMemKeyValueStore()
	clk := clock.NewMockClock(time.Unix(1_700_000_000, 0).UTC())
	svc, _ := newTestService(t, ds, nil, nil, &TestServerOpts{KeyValueStore: kv, Clock: clk})
	svcImpl := svc.(validationMiddleware).Service.(*Service)

	host := &fleet.Host{ID: 7}
	hostCtx := hostctx.NewContext(ctx, host)

	code, err := svcImpl.createDeviceSSOCode(ctx, host.ID, "idp-account")
	require.NoError(t, err)

	// A different device cannot redeem the code, and that attempt must not
	// consume the code for its rightful host.
	var badRequest *fleet.BadRequestError
	otherHostCtx := hostctx.NewContext(ctx, &fleet.Host{ID: 8})
	_, _, err = svc.ExchangeDeviceSSOCode(otherHostCtx, code)
	require.ErrorAs(t, err, &badRequest)

	sessionID, duration, err := svc.ExchangeDeviceSSOCode(hostCtx, code)
	require.NoError(t, err)
	require.NotEmpty(t, sessionID)
	require.Positive(t, duration)

	stored, err := kv.Get(ctx, deviceSSOSessionKeyPrefix+sessionID)
	require.NoError(t, err)
	require.NotNil(t, stored)
	var session fleet.DeviceSSOSession
	require.NoError(t, json.Unmarshal([]byte(*stored), &session))
	require.Equal(t, host.ID, session.HostID)
	require.Equal(t, "idp-account", session.IdPAccountUUID)

	// The code is one-time.
	_, _, err = svc.ExchangeDeviceSSOCode(hostCtx, code)
	require.ErrorAs(t, err, &badRequest)

	// Expired codes are rejected.
	expiredCode, err := svcImpl.createDeviceSSOCode(ctx, host.ID, "idp-account")
	require.NoError(t, err)
	clk.AddTime(deviceSSOCodeTTL + time.Second)
	_, _, err = svc.ExchangeDeviceSSOCode(hostCtx, expiredCode)
	require.ErrorAs(t, err, &badRequest)
}

func TestInitiateDeviceSSOValidation(t *testing.T) {
	ds := new(mock.Store)
	svc, ctx := newTestService(t, ds, nil, nil)

	// Without a host in context the device SSO flow is rejected.
	_, err := svc.InitiateDeviceSSO(ctx, "/device/token", false)
	var authRequired *fleet.AuthRequiredError
	require.ErrorAs(t, err, &authRequired)

	ds.AppConfigFunc = func(context.Context) (*fleet.AppConfig, error) {
		return &fleet.AppConfig{}, nil
	}
	hostCtx := hostctx.NewContext(ctx, &fleet.Host{ID: 1, UUID: "host-uuid"})
	_, err = svc.InitiateDeviceSSO(hostCtx, "/device/token", false)
	var badRequest *fleet.BadRequestError
	require.ErrorAs(t, err, &badRequest)
	require.Contains(t, err.Error(), "is not enabled")
}

func TestInitiateMDMSSOSetupExperienceValidation(t *testing.T) {
	ctx := t.Context()
	ds := new(mock.Store)
	kv := mockredis.NewMemKeyValueStore()
	svc, _ := newTestService(t, ds, nil, nil, &TestServerOpts{KeyValueStore: kv})

	ds.AppConfigFunc = func(context.Context) (*fleet.AppConfig, error) {
		return &fleet.AppConfig{}, nil
	}
	ds.GetWindowsZeroTouchHostByHostUUIDFunc = func(context.Context, string) (*fleet.WindowsZeroTouchHost, error) {
		return &fleet.WindowsZeroTouchHost{
			HostID:      1,
			Status:      fleet.WindowsZeroTouchAwaitingSignIn,
			SignInToken: new("good-token"),
		}, nil
	}

	// Wrong token fails before checking whether an IdP is configured.
	_, _, _, err := svc.InitiateMDMSSO(ctx, fleet.SSOInitiatorOrbitSetupExperience, "", "host-uuid", "bad-token", nil)
	var authRequired *fleet.AuthRequiredError
	require.ErrorAs(t, err, &authRequired)

	// A valid zero-touch host with no IdP gets the sign-in page's specific reason.
	_, _, _, err = svc.InitiateMDMSSO(ctx, fleet.SSOInitiatorOrbitSetupExperience, "", "host-uuid", "good-token", nil)
	var signInErr *fleet.SSOSignInStartError
	require.ErrorAs(t, err, &signInErr)
	require.Equal(t, fleet.WindowsZeroTouchIdPNotConfigured, signInErr.Reason)
	require.Equal(t, fleet.WindowsZeroTouchNoIdPMessage, signInErr.Message)
	require.Equal(t, http.StatusConflict, signInErr.StatusCode())

	// Without a zero-touch host, the device must have an open EUA prompt.
	ds.GetWindowsZeroTouchHostByHostUUIDFunc = func(context.Context, string) (*fleet.WindowsZeroTouchHost, error) {
		return nil, ctxerr.Wrap(ctx, &common_mysql.NotFoundError{ResourceType: "WindowsZeroTouchHost"})
	}
	_, _, _, err = svc.InitiateMDMSSO(ctx, fleet.SSOInitiatorOrbitSetupExperience, "", "not-prompted", "", nil)
	require.ErrorAs(t, err, &authRequired)

	require.NoError(t, shared_mdm.RecordEndUserAuthPrompt(ctx, kv, "prompted", time.Now()))
	_, _, _, err = svc.InitiateMDMSSO(ctx, fleet.SSOInitiatorOrbitSetupExperience, "", "prompted", "", nil)
	require.ErrorAs(t, err, &signInErr)
	require.Equal(t, fleet.WindowsZeroTouchIdPNotConfigured, signInErr.Reason)
	require.Equal(t, "organization not configured to use sso", signInErr.Message)
	require.Equal(t, http.StatusBadRequest, signInErr.StatusCode())
}

func TestMDMCreateEULATokenFitsColumn(t *testing.T) {
	ds := new(mock.Store)
	var inserted *fleet.MDMEULA
	ds.AppConfigFunc = func(context.Context) (*fleet.AppConfig, error) {
		return &fleet.AppConfig{
			MDM: fleet.MDM{EnabledAndConfigured: true},
		}, nil
	}
	ds.MDMInsertEULAFunc = func(_ context.Context, eula *fleet.MDMEULA) error {
		inserted = eula
		return nil
	}
	svc, ctx := newTestService(t, ds, nil, nil)
	ctx = viewer.NewContext(ctx, viewer.Viewer{
		User: &fleet.User{GlobalRole: new(fleet.RoleAdmin)},
	})

	require.NoError(t, svc.MDMCreateEULA(ctx, fleet.MDMEULAPlatformDarwin, "eula.pdf", bytes.NewReader([]byte("%PDF-")), false))
	require.NotNil(t, inserted)
	require.NotEmpty(t, inserted.Token)
	require.LessOrEqual(t, len(inserted.Token), 36, "eulas.token is varchar(36)")
	// URL-safe characters keep the token usable in the setup experience link.
	require.NotContains(t, inserted.Token, "/")
	require.NotContains(t, inserted.Token, "+")
}
