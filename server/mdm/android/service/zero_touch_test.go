package service

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/Heretek-AI/noosphere/server/authz"
	"github.com/Heretek-AI/noosphere/server/config"
	"github.com/Heretek-AI/noosphere/server/contexts/viewer"
	"github.com/Heretek-AI/noosphere/server/fleet"
	"github.com/Heretek-AI/noosphere/server/mdm/android"
	android_mock "github.com/Heretek-AI/noosphere/server/mdm/android/mock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/api/androidmanagement/v1"
)

func setupZeroTouchService(t *testing.T) (*Service, *AndroidMockDS, *android_mock.Client) {
	t.Helper()

	fleetDS := InitCommonDSMocks()
	androidAPIClient := android_mock.Client{}
	androidAPIClient.InitCommonMocks()
	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))

	svc, err := NewServiceWithClient(logger, fleetDS, &androidAPIClient, &fleetDS.DataStore, noopNewActivity, config.AndroidAgentConfig{})
	require.NoError(t, err)

	return svc.(*Service), fleetDS, &androidAPIClient
}

func adminCtx(t *testing.T) context.Context {
	t.Helper()
	return viewer.NewContext(t.Context(), viewer.Viewer{User: &fleet.User{GlobalRole: new(fleet.RoleAdmin)}})
}

func TestGetZeroTouchConfiguration(t *testing.T) {
	t.Run("non-admin is forbidden", func(t *testing.T) {
		svc, _, apiClient := setupZeroTouchService(t)
		var called bool
		apiClient.EnterprisesEnrollmentTokensCreateFunc = func(context.Context, string, *androidmanagement.EnrollmentToken) (*androidmanagement.EnrollmentToken, error) {
			called = true
			return nil, nil
		}
		ctx := viewer.NewContext(t.Context(), viewer.Viewer{User: &fleet.User{GlobalRole: new(fleet.RoleMaintainer)}})
		_, err := svc.GetZeroTouchConfiguration(ctx, nil)
		require.Error(t, err)
		var forbidden *authz.Forbidden
		require.ErrorAs(t, err, &forbidden)
		require.False(t, called)
	})

	t.Run("android not configured returns not found", func(t *testing.T) {
		svc, fleetDS, _ := setupZeroTouchService(t)
		fleetDS.Store.AppConfigFunc = func(context.Context) (*fleet.AppConfig, error) {
			return &fleet.AppConfig{}, nil
		}
		_, err := svc.GetZeroTouchConfiguration(adminCtx(t), nil)
		require.Error(t, err)
		require.Error(t, err)
		var statuser interface{ Status() int }
		require.ErrorAs(t, err, &statuser)
		require.Equal(t, http.StatusNotFound, statuser.Status())
	})

	t.Run("unknown fleet returns not found without calling AMAPI", func(t *testing.T) {
		svc, fleetDS, apiClient := setupZeroTouchService(t)
		fleetDS.Store.AppConfigFunc = func(context.Context) (*fleet.AppConfig, error) {
			cfg := &fleet.AppConfig{}
			cfg.MDM.AndroidEnabledAndConfigured = true
			return cfg, nil
		}
		fleetDS.Store.TeamExistsFunc = func(context.Context, uint) (bool, error) { return false, nil }
		var called bool
		apiClient.EnterprisesEnrollmentTokensCreateFunc = func(context.Context, string, *androidmanagement.EnrollmentToken) (*androidmanagement.EnrollmentToken, error) {
			called = true
			return nil, nil
		}
		unknown := uint(999)
		_, err := svc.GetZeroTouchConfiguration(adminCtx(t), &unknown)
		require.Error(t, err)
		require.Error(t, err)
		var statuser interface{ Status() int }
		require.ErrorAs(t, err, &statuser)
		require.Equal(t, http.StatusNotFound, statuser.Status())
		require.False(t, called)
	})

	t.Run("invalid fleet_id value and missing fleet 404 when configured", func(t *testing.T) {
		svc, fleetDS, _ := setupZeroTouchService(t)
		fleetDS.Store.AppConfigFunc = func(context.Context) (*fleet.AppConfig, error) {
			cfg := &fleet.AppConfig{}
			cfg.MDM.AndroidEnabledAndConfigured = true
			return cfg, nil
		}
		fleetDS.Store.TeamExistsFunc = func(context.Context, uint) (bool, error) { return true, nil }
		fleetDS.Store.GetEnterpriseFunc = func(context.Context) (*android.Enterprise, error) {
			return &android.Enterprise{EnterpriseID: "LC00test"}, nil
		}
		teamID := uint(5)
		fleetDS.Store.GetZeroTouchEnrollmentTokenFunc = func(_ context.Context, gotTeam *uint) (*android.ZeroTouchToken, error) {
			require.NotNil(t, gotTeam)
			require.Equal(t, teamID, *gotTeam)
			return &android.ZeroTouchToken{
				TeamID:          gotTeam,
				TokenName:       "enterprises/LC00test/enrollmentTokens/existing",
				TokenValue:      "existing-token",
				ExpiresAt:       time.Now().Add(24 * time.Hour),
				UsesFleetPolicy: true,
			}, nil
		}
		resp, err := svc.GetZeroTouchConfiguration(adminCtx(t), &teamID)
		require.NoError(t, err)
		var extras map[string]any
		require.NoError(t, json.Unmarshal(resp.DPCExtras, &extras))
		bundle, ok := extras["android.app.extra.PROVISIONING_ADMIN_EXTRAS_BUNDLE"].(map[string]any)
		require.True(t, ok)
		require.Equal(t, "existing-token", bundle["com.google.android.apps.work.clouddpc.EXTRA_ENROLLMENT_TOKEN"])
		require.Equal(t, "com.google.android.apps.work.clouddpc/.receivers.CloudDeviceAdminReceiver",
			extras["android.app.extra.PROVISIONING_DEVICE_ADMIN_COMPONENT_NAME"])
	})

	t.Run("creates long-lived reusable token with fleet id", func(t *testing.T) {
		svc, fleetDS, apiClient := setupZeroTouchService(t)
		fleetDS.Store.AppConfigFunc = func(context.Context) (*fleet.AppConfig, error) {
			cfg := &fleet.AppConfig{}
			cfg.MDM.AndroidEnabledAndConfigured = true
			return cfg, nil
		}
		fleetDS.Store.TeamExistsFunc = func(context.Context, uint) (bool, error) { return true, nil }
		fleetDS.Store.GetEnterpriseFunc = func(context.Context) (*android.Enterprise, error) {
			return &android.Enterprise{EnterpriseID: "LC00test"}, nil
		}
		fleetDS.Store.GetZeroTouchEnrollmentTokenFunc = func(context.Context, *uint) (*android.ZeroTouchToken, error) {
			return nil, &notFoundError{}
		}
		fleetDS.Store.GetAndroidFleetDefaultPolicyChecksumsFunc = func(context.Context) (map[uint][]byte, error) {
			return map[uint][]byte{7: []byte("checksum")}, nil
		}
		var captured *androidmanagement.EnrollmentToken
		apiClient.EnterprisesEnrollmentTokensCreateFunc = func(_ context.Context, enterpriseName string, token *androidmanagement.EnrollmentToken) (*androidmanagement.EnrollmentToken, error) {
			require.Equal(t, "enterprises/LC00test", enterpriseName)
			captured = token
			return &androidmanagement.EnrollmentToken{
				Name:                "enterprises/LC00test/enrollmentTokens/new",
				Value:               "new-token",
				ExpirationTimestamp: time.Now().Add(365 * 24 * time.Hour).UTC().Format(time.RFC3339),
			}, nil
		}
		var stored *android.ZeroTouchToken
		fleetDS.Store.CreateZeroTouchEnrollmentTokenFunc = func(_ context.Context, token *android.ZeroTouchToken) (*android.ZeroTouchToken, error) {
			stored = token
			return token, nil
		}
		teamID := uint(7)
		resp, err := svc.GetZeroTouchConfiguration(adminCtx(t), &teamID)
		require.NoError(t, err)
		require.NotNil(t, captured)
		require.JSONEq(t, `{"fleet_id":7}`, captured.AdditionalData)
		require.False(t, captured.OneTimeOnly)
		require.Equal(t, "PERSONAL_USAGE_DISALLOWED", captured.AllowPersonalUsage)
		require.Equal(t, "enterprises/LC00test/policies/fleet7", captured.PolicyName)
		require.NotNil(t, stored)
		require.Equal(t, "enterprises/LC00test/enrollmentTokens/new", stored.TokenName)
		require.Equal(t, "new-token", stored.TokenValue)
		require.True(t, stored.UsesFleetPolicy)
		var extras map[string]any
		require.NoError(t, json.Unmarshal(resp.DPCExtras, &extras))
		bundle := extras["android.app.extra.PROVISIONING_ADMIN_EXTRAS_BUNDLE"].(map[string]any)
		require.Equal(t, "new-token", bundle["com.google.android.apps.work.clouddpc.EXTRA_ENROLLMENT_TOKEN"])
	})

	t.Run("unassigned uses null fleet id", func(t *testing.T) {
		svc, fleetDS, apiClient := setupZeroTouchService(t)
		fleetDS.Store.AppConfigFunc = func(context.Context) (*fleet.AppConfig, error) {
			cfg := &fleet.AppConfig{}
			cfg.MDM.AndroidEnabledAndConfigured = true
			return cfg, nil
		}
		fleetDS.Store.GetEnterpriseFunc = func(context.Context) (*android.Enterprise, error) {
			return &android.Enterprise{EnterpriseID: "LC00test"}, nil
		}
		fleetDS.Store.GetZeroTouchEnrollmentTokenFunc = func(context.Context, *uint) (*android.ZeroTouchToken, error) {
			return nil, &notFoundError{}
		}
		fleetDS.Store.GetAndroidFleetDefaultPolicyChecksumsFunc = func(context.Context) (map[uint][]byte, error) {
			return map[uint][]byte{0: []byte("checksum")}, nil
		}
		var additionalData string
		apiClient.EnterprisesEnrollmentTokensCreateFunc = func(_ context.Context, _ string, token *androidmanagement.EnrollmentToken) (*androidmanagement.EnrollmentToken, error) {
			additionalData = token.AdditionalData
			return &androidmanagement.EnrollmentToken{Name: "n", Value: "v"}, nil
		}
		fleetDS.Store.CreateZeroTouchEnrollmentTokenFunc = func(_ context.Context, token *android.ZeroTouchToken) (*android.ZeroTouchToken, error) {
			require.Nil(t, token.TeamID)
			return token, nil
		}
		zero := uint(0)
		_, err := svc.GetZeroTouchConfiguration(adminCtx(t), &zero)
		require.NoError(t, err)
		require.JSONEq(t, `{"fleet_id":null}`, additionalData)
	})
}

func TestZeroTouchTokenDeletedOnEnterpriseDelete(t *testing.T) {
	svc, fleetDS, apiClient := setupZeroTouchService(t)

	var tokenDeleted bool
	fleetDS.Store.DeleteZeroTouchEnrollmentTokensFunc = func(_ context.Context) error {
		tokenDeleted = true
		return nil
	}

	apiClient.EnterpriseDeleteFunc = func(_ context.Context, _ string) error {
		return nil
	}

	fleetDS.Store.GetEnterpriseFunc = func(_ context.Context) (*android.Enterprise, error) {
		return &android.Enterprise{EnterpriseID: "LC00test"}, nil
	}

	err := svc.DeleteEnterprise(adminCtx(t))
	require.NoError(t, err)
	assert.True(t, tokenDeleted, "zero-touch tokens should be deleted when enterprise is deleted")
}

func TestResolveTeamFromEnrollmentData(t *testing.T) {
	svc, fleetDS, _ := setupZeroTouchService(t)

	t.Run("zero-touch with null fleet_id goes to unassigned", func(t *testing.T) {
		teamID, idpUUID, err := svc.resolveTeamFromEnrollmentData(t.Context(), `{"fleet_id": null}`)
		require.NoError(t, err)
		assert.Nil(t, teamID)
		assert.Empty(t, idpUUID)
	})

	t.Run("zero-touch with existing fleet_id goes to that team", func(t *testing.T) {
		fleetDS.Store.TeamExistsFunc = func(_ context.Context, id uint) (bool, error) {
			assert.Equal(t, uint(3), id)
			return true, nil
		}
		teamID, idpUUID, err := svc.resolveTeamFromEnrollmentData(t.Context(), `{"fleet_id": 3}`)
		require.NoError(t, err)
		require.NotNil(t, teamID)
		assert.Equal(t, uint(3), *teamID)
		assert.Empty(t, idpUUID)
	})

	t.Run("zero-touch with non-existent fleet_id falls back to unassigned", func(t *testing.T) {
		fleetDS.Store.TeamExistsFunc = func(_ context.Context, id uint) (bool, error) {
			return false, nil
		}
		teamID, idpUUID, err := svc.resolveTeamFromEnrollmentData(t.Context(), `{"fleet_id": 99}`)
		require.NoError(t, err)
		assert.Nil(t, teamID, "non-existent team should fall back to unassigned")
		assert.Empty(t, idpUUID)
	})

	t.Run("malformed JSON returns error", func(t *testing.T) {
		_, _, err := svc.resolveTeamFromEnrollmentData(t.Context(), `not valid json`)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unmarshalling enrollment token data")
	})

	t.Run("QR enrollment with enroll secret falls back to existing flow", func(t *testing.T) {
		expectedTeamID := uint(5)
		fleetDS.Store.VerifyEnrollSecretFunc = func(_ context.Context, secret string) (*fleet.EnrollSecret, error) {
			assert.Equal(t, "test-secret", secret)
			return &fleet.EnrollSecret{Secret: secret, TeamID: &expectedTeamID}, nil
		}
		teamID, idpUUID, err := svc.resolveTeamFromEnrollmentData(t.Context(), `{"EnrollSecret": "test-secret", "IdpUUID": "some-uuid"}`)
		require.NoError(t, err)
		require.NotNil(t, teamID)
		assert.Equal(t, uint(5), *teamID)
		assert.Equal(t, "some-uuid", idpUUID)
	})
}

func TestZeroTouchConfigurationRequestDecode(t *testing.T) {
	decode := makeDecoder(zeroTouchConfigurationRequest{}, -1)

	cases := []struct {
		name       string
		query      string
		wantTeamID *uint
		wantErr    bool
	}{
		{name: "no fleet", query: "", wantTeamID: nil},
		{name: "fleet_id", query: "?fleet_id=5", wantTeamID: new(uint(5))},
		{name: "fleet_id 0", query: "?fleet_id=0", wantTeamID: new(uint(0))},
		{name: "not a number", query: "?fleet_id=abc", wantErr: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/fleet/android_enterprise/zero_touch_configuration"+c.query, nil)
			got, err := decode(t.Context(), r)
			if c.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, c.wantTeamID, got.(*zeroTouchConfigurationRequest).TeamID)
		})
	}
}
