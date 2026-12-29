package service

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/Heretek-AI/noosphere/server/contexts/ctxerr"
	"github.com/Heretek-AI/noosphere/server/fleet"
	"github.com/Heretek-AI/noosphere/server/mdm/android"
	"google.golang.org/api/androidmanagement/v1"
)

type zeroTouchConfigurationRequest struct {
	TeamID *uint `query:"fleet_id,optional"`
}

func zeroTouchConfigurationEndpoint(ctx context.Context, request any, svc android.Service) fleet.Errorer {
	req := request.(*zeroTouchConfigurationRequest)
	resp, err := svc.GetZeroTouchConfiguration(ctx, req.TeamID)
	if err != nil {
		return android.DefaultResponse{Err: err}
	}
	return resp
}

// zeroTouchTokenDuration is long enough that a token practically never expires
// (AMAPI accepts up to ~10,000 years; 100 years is plenty for zero-touch).
const zeroTouchTokenDuration = 100 * 365 * 24 * time.Hour

// GetZeroTouchConfiguration returns the DPC extras JSON for Android zero-touch
// enrollment. It creates (or reuses) a long-lived reusable AMAPI enrollment
// token scoped to the requested fleet (or Unassigned for nil/0).
func (svc *Service) GetZeroTouchConfiguration(ctx context.Context, teamID *uint) (*android.ZeroTouchConfigurationResponse, error) {
	if err := svc.authz.Authorize(ctx, &android.Enterprise{}, fleet.ActionRead); err != nil {
		return nil, err
	}

	appCfg, err := svc.ds.AppConfig(ctx)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "getting app config")
	}
	if !appCfg.MDM.AndroidEnabledAndConfigured {
		return nil, fleet.NewInvalidArgumentError("android", "Android MDM is not configured").WithStatus(http.StatusNotFound)
	}

	var targetTeam *uint
	var globalTeamID uint
	if teamID != nil && *teamID != 0 {
		exists, err := svc.fleetDS.TeamExists(ctx, *teamID)
		if err != nil {
			return nil, ctxerr.Wrap(ctx, err, "checking if fleet exists")
		}
		if !exists {
			return nil, fleet.NewInvalidArgumentError("fleet_id", fmt.Sprintf("fleet %d does not exist", *teamID)).WithStatus(http.StatusNotFound)
		}
		targetTeam = teamID
		globalTeamID = *teamID
	}

	enterprise, err := svc.ds.GetEnterprise(ctx)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "getting Android enterprise")
	}
	enterpriseName := enterprise.Name()

	secret, err := svc.getClientAuthenticationSecret(ctx)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "getting client authentication secret")
	}
	_ = svc.androidAPIClient.SetAuthenticationSecret(secret)

	// Reuse a non-expired stored token when it was created against the fleet
	// policy (or when the fleet policy is unavailable and the stored token uses
	// the global fallback as well).
	existing, err := svc.ds.GetZeroTouchEnrollmentToken(ctx, targetTeam)
	if err != nil && !fleet.IsNotFound(err) {
		return nil, ctxerr.Wrap(ctx, err, "getting zero-touch enrollment token")
	}

	ensureTokenPolicy := func() (policyName string, usesFleetPolicy bool, err error) {
		policyName, err = svc.EnsureFleetDefaultPolicy(ctx, enterpriseName, globalTeamID)
		if err != nil {
			svc.logger.WarnContext(ctx, "failed to ensure Android fleet default policy for zero-touch token, using global default policy",
				"fleet_id", globalTeamID, "err", err)
			return fmt.Sprintf("%s/policies/%d", enterpriseName, android.DefaultAndroidPolicyID), false, nil
		}
		return policyName, true, nil
	}

	createToken := func(policyName string, usesFleetPolicy bool) (*android.ZeroTouchToken, error) {
		additional := struct {
			FleetID *uint `json:"fleet_id"`
		}{FleetID: targetTeam}
		additionalData, err := json.Marshal(additional)
		if err != nil {
			return nil, ctxerr.Wrap(ctx, err, "marshalling zero-touch enrollment data")
		}
		apiToken, err := svc.androidAPIClient.EnterprisesEnrollmentTokensCreate(ctx, enterpriseName, &androidmanagement.EnrollmentToken{
			AdditionalData:     string(additionalData),
			AllowPersonalUsage: "PERSONAL_USAGE_DISALLOWED",
			Duration:           fmt.Sprintf("%ds", int64(zeroTouchTokenDuration.Seconds())),
			OneTimeOnly:        false,
			PolicyName:         policyName,
		})
		if err != nil {
			return nil, ctxerr.Wrap(ctx, err, "creating zero-touch Android enrollment token")
		}
		expiresAt := time.Now().Add(zeroTouchTokenDuration)
		if apiToken.ExpirationTimestamp != "" {
			if parsed, parseErr := time.Parse(time.RFC3339, apiToken.ExpirationTimestamp); parseErr == nil {
				expiresAt = parsed
			}
		}
		return &android.ZeroTouchToken{
			TeamID:          targetTeam,
			TokenName:       apiToken.Name,
			TokenValue:      apiToken.Value,
			ExpiresAt:       expiresAt,
			UsesFleetPolicy: usesFleetPolicy,
		}, nil
	}

	var stored *android.ZeroTouchToken
	if existing != nil && time.Now().Before(existing.ExpiresAt) && existing.UsesFleetPolicy {
		stored = existing
	} else if existing != nil && time.Now().Before(existing.ExpiresAt) {
		// Try to upgrade a legacy global-policy token to the fleet policy. If
		// that fails, keep using the still-valid token rather than breaking
		// zero-touch enrollment.
		policyName, usesFleetPolicy, err := ensureTokenPolicy()
		if err != nil {
			return nil, err
		}
		if usesFleetPolicy {
			newToken, err := createToken(policyName, true)
			if err != nil {
				return nil, err
			}
			stored, err = svc.ds.ReplaceZeroTouchEnrollmentToken(ctx, existing.TokenName, newToken)
			if err != nil {
				return nil, ctxerr.Wrap(ctx, err, "replacing zero-touch enrollment token")
			}
		} else {
			stored = existing
		}
	} else {
		policyName, usesFleetPolicy, err := ensureTokenPolicy()
		if err != nil {
			return nil, err
		}
		newToken, err := createToken(policyName, usesFleetPolicy)
		if err != nil {
			return nil, err
		}
		if existing != nil {
			stored, err = svc.ds.ReplaceZeroTouchEnrollmentToken(ctx, existing.TokenName, newToken)
			if err != nil {
				return nil, ctxerr.Wrap(ctx, err, "replacing zero-touch enrollment token")
			}
		} else {
			stored, err = svc.ds.CreateZeroTouchEnrollmentToken(ctx, newToken)
			if err != nil {
				return nil, ctxerr.Wrap(ctx, err, "storing zero-touch enrollment token")
			}
		}
	}

	dpcExtras, err := json.Marshal(map[string]any{
		"android.app.extra.PROVISIONING_DEVICE_ADMIN_COMPONENT_NAME":            "com.google.android.apps.work.clouddpc/.receivers.CloudDeviceAdminReceiver",
		"android.app.extra.PROVISIONING_DEVICE_ADMIN_SIGNATURE_CHECKSUM":        "I5YvS0O5hXY46mb01BlRjq4oJJGs2kuUcHvVkAPEXlg",
		"android.app.extra.PROVISIONING_DEVICE_ADMIN_PACKAGE_DOWNLOAD_LOCATION": "https://play.google.com/managed/downloadManagingApp?identifier=setup",
		"android.app.extra.PROVISIONING_ADMIN_EXTRAS_BUNDLE": map[string]string{
			"com.google.android.apps.work.clouddpc.EXTRA_ENROLLMENT_TOKEN": stored.TokenValue,
		},
	})
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "marshalling zero-touch DPC extras")
	}
	return &android.ZeroTouchConfigurationResponse{DPCExtras: dpcExtras}, nil
}

// teamEnrollmentRequest is the payload embedded in AMAPI enrollment token additionalData.
type teamEnrollmentRequest struct {
	TeamID *uint `json:"fleet_id"`
}

// Supports two formats:
//   - {"fleet_id": <uint|null>} — zero-touch and new QR tokens
//   - {"EnrollSecret":"...", "IdpUUID":"..."} — legacy QR tokens
//
// If the team no longer exists, falls back to unassigned (nil).
func (svc *Service) resolveTeamFromEnrollmentData(ctx context.Context, enrollmentTokenData string) (teamID *uint, idpUUID string, err error) {
	var raw map[string]json.RawMessage
	if jsonErr := json.Unmarshal([]byte(enrollmentTokenData), &raw); jsonErr == nil {
		if _, hasTeamID := raw["fleet_id"]; hasTeamID {
			var data teamEnrollmentRequest
			if err := json.Unmarshal([]byte(enrollmentTokenData), &data); err != nil {
				return nil, "", ctxerr.Wrap(ctx, err, "unmarshalling zero-touch additional data")
			}
			if data.TeamID != nil {
				exists, err := svc.fleetDS.TeamExists(ctx, *data.TeamID)
				if err != nil {
					return nil, "", ctxerr.Wrap(ctx, err, "checking if team exists")
				}
				if !exists {
					svc.logger.WarnContext(ctx, "enrollment token fleet does not exist, assigning to unassigned",
						"fleet_id", *data.TeamID)
					return nil, "", nil
				}
			}
			return data.TeamID, "", nil
		}
	}

	// Fall back to legacy QR enrollment format
	var etReq enrollmentTokenRequest
	if err := json.Unmarshal([]byte(enrollmentTokenData), &etReq); err != nil {
		return nil, "", ctxerr.Wrap(ctx, err, "unmarshalling enrollment token data")
	}
	enrollSecret, err := svc.ds.VerifyEnrollSecret(ctx, etReq.EnrollSecret)
	if err != nil {
		return nil, "", ctxerr.Wrap(ctx, err, "verifying enroll secret")
	}
	return enrollSecret.GetTeamID(), etReq.IdpUUID, nil
}
