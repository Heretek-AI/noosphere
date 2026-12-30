package service

import (
	"context"
	"slices"

	"github.com/Heretek-AI/noosphere/server/authz"
	"github.com/Heretek-AI/noosphere/server/fleet"
)

//////////////////////////////////////////////////////////////////////////////
// Get patch deadline settings
//////////////////////////////////////////////////////////////////////////////

type getPatchDeadlineSettingsRequest struct {
	FleetID *uint `query:"fleet_id,optional"`
}

type patchDeadlineSettingsResponse struct {
	PatchDeadlineSettings *fleet.PatchDeadlineSettings `json:"patch_deadline_settings,omitempty"`
	Err                   error                        `json:"error,omitempty"`
}

func (r patchDeadlineSettingsResponse) Error() error { return r.Err }

func getPatchDeadlineSettingsEndpoint(ctx context.Context, request any, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*getPatchDeadlineSettingsRequest)
	settings, err := svc.GetPatchDeadlineSettings(ctx, req.FleetID)
	if err != nil {
		return patchDeadlineSettingsResponse{Err: err}, nil
	}
	return patchDeadlineSettingsResponse{PatchDeadlineSettings: settings}, nil
}

func (svc *Service) GetPatchDeadlineSettings(ctx context.Context, fleetID *uint) (*fleet.PatchDeadlineSettings, error) {
	if fleetID == nil {
		svc.authz.SkipAuthorization(ctx) // so that the proper HTTP status code is returned
		return nil, fleet.NewInvalidArgumentError("fleet_id", "fleet_id is required.")
	}
	teamID := *fleetID
	if err := svc.authz.Authorize(ctx, &fleet.PatchDeadlineSettings{TeamID: teamID}, fleet.ActionRead); err != nil {
		return nil, err
	}
	if teamID > 0 {
		if _, err := svc.ds.TeamLite(ctx, teamID); err != nil {
			return nil, err
		}
	}
	return svc.ds.GetPatchDeadlineSettings(ctx, teamID)
}

//////////////////////////////////////////////////////////////////////////////
// Update patch deadline settings
//////////////////////////////////////////////////////////////////////////////

type updatePatchDeadlineSettingsRequest struct {
	FleetID *uint `json:"fleet_id"`
	Days    any   `json:"days"`
	Time    any   `json:"time"`
}

func updatePatchDeadlineSettingsEndpoint(ctx context.Context, request any, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*updatePatchDeadlineSettingsRequest)
	settings, err := svc.UpdatePatchDeadlineSettings(ctx, req.FleetID, req.Days, req.Time)
	if err != nil {
		return patchDeadlineSettingsResponse{Err: err}, nil
	}
	return patchDeadlineSettingsResponse{PatchDeadlineSettings: settings}, nil
}

func (svc *Service) UpdatePatchDeadlineSettings(ctx context.Context, fleetID *uint, days, tm any) (*fleet.PatchDeadlineSettings, error) {
	if fleetID == nil {
		svc.authz.SkipAuthorization(ctx) // so that the proper HTTP status code is returned
		return nil, fleet.NewInvalidArgumentError("fleet_id", "fleet_id is required.")
	}
	teamID := *fleetID
	if err := svc.authz.Authorize(ctx, &fleet.PatchDeadlineSettings{TeamID: teamID}, fleet.ActionWrite); err != nil {
		return nil, err
	}

	normalizedDays, normalizedTime, err := fleet.ValidatePatchDeadlineSettings(days, tm)
	if err != nil {
		return nil, err
	}

	var teamName string
	if teamID > 0 {
		team, err := svc.ds.TeamLite(ctx, teamID)
		if err != nil {
			return nil, err
		}
		teamName = team.Name
	}

	current, err := svc.ds.GetPatchDeadlineSettings(ctx, teamID)
	if err != nil {
		return nil, err
	}
	if current != nil && slices.Equal(current.Days, normalizedDays) && current.Time == normalizedTime {
		return current, nil
	}

	settings := &fleet.PatchDeadlineSettings{TeamID: teamID, Days: normalizedDays, Time: normalizedTime}
	if err := svc.ds.SetPatchDeadlineSettings(ctx, *settings); err != nil {
		return nil, err
	}

	var activityTeamID *uint
	var activityTeamName *string
	if teamID > 0 {
		activityTeamID = &teamID
		activityTeamName = &teamName
	}
	if err := svc.NewActivity(ctx, authz.UserFromContext(ctx), fleet.ActivityTypeEditedPatchDeadlineSettings{
		TeamID:   activityTeamID,
		TeamName: activityTeamName,
		Days:     normalizedDays,
		Time:     normalizedTime,
	}); err != nil {
		return nil, err
	}
	return settings, nil
}
