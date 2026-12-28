package service

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/Heretek-AI/noosphere/pkg/optjson"
	"github.com/Heretek-AI/noosphere/pkg/removednames"
	"golang.org/x/text/unicode/norm"

	"github.com/Heretek-AI/noosphere/server"
	"github.com/Heretek-AI/noosphere/server/authz"
	"github.com/Heretek-AI/noosphere/server/contexts/ctxerr"
	"github.com/Heretek-AI/noosphere/server/fleet"
)

////////////////////////////////////////////////////////////////////////////////
// List Teams
////////////////////////////////////////////////////////////////////////////////

type listTeamsRequest struct {
	ListOptions fleet.ListOptions `url:"list_options"`
}

type listTeamsResponse struct {
	Teams []fleet.Team `json:"fleets"`
	Err   error        `json:"error,omitempty"`
}

func (r listTeamsResponse) Error() error { return r.Err }

func listTeamsEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*listTeamsRequest)
	teams, err := svc.ListTeams(ctx, req.ListOptions)
	if err != nil {
		return listTeamsResponse{Err: err}, nil
	}

	resp := listTeamsResponse{Teams: []fleet.Team{}}
	for _, team := range teams {
		resp.Teams = append(resp.Teams, *team)
	}
	return resp, nil
}

func (svc *Service) ListTeams(ctx context.Context, opt fleet.ListOptions) ([]*fleet.Team, error) {
	if err := svc.authz.Authorize(ctx, &fleet.Team{}, fleet.ActionRead); err != nil {
		return nil, err
	}
	return svc.ds.ListTeams(ctx, fleet.TeamFilter{User: authz.UserFromContext(ctx)}, opt)
}

////////////////////////////////////////////////////////////////////////////////
// Get Team
////////////////////////////////////////////////////////////////////////////////

type getTeamRequest struct {
	ID uint `url:"id"`
}

type getTeamResponse struct {
	Team *fleet.Team `json:"fleet"`
	Err  error       `json:"error,omitempty"`
}

func (r getTeamResponse) Error() error { return r.Err }

type defaultTeamResponse struct {
	Team *fleet.DefaultTeam `json:"fleet"`
	Err  error              `json:"error,omitempty"`
}

func (r defaultTeamResponse) Error() error { return r.Err }

func getTeamEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*getTeamRequest)

	team, err := svc.GetTeam(ctx, req.ID)
	if err != nil {
		return getTeamResponse{Err: err}, nil
	}

	// Special handling for team ID 0 - return DefaultTeam structure
	if team.ID == 0 {
		defaultTeam := &fleet.DefaultTeam{
			ID:   team.ID,
			Name: team.Name,
			DefaultTeamConfig: fleet.DefaultTeamConfig{
				WebhookSettings: fleet.DefaultTeamWebhookSettings{
					FailingPoliciesWebhook: team.Config.WebhookSettings.FailingPoliciesWebhook,
					HostActivitiesWebhook:  team.Config.WebhookSettings.HostActivitiesWebhook,
				},
				Integrations: fleet.DefaultTeamIntegrations{
					Jira:    team.Config.Integrations.Jira,
					Zendesk: team.Config.Integrations.Zendesk,
				},
			},
		}
		return defaultTeamResponse{Team: defaultTeam}, nil
	}

	return getTeamResponse{Team: team}, nil
}

func (svc *Service) GetTeam(ctx context.Context, tid uint) (*fleet.Team, error) {
	if err := svc.authz.Authorize(ctx, &fleet.Team{ID: tid}, fleet.ActionRead); err != nil {
		return nil, err
	}
	if tid == 0 {
		cfg, err := svc.ds.DefaultTeamConfig(ctx)
		if err != nil {
			return nil, err
		}
		return &fleet.Team{ID: 0, Name: fleet.DisplayNameNoTeam, Config: *cfg}, nil
	}
	return svc.ds.TeamWithExtras(ctx, tid)
}

////////////////////////////////////////////////////////////////////////////////
// Create Team
////////////////////////////////////////////////////////////////////////////////

type createTeamRequest struct {
	fleet.TeamPayload
}

type teamResponse struct {
	Team *fleet.Team `json:"fleet,omitempty"`
	Err  error       `json:"error,omitempty"`
}

func (r teamResponse) Error() error { return r.Err }

func createTeamEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*createTeamRequest)

	team, err := svc.NewTeam(ctx, req.TeamPayload)
	if err != nil {
		return teamResponse{Err: err}, nil
	}
	return teamResponse{Team: team}, nil
}

func (svc *Service) NewTeam(ctx context.Context, p fleet.TeamPayload) (*fleet.Team, error) {
	if err := svc.authz.Authorize(ctx, &fleet.Team{}, fleet.ActionWrite); err != nil {
		return nil, err
	}
	team := &fleet.Team{}
	if p.Name != nil {
		team.Name = *p.Name
	}
	if p.Description != nil {
		team.Description = *p.Description
	}
	return svc.ds.NewTeam(ctx, team)
}

////////////////////////////////////////////////////////////////////////////////
// Modify Team
////////////////////////////////////////////////////////////////////////////////

type modifyTeamRequest struct {
	ID uint `json:"-" url:"id"`
	fleet.TeamPayload
}

func modifyTeamEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*modifyTeamRequest)

	// AppleOSUpdateSettings.UpdateNewHosts is only used in macOS ... so ignore any values sent for iOS/iPadOS/tvOS
	if req.TeamPayload.MDM != nil {
		if req.TeamPayload.MDM.IOSUpdates != nil {
			req.TeamPayload.MDM.IOSUpdates.UpdateNewHosts = optjson.Bool{}
		}
		if req.TeamPayload.MDM.IPadOSUpdates != nil {
			req.TeamPayload.MDM.IPadOSUpdates.UpdateNewHosts = optjson.Bool{}
		}
		if req.TeamPayload.MDM.TvOSUpdates != nil {
			req.TeamPayload.MDM.TvOSUpdates.UpdateNewHosts = optjson.Bool{}
		}
	}

	team, err := svc.ModifyTeam(ctx, req.ID, req.TeamPayload)
	if err != nil {
		return teamResponse{Err: err}, nil
	}

	// Special handling for team ID 0 - return limited fields
	if req.ID == 0 {
		// Convert to DefaultTeam with limited fields
		defaultTeam := &fleet.DefaultTeam{
			ID:   team.ID,
			Name: team.Name,
			DefaultTeamConfig: fleet.DefaultTeamConfig{
				WebhookSettings: fleet.DefaultTeamWebhookSettings{
					FailingPoliciesWebhook: team.Config.WebhookSettings.FailingPoliciesWebhook,
					HostActivitiesWebhook:  team.Config.WebhookSettings.HostActivitiesWebhook,
				},
				Integrations: fleet.DefaultTeamIntegrations{
					Jira:    team.Config.Integrations.Jira,
					Zendesk: team.Config.Integrations.Zendesk,
				},
			},
		}
		return defaultTeamResponse{Team: defaultTeam}, nil
	}

	return teamResponse{Team: team}, err
}

func (svc *Service) ModifyTeam(ctx context.Context, id uint, payload fleet.TeamPayload) (*fleet.Team, error) {
	if err := svc.authz.Authorize(ctx, &fleet.Team{ID: id}, fleet.ActionWrite); err != nil {
		return nil, err
	}
	team, err := svc.ds.TeamWithExtras(ctx, id)
	if err != nil {
		return nil, err
	}
	if payload.Name != nil {
		team.Name = *payload.Name
	}
	if payload.Description != nil {
		team.Description = *payload.Description
	}
	return svc.ds.SaveTeam(ctx, team)
}

////////////////////////////////////////////////////////////////////////////////
// Delete Team
////////////////////////////////////////////////////////////////////////////////

type deleteTeamRequest struct {
	ID uint `url:"id"`
}

type deleteTeamResponse struct {
	Err error `json:"error,omitempty"`
}

func (r deleteTeamResponse) Error() error { return r.Err }

func deleteTeamEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*deleteTeamRequest)
	err := svc.DeleteTeam(ctx, req.ID)
	if err != nil {
		return deleteTeamResponse{Err: err}, nil
	}
	return deleteTeamResponse{}, nil
}

func (svc *Service) DeleteTeam(ctx context.Context, tid uint) error {
	if err := svc.authz.Authorize(ctx, &fleet.Team{}, fleet.ActionWrite); err != nil {
		return err
	}
	return svc.ds.DeleteTeam(ctx, tid)
}

////////////////////////////////////////////////////////////////////////////////
// Apply Team Specs
////////////////////////////////////////////////////////////////////////////////

type applyTeamSpecsRequest struct {
	Force             bool                              `json:"-" query:"force,optional"`   // if true, bypass strict incoming json validation
	DryRun            bool                              `json:"-" query:"dry_run,optional"` // if true, apply validation but do not save changes
	DryRunAssumptions *fleet.TeamSpecsDryRunAssumptions `json:"dry_run_assumptions,omitempty"`
	Specs             []*fleet.TeamSpec                 `json:"specs"`
}

func (req *applyTeamSpecsRequest) DecodeBody(ctx context.Context, r io.Reader, u url.Values, c []*x509.Certificate) error {
	// force accepts specs containing unknown fields, so decode without rejecting them rather than
	// decoding strictly and ignoring the resulting error. Every other error still has to surface, and
	// other kinds of error can be forced later, after agent options' validations.
	decode := fleet.JSONStrictDecode
	if req.Force {
		decode = fleet.JSONDecode
	}
	if err := decode(r, req); err != nil {
		return ctxerr.Wrap(ctx, fleet.NewUserMessageError(err, http.StatusBadRequest), "strict decode team specs")
	}

	// the MacOSSettings field must be validated separately, since it
	// JSON-decodes into a free-form map.
	for _, spec := range req.Specs {
		if spec == nil || spec.MDM.MacOSSettings == nil {
			continue
		}

		var macOSSettings fleet.MacOSSettings
		validMap := macOSSettings.ToMap()

		// the keys provided must be valid
		for k := range spec.MDM.MacOSSettings {
			if _, ok := validMap[k]; !ok {
				return ctxerr.Wrap(ctx, fleet.NewUserMessageError(
					fmt.Errorf("json: unknown field %q", k),
					http.StatusBadRequest), "strict decode team specs")
			}
		}
	}
	return nil
}

type applyTeamSpecsResponse struct {
	Err           error           `json:"error,omitempty"`
	TeamIDsByName map[string]uint `json:"fleet_ids_by_name,omitempty"`
}

func (r applyTeamSpecsResponse) Error() error { return r.Err }

func applyTeamSpecsEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*applyTeamSpecsRequest)
	if !req.DryRun {
		req.DryRunAssumptions = nil
	}

	// remove any nil spec (may happen in conversion from YAML to JSON with fleetctl, but also
	// with the API should someone send such JSON)
	actualSpecs := make([]*fleet.TeamSpec, 0, len(req.Specs))
	for _, spec := range req.Specs {
		if spec != nil {
			// Normalize the team name for full Unicode support to prevent potential issue further in the spec flow
			spec.Name = norm.NFC.String(spec.Name)
			actualSpecs = append(actualSpecs, spec)
		}
	}

	idsByName, err := svc.ApplyTeamSpecs(
		ctx, actualSpecs, fleet.ApplyTeamSpecOptions{
			ApplySpecOptions: fleet.ApplySpecOptions{
				Force:  req.Force,
				DryRun: req.DryRun,
			},
			DryRunAssumptions: req.DryRunAssumptions,
		})
	if err != nil {
		return applyTeamSpecsResponse{Err: err}, nil
	}
	return applyTeamSpecsResponse{TeamIDsByName: idsByName}, nil
}

func (svc *Service) ApplyTeamSpecs(ctx context.Context, specs []*fleet.TeamSpec, opts fleet.ApplyTeamSpecOptions) (map[string]uint, error) {
	var config *fleet.AppConfig
	getConfig := func() (*fleet.AppConfig, error) {
		if config == nil {
			var err error
			config, err = svc.ds.AppConfig(ctx)
			if err != nil {
				return nil, ctxerr.Wrap(ctx, err, "get app config")
			}
		}
		return config, nil
	}

	idsByName := make(map[string]uint, len(specs))
	var activityTeams []fleet.TeamActivityDetail

	for _, spec := range specs {
		if spec == nil {
			continue
		}

		// Try the global team write first, then fall back to a team-scoped
		// authorization check once the team is resolved. Authorization is
		// always marked checked so middleware does not report a missing check
		// when the datastore lookup below fails.
		globalErr := svc.authz.Authorize(ctx, &fleet.Team{}, fleet.ActionWrite)

		team, err := svc.ds.TeamByName(ctx, spec.Name)
		isNew := false
		if err != nil {
			if !fleet.IsNotFound(err) {
				return nil, err
			}
			if globalErr != nil {
				return nil, globalErr
			}
			isNew = true
		} else {
			if err := svc.authz.Authorize(ctx, &fleet.Team{ID: team.ID}, fleet.ActionWrite); err != nil {
				return nil, err
			}
		}

		if isNew {
			if _, err := svc.ds.TeamConflictsWithName(ctx, spec.Name, 0); err != nil {
				return nil, err
			}
		}

		var secrets []*fleet.EnrollSecret
		if spec.Secrets != nil {
			secrets = make([]*fleet.EnrollSecret, 0, len(*spec.Secrets))
			for _, s := range *spec.Secrets {
				available, err := svc.ds.IsEnrollSecretAvailable(ctx, s.Secret, isNew, nil)
				if err != nil {
					return nil, err
				}
				if !available {
					return nil, ctxerr.Wrap(ctx, fleet.NewInvalidArgumentError("secrets", "a provided global enroll secret is already being used"))
				}
				ss := s
				secrets = append(secrets, &ss)
			}
		}

		if isNew {
			if spec.Secrets == nil {
				secret, err := server.GenerateRandomText(fleet.EnrollSecretDefaultLength)
				if err != nil {
					return nil, err
				}
				secrets = []*fleet.EnrollSecret{{Secret: secret}}
			}

			var features fleet.Features
			if spec.Features == nil {
				cfg, err := getConfig()
				if err != nil {
					return nil, err
				}
				features = cfg.Features
			} else {
				features.ApplyDefaultsForNewInstalls()
				if err := json.Unmarshal(*spec.Features, &features); err != nil {
					return nil, ctxerr.Wrap(ctx, err, "unmarshal team features")
				}
			}
			if opts.DryRun {
				idsByName[spec.Name] = 0
				continue
			}
			team = &fleet.Team{
				Name:    spec.Name,
				Secrets: secrets,
				Config: fleet.TeamConfig{
					Features: features,
				},
			}
			created, err := svc.ds.NewTeam(ctx, team)
			if err != nil {
				return nil, err
			}
			idsByName[spec.Name] = created.ID
			activityTeams = append(activityTeams, fleet.TeamActivityDetail{ID: created.ID, Name: spec.Name})
			continue
		}

		if spec.Features != nil {
			var features fleet.Features
			if err := json.Unmarshal(*spec.Features, &features); err != nil {
				return nil, ctxerr.Wrap(ctx, err, "unmarshal team features")
			}
			team.Config.Features = features
		}
		if spec.Secrets != nil {
			team.Secrets = secrets
		}
		if opts.DryRun {
			idsByName[spec.Name] = team.ID
			continue
		}
		saved, err := svc.ds.SaveTeam(ctx, team)
		if err != nil {
			return nil, err
		}
		idsByName[spec.Name] = team.ID
		activityTeams = append(activityTeams, fleet.TeamActivityDetail{ID: team.ID, Name: spec.Name})
		_ = saved
	}

	if !opts.DryRun && len(activityTeams) > 0 {
		if err := svc.NewActivity(ctx, authz.UserFromContext(ctx), fleet.ActivityTypeAppliedSpecTeam{Teams: activityTeams}); err != nil {
			return nil, ctxerr.Wrap(ctx, err, "create activity for applied team specs")
		}
	}
	return idsByName, nil
}

////////////////////////////////////////////////////////////////////////////////
// Modify Team Agent Options
////////////////////////////////////////////////////////////////////////////////

type modifyTeamAgentOptionsRequest struct {
	ID     uint `json:"-" url:"id"`
	Force  bool `json:"-" query:"force,optional"`   // if true, bypass strict incoming json validation
	DryRun bool `json:"-" query:"dry_run,optional"` // if true, apply validation but do not save changes
	json.RawMessage
}

func modifyTeamAgentOptionsEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*modifyTeamAgentOptionsRequest)
	team, err := svc.ModifyTeamAgentOptions(ctx, req.ID, req.RawMessage, fleet.ApplySpecOptions{
		Force:  req.Force,
		DryRun: req.DryRun,
	})
	if err != nil {
		return teamResponse{Err: err}, nil
	}
	return teamResponse{Team: team}, err
}

func (svc *Service) ModifyTeamAgentOptions(ctx context.Context, id uint, teamOptions json.RawMessage, applyOptions fleet.ApplySpecOptions) (*fleet.Team, error) {
	if err := svc.authz.Authorize(ctx, &fleet.Team{ID: id}, fleet.ActionWrite); err != nil {
		return nil, err
	}
	team, err := svc.ds.TeamWithExtras(ctx, id)
	if err != nil {
		return nil, err
	}
	if len(teamOptions) > 0 {
		opts := teamOptions
		team.Config.AgentOptions = &opts
		if !applyOptions.DryRun {
			if _, err := svc.ds.SaveTeam(ctx, team); err != nil {
				return nil, err
			}
		}
	}
	return team, nil
}

////////////////////////////////////////////////////////////////////////////////
// List Team Users
////////////////////////////////////////////////////////////////////////////////

type listTeamUsersRequest struct {
	TeamID      uint              `url:"id"`
	ListOptions fleet.ListOptions `url:"list_options"`
}

func listTeamUsersEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*listTeamUsersRequest)
	users, err := svc.ListTeamUsers(ctx, req.TeamID, req.ListOptions)
	if err != nil {
		return listUsersResponse{Err: err}, nil
	}

	resp := listUsersResponse{Users: []fleet.User{}}
	for _, user := range users {
		resp.Users = append(resp.Users, *user)
	}
	return resp, nil
}

func (svc *Service) ListTeamUsers(ctx context.Context, teamID uint, opt fleet.ListOptions) ([]*fleet.User, error) {
	if err := svc.authz.Authorize(ctx, &fleet.Team{ID: teamID}, fleet.ActionRead); err != nil {
		return nil, err
	}
	return svc.ds.ListUsers(ctx, fleet.UserListOptions{ListOptions: opt, TeamID: teamID})
}

////////////////////////////////////////////////////////////////////////////////
// Add / Delete Team Users
////////////////////////////////////////////////////////////////////////////////

// same request struct for add and delete
type modifyTeamUsersRequest struct {
	TeamID uint `json:"-" url:"id"`
	// User ID and role must be specified for add users, user ID must be
	// specified for delete users.
	Users []fleet.TeamUser `json:"users"`
}

func addTeamUsersEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*modifyTeamUsersRequest)
	team, err := svc.AddTeamUsers(ctx, req.TeamID, req.Users)
	if err != nil {
		return teamResponse{Err: err}, nil
	}
	return teamResponse{Team: team}, err
}

func (svc *Service) AddTeamUsers(ctx context.Context, teamID uint, users []fleet.TeamUser) (*fleet.Team, error) {
	if err := svc.authz.Authorize(ctx, &fleet.Team{ID: teamID}, fleet.ActionWriteMembers); err != nil {
		return nil, err
	}
	if _, err := svc.ds.UpdateTeamUsers(ctx, teamID, users, nil); err != nil {
		return nil, err
	}
	return svc.ds.TeamWithExtras(ctx, teamID)
}

func deleteTeamUsersEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*modifyTeamUsersRequest)
	team, err := svc.DeleteTeamUsers(ctx, req.TeamID, req.Users)
	if err != nil {
		return teamResponse{Err: err}, nil
	}
	return teamResponse{Team: team}, err
}

func (svc *Service) DeleteTeamUsers(ctx context.Context, teamID uint, users []fleet.TeamUser) (*fleet.Team, error) {
	if err := svc.authz.Authorize(ctx, &fleet.Team{ID: teamID}, fleet.ActionWriteMembers); err != nil {
		return nil, err
	}
	removeIDs := make([]uint, 0, len(users))
	for _, u := range users {
		removeIDs = append(removeIDs, u.ID)
	}
	if _, err := svc.ds.UpdateTeamUsers(ctx, teamID, nil, removeIDs); err != nil {
		return nil, err
	}
	return svc.ds.TeamWithExtras(ctx, teamID)
}

////////////////////////////////////////////////////////////////////////////////
// Get enroll secrets for team
////////////////////////////////////////////////////////////////////////////////

type teamEnrollSecretsRequest struct {
	TeamID uint `url:"id"`
}

type teamEnrollSecretsResponse struct {
	Secrets []*fleet.EnrollSecret `json:"secrets"`
	Err     error                 `json:"error,omitempty"`
}

func (r teamEnrollSecretsResponse) Error() error { return r.Err }

func teamEnrollSecretsEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*teamEnrollSecretsRequest)
	secrets, err := svc.TeamEnrollSecrets(ctx, req.TeamID)
	if err != nil {
		return teamEnrollSecretsResponse{Err: err}, nil
	}

	return teamEnrollSecretsResponse{Secrets: secrets}, err
}

func (svc *Service) TeamEnrollSecrets(ctx context.Context, teamID uint) ([]*fleet.EnrollSecret, error) {
	if err := svc.authz.Authorize(ctx, &fleet.Team{ID: teamID}, fleet.ActionRead); err != nil {
		return nil, err
	}
	return svc.ds.TeamEnrollSecrets(ctx, teamID)
}

////////////////////////////////////////////////////////////////////////////////
// Modify enroll secrets for team
////////////////////////////////////////////////////////////////////////////////

type modifyTeamEnrollSecretsRequest struct {
	TeamID  uint                 `url:"fleet_id"`
	Secrets []fleet.EnrollSecret `json:"secrets"`
}

func modifyTeamEnrollSecretsEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*modifyTeamEnrollSecretsRequest)
	secrets, err := svc.ModifyTeamEnrollSecrets(ctx, req.TeamID, req.Secrets)
	if err != nil {
		return teamEnrollSecretsResponse{Err: err}, nil
	}

	return teamEnrollSecretsResponse{Secrets: secrets}, err
}

func (svc *Service) ModifyTeamEnrollSecrets(ctx context.Context, teamID uint, secrets []fleet.EnrollSecret) ([]*fleet.EnrollSecret, error) {
	if err := svc.authz.Authorize(ctx, &fleet.EnrollSecret{TeamID: &teamID}, fleet.ActionWrite); err != nil {
		return nil, err
	}
	enrollSecrets := make([]*fleet.EnrollSecret, 0, len(secrets))
	for i := range secrets {
		s := secrets[i]
		s.TeamID = &teamID
		enrollSecrets = append(enrollSecrets, &s)
	}
	if err := svc.ds.ApplyEnrollSecrets(ctx, &teamID, enrollSecrets); err != nil {
		return nil, err
	}
	return enrollSecrets, nil
}

// removedFleetName returns the error reason when name is "No team", or "All teams" for a caller that accepts "All fleets".
func removedFleetName(name string, acceptsAllFleets bool) (string, bool) {
	switch {
	case strings.EqualFold(name, fleet.ReservedNameNoTeam):
		return removednames.Message(fmt.Sprintf("%q", fleet.ReservedNameNoTeam), fmt.Sprintf("%q", fleet.DisplayNameNoTeam)), true
	case acceptsAllFleets && strings.EqualFold(name, fleet.ReservedNameAllTeams):
		return removednames.Message(fmt.Sprintf("%q", fleet.ReservedNameAllTeams), fmt.Sprintf("%q", fleet.DisplayNameAllTeams)), true
	}
	return "", false
}
