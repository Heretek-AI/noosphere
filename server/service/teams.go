package service

import (
	"bytes"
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
	authz_ctx "github.com/Heretek-AI/noosphere/server/contexts/authz"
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
	teams, err := svc.ds.ListTeams(ctx, fleet.TeamFilter{User: authz.UserFromContext(ctx), IncludeObserver: true}, opt)
	if err != nil {
		return nil, err
	}
	svc.maskTeamsSecrets(ctx, teams)
	return teams, nil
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
	// Device-authenticated endpoints read the host's team configuration for
	// software inventory, disk encryption and conditional access settings.
	alreadyAuthd := svc.authz.IsAuthenticatedWith(ctx, authz_ctx.AuthnDeviceToken) ||
		svc.authz.IsAuthenticatedWith(ctx, authz_ctx.AuthnDeviceURL)
	if !alreadyAuthd {
		if err := svc.authz.Authorize(ctx, &fleet.Team{ID: tid}, fleet.ActionRead); err != nil {
			return nil, err
		}
	}
	if tid == 0 {
		cfg, err := svc.ds.DefaultTeamConfig(ctx)
		if err != nil {
			return nil, err
		}
		return &fleet.Team{ID: 0, Name: fleet.DisplayNameNoTeam, Config: *cfg}, nil
	}
	team, err := svc.ds.TeamWithExtras(ctx, tid)
	if err != nil {
		return nil, err
	}
	svc.maskTeamSecrets(ctx, team)
	return team, nil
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

	rawName := ""
	if p.Name != nil {
		rawName = *p.Name
	}
	name, err := svc.validateTeamName(ctx, rawName, 0)
	if err != nil {
		return nil, err
	}

	appCfg, err := svc.ds.AppConfig(ctx)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "get app config")
	}

	team := &fleet.Team{Name: name}
	if p.Description != nil {
		team.Description = *p.Description
	}
	team.Config.Features = *appCfg.Features.Copy()
	team.Config.AgentOptions = copyAgentOptions(appCfg.AgentOptions)

	if p.HostExpirySettings != nil {
		if err := validateTeamHostExpiry(*p.HostExpirySettings); err != nil {
			return nil, err
		}
		team.Config.HostExpirySettings = *p.HostExpirySettings
	}

	var secrets []*fleet.EnrollSecret
	if p.Secrets != nil {
		if err := validateTeamEnrollSecrets(p.Secrets); err != nil {
			return nil, err
		}
		secrets = copyEnrollSecrets(p.Secrets)
	} else {
		secret, err := server.GenerateRandomText(fleet.EnrollSecretDefaultLength)
		if err != nil {
			return nil, ctxerr.Wrap(ctx, err, "generate team enroll secret")
		}
		secrets = []*fleet.EnrollSecret{{Secret: secret}}
	}
	team.Secrets = secrets

	created, err := svc.ds.NewTeam(ctx, team)
	if err != nil {
		return nil, err
	}
	svc.maskTeamSecrets(ctx, created)
	return created, nil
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

	isDefaultTeam := id == 0
	var team *fleet.Team
	var err error
	if isDefaultTeam {
		cfg, cfgErr := svc.ds.DefaultTeamConfig(ctx)
		if cfgErr != nil {
			return nil, cfgErr
		}
		if cfg == nil {
			cfg = &fleet.TeamConfig{}
		}
		team = &fleet.Team{ID: 0, Name: fleet.DisplayNameNoTeam, Config: *cfg}
	} else {
		team, err = svc.ds.TeamWithExtras(ctx, id)
		if err != nil {
			return nil, err
		}
	}

	appCfg, err := svc.ds.AppConfig(ctx)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "get app config")
	}

	invalid := &fleet.InvalidArgumentError{}

	if !isDefaultTeam {
		if payload.Name != nil {
			name, err := svc.validateTeamName(ctx, *payload.Name, id)
			if err != nil {
				return nil, err
			}
			team.Name = name
		}
		if payload.Description != nil {
			team.Description = *payload.Description
		}
		if payload.HostExpirySettings != nil {
			if err := validateTeamHostExpiry(*payload.HostExpirySettings); err != nil {
				return nil, err
			}
			team.Config.HostExpirySettings = *payload.HostExpirySettings
		}
	}

	var (
		oldHistoricalData     fleet.HistoricalDataSettings
		historicalDataChanged bool
	)
	if !isDefaultTeam && payload.Features != nil {
		oldHistoricalData, historicalDataChanged = applyTeamFeaturesPayload(&team.Config.Features, payload.Features)
	}

	var (
		newSecrets      []*fleet.EnrollSecret
		secretsProvided bool
	)
	if !isDefaultTeam && payload.Secrets != nil {
		secretsProvided = true
		if err := validateTeamEnrollSecrets(payload.Secrets); err != nil {
			if !appendInvalidArgument(invalid, err) {
				return nil, err
			}
		} else {
			newSecrets = copyEnrollSecrets(payload.Secrets)
		}
	}

	oldConditionalAccessEnabled := team.Config.Integrations.ConditionalAccessEnabled.Value
	mergeTeamWebhookSettings(team, payload.WebhookSettings)
	mergeTeamIntegrations(team, payload.Integrations)
	conditionalAccessProvided := payload.Integrations != nil && payload.Integrations.ConditionalAccessEnabled.Set
	if err := svc.validateTeamWebhooksAndIntegrations(
		ctx,
		team,
		oldConditionalAccessEnabled,
		conditionalAccessProvided,
		appCfg,
		invalid,
	); err != nil {
		return nil, err
	}

	var effects teamMDMUpdateEffects
	if !isDefaultTeam && payload.MDM != nil {
		effects, err = svc.applyTeamMDMPayload(ctx, id, &team.Config.MDM, payload.MDM, appCfg, invalid, false, true, false)
		if err != nil {
			return nil, err
		}
	}

	if invalid.HasErrors() {
		return nil, invalid
	}

	if isDefaultTeam {
		if err := svc.ds.SaveDefaultTeamConfig(ctx, &team.Config); err != nil {
			return nil, ctxerr.Wrap(ctx, err, "save default team config")
		}
		cfg, err := svc.ds.DefaultTeamConfig(ctx)
		if err != nil {
			return nil, ctxerr.Wrap(ctx, err, "reload default team config")
		}
		if cfg == nil {
			cfg = &fleet.TeamConfig{}
		}
		return &fleet.Team{ID: 0, Name: fleet.DisplayNameNoTeam, Config: *cfg}, nil
	}

	if _, err := svc.ds.SaveTeam(ctx, team); err != nil {
		return nil, err
	}
	if secretsProvided {
		if _, err := svc.applyTeamEnrollSecretsChange(ctx, id, team.Name, newSecrets); err != nil {
			return nil, err
		}
	}

	saved, err := svc.ds.TeamWithExtras(ctx, id)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "reload team after save")
	}
	if err := svc.applyTeamMDMEffects(ctx, saved, effects, appCfg); err != nil {
		return nil, err
	}
	if historicalDataChanged {
		savedID := saved.ID
		savedName := saved.Name
		if err := fleet.OnHistoricalDataChanged(
			ctx,
			svc,
			svc.ds,
			authz.UserFromContext(ctx),
			oldHistoricalData,
			saved.Config.Features.HistoricalData,
			&savedID,
			&savedName,
		); err != nil {
			return nil, ctxerr.Wrap(ctx, err, "on historical data changed")
		}
	}
	svc.maskTeamSecrets(ctx, saved)
	return saved, nil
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
	if _, err := svc.ds.TeamLite(ctx, tid); err != nil {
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
	body, err := io.ReadAll(r)
	if err != nil {
		return ctxerr.Wrap(ctx, fleet.NewUserMessageError(err, http.StatusBadRequest), "strict decode team specs")
	}
	if err := decode(bytes.NewReader(body), req); err != nil {
		return ctxerr.Wrap(ctx, fleet.NewUserMessageError(err, http.StatusBadRequest), "strict decode team specs")
	}

	// Record which specs explicitly carried setup_experience keys. Go structs
	// cannot otherwise distinguish an omitted boolean from an explicit false.
	var rawReq struct {
		Specs []json.RawMessage `json:"specs"`
	}
	if err := json.Unmarshal(body, &rawReq); err == nil {
		for i, rawSpec := range rawReq.Specs {
			if i >= len(req.Specs) || req.Specs[i] == nil {
				continue
			}
			var top map[string]json.RawMessage
			if json.Unmarshal(rawSpec, &top) != nil {
				continue
			}
			rawMDM, ok := top["mdm"]
			if !ok {
				continue
			}
			var mdmMap map[string]json.RawMessage
			if json.Unmarshal(rawMDM, &mdmMap) != nil {
				continue
			}
			rawSetup, ok := mdmMap["setup_experience"]
			if !ok {
				continue
			}
			req.Specs[i].MDMSetupExperienceSet = true
			var setupMap map[string]json.RawMessage
			if json.Unmarshal(rawSetup, &setupMap) == nil {
				if _, ok := setupMap["enable_end_user_authentication"]; ok {
					req.Specs[i].EnableEndUserAuthenticationSet = true
				}
			}
		}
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

func validateTeamSpecBatchNames(specs []*fleet.TeamSpec) error {
	type seenName struct {
		name     string
		filename string
		key      string
	}
	seen := make(map[string]seenName, len(specs))
	for _, spec := range specs {
		if spec == nil {
			continue
		}
		key := fleet.TeamNameKey(spec.Name)
		if key == "" {
			continue
		}
		filename := ""
		if spec.Filename != nil {
			filename = *spec.Filename
		}
		if prev, ok := seen[key]; ok {
			return fleet.NewInvalidArgumentError(
				"base",
				fmt.Sprintf(
					"duplicate fleet names in request: %q (filename %q) and %q (filename %q). Please try another name.",
					prev.name, prev.filename, spec.Name, filename,
				),
			).WithStatus(http.StatusConflict)
		}
		seen[key] = seenName{name: spec.Name, filename: filename, key: key}
	}
	return nil
}

func (svc *Service) ApplyTeamSpecs(ctx context.Context, specs []*fleet.TeamSpec, opts fleet.ApplyTeamSpecOptions) (map[string]uint, error) {
	// Mark the authorization context checked for early validation failures.
	// Per-spec checks below still decide whether the caller may write each fleet
	// or create a new one; this probe is intentionally ignored.
	_ = svc.authz.Authorize(ctx, &fleet.Team{}, fleet.ActionWrite)

	if err := validateTeamSpecBatchNames(specs); err != nil {
		return nil, err
	}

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
		// authorization check once the fleet is resolved. Authorization is
		// always marked checked so middleware does not report a missing check
		// when the datastore lookup below fails.
		globalErr := svc.authz.Authorize(ctx, &fleet.Team{}, fleet.ActionWrite)

		var team *fleet.Team
		matchedByFilename := false
		if spec.Filename != nil && *spec.Filename != "" {
			tm, err := svc.ds.TeamByFilename(ctx, *spec.Filename)
			if err == nil {
				team = tm
				matchedByFilename = true
			} else if !fleet.IsNotFound(err) {
				return nil, err
			}
		}
		if team == nil {
			tm, err := svc.ds.TeamByName(ctx, spec.Name)
			if err == nil {
				team = tm
			} else if !fleet.IsNotFound(err) {
				return nil, err
			}
		}

		isNew := team == nil
		if isNew {
			if globalErr != nil {
				return nil, globalErr
			}
		} else {
			if err := svc.authz.Authorize(ctx, &fleet.Team{ID: team.ID}, fleet.ActionWrite); err != nil {
				return nil, err
			}
		}

		mdmPayload, specHasBootstrap, mdmRelevant, mdmPayloadErr := teamSpecMDMPayload(spec)
		if mdmPayloadErr != nil {
			return nil, ctxerr.Wrap(ctx, fleet.NewUserMessageError(mdmPayloadErr, http.StatusBadRequest), "decode team spec apple settings")
		}

		var normalizedName string
		var err error
		if isNew || matchedByFilename {
			excludeID := uint(0)
			if team != nil {
				excludeID = team.ID
			}
			normalizedName, err = svc.validateTeamName(ctx, spec.Name, excludeID)
			if err != nil {
				return nil, err
			}
		} else {
			// A spec without a filename that matches an existing fleet by name
			// adopts that fleet and keeps its stored name.
			if _, err := svc.validateTeamName(ctx, spec.Name, team.ID); err != nil {
				return nil, err
			}
			normalizedName = team.Name
		}

		webhooksOrIntegrations := teamSpecWebhooksOrIntegrationsProvided(spec)
		needConfig := isNew || webhooksOrIntegrations || mdmRelevant
		var appCfg *fleet.AppConfig
		if needConfig {
			appCfg, err = getConfig()
			if err != nil {
				return nil, err
			}
		}

		if isNew {
			team = &fleet.Team{Name: normalizedName}
		} else {
			team.Name = normalizedName
		}
		if spec.Filename != nil {
			if *spec.Filename == "" {
				team.Filename = nil
			} else {
				filename := *spec.Filename
				team.Filename = &filename
			}
		}

		if spec.HostExpirySettings != nil {
			if err := validateTeamHostExpiry(*spec.HostExpirySettings); err != nil {
				return nil, err
			}
			team.Config.HostExpirySettings = *spec.HostExpirySettings
		}

		oldHistoricalData, historicalChanged, err := applyTeamSpecFeatures(team, spec.Features, appCfg, isNew)
		if err != nil {
			return nil, ctxerr.Wrap(ctx, err, "unmarshal team features")
		}

		if spec.AgentOptions == nil {
			if isNew {
				team.Config.AgentOptions = copyAgentOptions(appCfg.AgentOptions)
			}
		} else if string(bytes.TrimSpace(spec.AgentOptions)) == "null" {
			team.Config.AgentOptions = nil
		} else {
			if !opts.Force {
				validationTeamID := uint(0)
				if !isNew {
					validationTeamID = team.ID
				}
				if err := fleet.ValidateJSONAgentOptions(ctx, svc.ds, spec.AgentOptions, validationTeamID); err != nil {
					err = fleet.SuggestAgentOptionsCorrection(err)
					err = fleet.NewUserMessageError(err, http.StatusBadRequest)
					return nil, ctxerr.Wrap(ctx, err, "validate agent options")
				}
			}
			optsCopy := append(json.RawMessage(nil), spec.AgentOptions...)
			team.Config.AgentOptions = &optsCopy
		}

		if spec.Software != nil {
			applyTeamSpecSoftware(team, spec.Software)
		}

		var newSecrets []*fleet.EnrollSecret
		secretsProvided := spec.Secrets != nil
		if secretsProvided {
			secrets := make([]*fleet.EnrollSecret, 0, len(*spec.Secrets))
			for _, s := range *spec.Secrets {
				ss := s
				secrets = append(secrets, &ss)
			}
			if err := validateTeamEnrollSecrets(secrets); err != nil {
				return nil, err
			}
			var teamIDForAvailability *uint
			if !isNew {
				teamIDForAvailability = &team.ID
			}
			for _, s := range secrets {
				available, err := svc.ds.IsEnrollSecretAvailable(ctx, s.Secret, isNew, teamIDForAvailability)
				if err != nil {
					return nil, err
				}
				if !available {
					return nil, ctxerr.Wrap(ctx, fleet.NewInvalidArgumentError("secrets", "a provided global enroll secret is already being used"))
				}
			}
			newSecrets = secrets
			if isNew {
				team.Secrets = newSecrets
			}
		} else if isNew {
			secret, err := server.GenerateRandomText(fleet.EnrollSecretDefaultLength)
			if err != nil {
				return nil, err
			}
			team.Secrets = []*fleet.EnrollSecret{{Secret: secret}}
		}

		invalid := &fleet.InvalidArgumentError{}

		if webhooksOrIntegrations {
			oldConditionalAccess := team.Config.Integrations.ConditionalAccessEnabled.Value
			mergeTeamWebhookSettings(team, &spec.WebhookSettings)
			caProvided := applyTeamSpecIntegrations(team, &spec.Integrations)
			if err := svc.validateTeamWebhooksAndIntegrations(
				ctx, team, oldConditionalAccess, caProvided, appCfg, invalid,
			); err != nil {
				return nil, err
			}
		}

		var mdmEffects teamMDMUpdateEffects
		if mdmRelevant {
			mdmEffects, err = svc.applyTeamSpecMDMPayload(
				ctx, team, isNew, mdmPayload, specHasBootstrap, appCfg, invalid,
			)
			if err != nil {
				return nil, err
			}
		}

		if invalid.HasErrors() {
			return nil, invalid
		}

		if opts.DryRun {
			if isNew {
				idsByName[spec.Name] = 0
			} else {
				idsByName[spec.Name] = team.ID
			}
			continue
		}

		if isNew {
			created, err := svc.ds.NewTeam(ctx, team)
			if err != nil {
				return nil, err
			}
			if err := svc.applyTeamMDMEffects(ctx, created, mdmEffects, appCfg); err != nil {
				return nil, err
			}
			idsByName[spec.Name] = created.ID
			activityTeams = append(activityTeams, fleet.TeamActivityDetail{ID: created.ID, Name: team.Name})
			continue
		}

		if _, err := svc.ds.SaveTeam(ctx, team); err != nil {
			return nil, err
		}
		if secretsProvided {
			if _, err := svc.applyTeamEnrollSecretsChange(ctx, team.ID, team.Name, newSecrets); err != nil {
				return nil, err
			}
		}
		if err := svc.applyTeamMDMEffects(ctx, team, mdmEffects, appCfg); err != nil {
			return nil, err
		}
		if historicalChanged {
			teamID := team.ID
			teamName := team.Name
			if err := fleet.OnHistoricalDataChanged(
				ctx,
				svc,
				svc.ds,
				authz.UserFromContext(ctx),
				oldHistoricalData,
				team.Config.Features.HistoricalData,
				&teamID,
				&teamName,
			); err != nil {
				return nil, ctxerr.Wrap(ctx, err, "on historical data changed")
			}
		}
		idsByName[spec.Name] = team.ID
		activityTeams = append(activityTeams, fleet.TeamActivityDetail{ID: team.ID, Name: team.Name})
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
		if !applyOptions.Force {
			if err := fleet.ValidateJSONAgentOptions(ctx, svc.ds, teamOptions, id); err != nil {
				err = fleet.SuggestAgentOptionsCorrection(err)
				err = fleet.NewUserMessageError(err, http.StatusBadRequest)
				return nil, ctxerr.Wrap(ctx, err, "validate agent options")
			}
		}
		if applyOptions.DryRun {
			svc.maskTeamSecrets(ctx, team)
			return team, nil
		}
		opts := append(json.RawMessage(nil), teamOptions...)
		changed := team.Config.AgentOptions == nil || string(*team.Config.AgentOptions) != string(opts)
		team.Config.AgentOptions = &opts
		if _, err := svc.ds.SaveTeam(ctx, team); err != nil {
			return nil, err
		}
		if changed {
			teamID := id
			teamName := team.Name
			if err := svc.NewActivity(ctx, authz.UserFromContext(ctx), fleet.ActivityTypeEditedAgentOptions{
				Global:   false,
				TeamID:   &teamID,
				TeamName: &teamName,
			}); err != nil {
				return nil, ctxerr.Wrap(ctx, err, "create activity for edited agent options")
			}
		}
		saved, err := svc.ds.TeamWithExtras(ctx, id)
		if err != nil {
			return nil, ctxerr.Wrap(ctx, err, "reload team after agent options update")
		}
		svc.maskTeamSecrets(ctx, saved)
		return saved, nil
	}
	svc.maskTeamSecrets(ctx, team)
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
	if teamID != 0 {
		if _, err := svc.ds.TeamLite(ctx, teamID); err != nil {
			return nil, err
		}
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
	team, err := svc.ds.TeamLite(ctx, teamID)
	if err != nil {
		return nil, err
	}
	for _, u := range users {
		if !fleet.ValidTeamRole(u.Role) {
			return nil, fleet.NewInvalidArgumentError("role", fmt.Sprintf("invalid role %q", u.Role))
		}
	}
	if err := svc.authorizeTeamUserTargets(ctx, users); err != nil {
		return nil, err
	}
	previous, err := svc.ds.UpdateTeamUsers(ctx, teamID, users, nil)
	if err != nil {
		return nil, err
	}
	user := authz.UserFromContext(ctx)
	for _, u := range users {
		prev, ok := previous[u.ID]
		if !ok {
			continue
		}
		var oldRole string
		for _, ut := range prev.Teams {
			if ut.ID == teamID {
				oldRole = ut.Role
				break
			}
		}
		if oldRole == u.Role {
			continue
		}
		if err := svc.NewActivity(ctx, user, fleet.ActivityTypeChangedUserTeamRole{
			UserID:    u.ID,
			UserName:  prev.Name,
			UserEmail: prev.Email,
			Role:      u.Role,
			TeamID:    teamID,
			TeamName:  team.Name,
		}); err != nil {
			return nil, ctxerr.Wrap(ctx, err, "create activity for changed user team role")
		}
	}
	return svc.ds.TeamWithExtras(ctx, teamID)
}

// authorizeTeamUserTargets prevents a team-scoped caller from adding, changing,
// or removing users who hold a global role (including global admins). Global
// admins may manage any user.
func (svc *Service) authorizeTeamUserTargets(ctx context.Context, users []fleet.TeamUser) error {
	requester := authz.UserFromContext(ctx)
	callerGlobalAdmin := requester != nil && requester.GlobalRole != nil && *requester.GlobalRole == fleet.RoleAdmin
	if callerGlobalAdmin {
		return nil
	}
	for _, u := range users {
		target, err := svc.ds.UserByID(ctx, u.ID)
		if err != nil {
			if fleet.IsNotFound(err) {
				continue
			}
			return err
		}
		if target.HasAnyGlobalRole() {
			return authz.ForbiddenWithInternal("cannot modify global user roles as a fleet member", requester, target, fleet.ActionWriteRole)
		}
	}
	return nil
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
	team, err := svc.ds.TeamLite(ctx, teamID)
	if err != nil {
		return nil, err
	}
	removeIDs := make([]uint, 0, len(users))
	for _, u := range users {
		removeIDs = append(removeIDs, u.ID)
	}
	if err := svc.authorizeTeamUserTargets(ctx, users); err != nil {
		return nil, err
	}
	previous, err := svc.ds.UpdateTeamUsers(ctx, teamID, nil, removeIDs)
	if err != nil {
		return nil, err
	}
	user := authz.UserFromContext(ctx)
	for _, u := range users {
		prev, ok := previous[u.ID]
		if !ok {
			continue
		}
		var oldRole string
		for _, ut := range prev.Teams {
			if ut.ID == teamID {
				oldRole = ut.Role
				break
			}
		}
		if oldRole == "" {
			continue
		}
		if err := svc.NewActivity(ctx, user, fleet.ActivityTypeDeletedUserTeamRole{
			UserID:    u.ID,
			UserName:  prev.Name,
			UserEmail: prev.Email,
			Role:      oldRole,
			TeamID:    teamID,
			TeamName:  team.Name,
		}); err != nil {
			return nil, ctxerr.Wrap(ctx, err, "create activity for deleted user team role")
		}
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
	secrets, err := svc.ds.TeamEnrollSecrets(ctx, teamID)
	if err != nil {
		return nil, err
	}
	if !svc.canReadTeamEnrollSecrets(ctx, teamID) {
		for _, s := range secrets {
			if s != nil {
				s.Secret = fleet.MaskedPassword
			}
		}
	}
	return secrets, nil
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
	if secrets == nil {
		return nil, fleet.NewInvalidArgumentError("secrets", "secrets must be provided")
	}
	enrollSecrets := make([]*fleet.EnrollSecret, 0, len(secrets))
	for i := range secrets {
		s := secrets[i]
		s.TeamID = &teamID
		enrollSecrets = append(enrollSecrets, &s)
	}
	if err := validateTeamEnrollSecrets(enrollSecrets); err != nil {
		return nil, err
	}
	team, err := svc.ds.TeamLite(ctx, teamID)
	if err != nil {
		return nil, err
	}
	return svc.applyTeamEnrollSecretsChange(ctx, teamID, team.Name, enrollSecrets)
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
