package service

import (
	"context"
	"fmt"
	"strings"

	"github.com/Heretek-AI/noosphere/server/contexts/ctxerr"
	"github.com/Heretek-AI/noosphere/server/fleet"
	platform_http "github.com/Heretek-AI/noosphere/server/platform/http"
)

type listHostAISessionsRequest struct {
	Identifier  string            `url:"id"`
	ListOptions fleet.ListOptions `url:"list_options"`
	// OrderDirection is order_direction as sent, since the direction defaults to descending and ListOptions can't
	// tell an unset direction from an explicit "asc".
	OrderDirection string `query:"order_direction,optional"`
	Agent          string `query:"agent,optional"`
	Category       string `query:"category,optional"`
}

type listHostAISessionsResponse struct {
	AISessions []*fleet.HostAISession    `json:"ai_sessions"`
	Count      uint                      `json:"count"`
	Meta       *fleet.PaginationMetadata `json:"meta,omitempty"`
	Err        error                     `json:"error,omitempty"`
}

func (r listHostAISessionsResponse) Error() error { return r.Err }

func listHostAISessionsEndpoint(ctx context.Context, request any, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*listHostAISessionsRequest)
	opts := req.ListOptions
	if req.OrderDirection == "" {
		opts.OrderDirection = fleet.OrderDescending
	}
	var meta *fleet.PaginationMetadata
	sessions, _, err := hostByIDOrIdentifier(ctx, svc, req.Identifier, func(hostID uint) (sessions []*fleet.HostAISession, err error) {
		sessions, meta, err = svc.ListHostAISessions(ctx, hostID, fleet.HostAISessionListOptions{
			ListOptions: opts,
			Agent:       req.Agent,
			Category:    fleet.AISessionCategory(req.Category),
		})
		return sessions, err
	})
	if err != nil {
		return listHostAISessionsResponse{Err: err}, nil
	}
	resp := listHostAISessionsResponse{AISessions: sessions, Meta: meta}
	if meta != nil {
		resp.Count = meta.TotalResults
	}
	return resp, nil
}

func (svc *Service) ListHostAISessions(ctx context.Context, hostID uint, opts fleet.HostAISessionListOptions) ([]*fleet.HostAISession, *fleet.PaginationMetadata, error) {
	host, err := svc.authorizeHostAISessionRead(ctx, hostID)
	if err != nil {
		return nil, nil, err
	}
	_ = host

	if opts.Agent != "" && !containsString(fleet.AISessionAgents, opts.Agent) {
		return nil, nil, fleet.NewInvalidArgumentError("agent",
			fmt.Sprintf("invalid agent %q, must be one of %s", opts.Agent, strings.Join(fleet.AISessionAgents, ", ")))
	}
	if err := validateAISessionCategory(opts.Category); err != nil {
		return nil, nil, err
	}
	switch opts.OrderKey {
	case "", "started_at", "ended_at", "agent", "username", "model", "output_token_count":
	default:
		return nil, nil, fleet.NewInvalidArgumentError("order_key", "order_key must be one of started_at, ended_at, agent, username, model, output_token_count")
	}
	if opts.After != "" {
		return nil, nil, fleet.NewInvalidArgumentError("after", "cursor-based pagination is not supported")
	}
	if opts.PerPage > platform_http.MaxPerPage {
		return nil, nil, fleet.NewInvalidArgumentError("per_page", fmt.Sprintf("per_page must be no greater than %d", platform_http.MaxPerPage))
	}
	if opts.PerPage == 0 {
		opts.PerPage = 50
	}
	opts.IncludeMetadata = true
	return svc.ds.ListHostAISessions(ctx, hostID, opts)
}

type getHostAISessionRequest struct {
	Identifier  string `url:"id"`
	AISessionID uint   `url:"ai_session_id"`
}

type getHostAISessionResponse struct {
	AISession *fleet.HostAISession `json:"ai_session"`
	Err       error                `json:"error,omitempty"`
}

func (r getHostAISessionResponse) Error() error { return r.Err }

func getHostAISessionEndpoint(ctx context.Context, request any, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*getHostAISessionRequest)
	session, _, err := hostByIDOrIdentifier(ctx, svc, req.Identifier, func(hostID uint) (*fleet.HostAISession, error) {
		return svc.GetHostAISession(ctx, hostID, req.AISessionID)
	})
	if err != nil {
		return getHostAISessionResponse{Err: err}, nil
	}
	return getHostAISessionResponse{AISession: session}, nil
}

func (svc *Service) GetHostAISession(ctx context.Context, hostID, aiSessionID uint) (*fleet.HostAISession, error) {
	if _, err := svc.authorizeHostAISessionRead(ctx, hostID); err != nil {
		return nil, err
	}
	return svc.ds.GetHostAISession(ctx, hostID, aiSessionID)
}

type listHostAISessionEventsRequest struct {
	Identifier  string            `url:"id"`
	AISessionID uint              `url:"ai_session_id"`
	ListOptions fleet.ListOptions `url:"list_options"`
	Category    string            `query:"category,optional"`
}

type listHostAISessionEventsResponse struct {
	Events []*fleet.HostAISessionEvent `json:"events"`
	Count  uint                        `json:"count"`
	Meta   *fleet.PaginationMetadata   `json:"meta,omitempty"`
	Err    error                       `json:"error,omitempty"`
}

func (r listHostAISessionEventsResponse) Error() error { return r.Err }

func listHostAISessionEventsEndpoint(ctx context.Context, request any, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*listHostAISessionEventsRequest)
	var meta *fleet.PaginationMetadata
	events, _, err := hostByIDOrIdentifier(ctx, svc, req.Identifier, func(hostID uint) (events []*fleet.HostAISessionEvent, err error) {
		events, meta, err = svc.ListHostAISessionEvents(ctx, hostID, req.AISessionID, fleet.HostAISessionEventListOptions{
			ListOptions: req.ListOptions,
			Category:    fleet.AISessionCategory(req.Category),
		})
		return events, err
	})
	if err != nil {
		return listHostAISessionEventsResponse{Err: err}, nil
	}
	resp := listHostAISessionEventsResponse{Events: events, Meta: meta}
	if meta != nil {
		resp.Count = meta.TotalResults
	}
	return resp, nil
}

func (svc *Service) ListHostAISessionEvents(ctx context.Context, hostID, aiSessionID uint, opts fleet.HostAISessionEventListOptions) ([]*fleet.HostAISessionEvent, *fleet.PaginationMetadata, error) {
	if _, err := svc.authorizeHostAISessionRead(ctx, hostID); err != nil {
		return nil, nil, err
	}
	if _, err := svc.ds.GetHostAISession(ctx, hostID, aiSessionID); err != nil {
		return nil, nil, err
	}
	if err := validateAISessionCategory(opts.Category); err != nil {
		return nil, nil, err
	}
	if opts.After != "" {
		return nil, nil, fleet.NewInvalidArgumentError("after", "cursor-based pagination is not supported")
	}
	if opts.PerPage > platform_http.MaxPerPage {
		return nil, nil, fleet.NewInvalidArgumentError("per_page", fmt.Sprintf("per_page must be no greater than %d", platform_http.MaxPerPage))
	}
	if opts.PerPage == 0 {
		opts.PerPage = 50
	}
	opts.IncludeMetadata = true
	return svc.ds.ListHostAISessionEvents(ctx, aiSessionID, opts)
}

func (svc *Service) authorizeHostAISessionRead(ctx context.Context, hostID uint) (*fleet.Host, error) {
	host, err := svc.ds.HostLite(ctx, hostID)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "get host lite")
	}
	if err := svc.authz.Authorize(ctx, &fleet.HostAISessionAuthz{TeamID: host.TeamID}, fleet.ActionRead); err != nil {
		return nil, err
	}
	return host, nil
}

func validateAISessionCategory(category fleet.AISessionCategory) error {
	switch category {
	case "", fleet.AISessionCategoryCommand, fleet.AISessionCategoryFileAccess:
		return nil
	default:
		return fleet.NewInvalidArgumentError("category", `invalid category: must be "command" or "file_access"`)
	}
}

func containsString(values []string, target string) bool {
	for _, v := range values {
		if v == target {
			return true
		}
	}
	return false
}
