package service

import (
	"context"

	apiendpoints "github.com/Heretek-AI/noosphere/server/api_endpoints"
	"github.com/Heretek-AI/noosphere/server/fleet"
)

//////////////////////////////////////////////////////////////////////////////////
// List API endpoints
//////////////////////////////////////////////////////////////////////////////////

type listAPIEndpointsRequest struct{}

type listAPIEndpointsResponse struct {
	APIEndpoints []fleet.APIEndpoint `json:"api_endpoints"`
	Err          error               `json:"error,omitempty"`
}

func (r listAPIEndpointsResponse) Error() error { return r.Err }

func listAPIEndpointsEndpoint(ctx context.Context, request any, svc fleet.Service) (fleet.Errorer, error) {
	endpoints, err := svc.ListAPIEndpoints(ctx)
	return listAPIEndpointsResponse{
		APIEndpoints: endpoints,
		Err:          err,
	}, nil
}

func (svc *Service) ListAPIEndpoints(ctx context.Context) ([]fleet.APIEndpoint, error) {
	if err := svc.authz.Authorize(ctx, &fleet.APIEndpoint{}, fleet.ActionRead); err != nil {
		return nil, err
	}
	return apiendpoints.GetAPIEndpoints(), nil
}
