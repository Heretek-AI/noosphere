package service

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/Heretek-AI/noosphere/server/authz"
	"github.com/Heretek-AI/noosphere/server/contexts/ctxerr"
	hostctx "github.com/Heretek-AI/noosphere/server/contexts/host"
	"github.com/Heretek-AI/noosphere/server/fleet"
)

//////////////////////////////////////////////////////////////////////////////
// List self-service categories
//////////////////////////////////////////////////////////////////////////////

type getSelfServiceCategoriesRequest struct {
	TeamID *uint `query:"fleet_id,optional"`
}

type getSelfServiceCategoriesResponse struct {
	SelfServiceCategories []fleet.SoftwareCategory `json:"self_service_categories"`
	Err                   error                    `json:"error,omitempty"`
}

func (r getSelfServiceCategoriesResponse) Error() error { return r.Err }

func getSelfServiceCategoriesEndpoint(ctx context.Context, request any, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*getSelfServiceCategoriesRequest)
	categories, err := svc.ListSoftwareCategories(ctx, req.TeamID)
	if err != nil {
		return getSelfServiceCategoriesResponse{Err: err}, nil
	}
	return getSelfServiceCategoriesResponse{SelfServiceCategories: categories}, nil
}

func (svc *Service) softwareCategoryTeam(ctx context.Context, teamID *uint) error {
	if teamID == nil {
		return ctxerr.Wrap(ctx, fleet.NewInvalidArgumentError("fleet_id", "fleet_id is required"))
	}
	if *teamID == 0 {
		return nil
	}
	exists, err := svc.ds.TeamExists(ctx, *teamID)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "checking if fleet exists")
	}
	if !exists {
		return ctxerr.Wrap(ctx, fleet.NewInvalidArgumentError("fleet_id", fmt.Sprintf("fleet %d does not exist", *teamID)).WithStatus(http.StatusNotFound))
	}
	return nil
}

func (svc *Service) categoryTeamName(ctx context.Context, teamID uint) (*string, error) {
	if teamID == 0 {
		return nil, nil
	}
	tm, err := svc.ds.TeamLite(ctx, teamID)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "get fleet for self-service category activity")
	}
	return &tm.Name, nil
}

func (svc *Service) ListSoftwareCategories(ctx context.Context, teamID *uint) ([]fleet.SoftwareCategory, error) {
	if teamID == nil {
		svc.authz.SkipAuthorization(ctx) // so that the proper HTTP status code is returned
		return nil, ctxerr.Wrap(ctx, fleet.NewInvalidArgumentError("fleet_id", "fleet_id is required"))
	}
	if err := svc.authz.Authorize(ctx, &fleet.SoftwareCategory{TeamID: *teamID}, fleet.ActionRead); err != nil {
		return nil, err
	}
	if err := svc.softwareCategoryTeam(ctx, teamID); err != nil {
		return nil, err
	}
	categories, err := svc.ds.ListSoftwareCategories(ctx, *teamID)
	if err != nil {
		return nil, err
	}
	if categories == nil {
		categories = []fleet.SoftwareCategory{}
	}
	return categories, nil
}

//////////////////////////////////////////////////////////////////////////////
// List self-service categories for a device (token-authenticated)
//////////////////////////////////////////////////////////////////////////////

type getDeviceSelfServiceCategoriesRequest struct {
	Token string `url:"token"`
}

func (r *getDeviceSelfServiceCategoriesRequest) deviceAuthToken() string {
	return r.Token
}

type getDeviceSelfServiceCategoriesResponse struct {
	SelfServiceCategories []fleet.SoftwareCategory `json:"self_service_categories"`
	Err                   error                    `json:"error,omitempty"`
}

func (r getDeviceSelfServiceCategoriesResponse) Error() error { return r.Err }

func getDeviceSelfServiceCategoriesEndpoint(ctx context.Context, request any, svc fleet.Service) (fleet.Errorer, error) {
	host, ok := hostctx.FromContext(ctx)
	if !ok {
		err := ctxerr.Wrap(ctx, fleet.NewAuthRequiredError("internal error: missing host from request context"))
		return getDeviceSelfServiceCategoriesResponse{Err: err}, nil
	}

	categories, err := svc.ListSelfServiceSoftwareCategoriesForHost(ctx, host)
	if err != nil {
		return getDeviceSelfServiceCategoriesResponse{Err: err}, nil
	}
	return getDeviceSelfServiceCategoriesResponse{SelfServiceCategories: categories}, nil
}

func (svc *Service) ListSelfServiceSoftwareCategoriesForHost(ctx context.Context, host *fleet.Host) ([]fleet.SoftwareCategory, error) {
	svc.authz.SkipAuthorization(ctx)
	var teamID uint
	if host.TeamID != nil {
		teamID = *host.TeamID
	}
	categories, err := svc.ds.ListSoftwareCategories(ctx, teamID)
	if err != nil {
		return nil, err
	}
	if categories == nil {
		categories = []fleet.SoftwareCategory{}
	}
	return categories, nil
}

//////////////////////////////////////////////////////////////////////////////
// Add self-service category
//////////////////////////////////////////////////////////////////////////////

type addSelfServiceCategoriesRequest struct {
	TeamID *uint  `json:"fleet_id"`
	Name   string `json:"name"`
}

type addSelfServiceCategoriesResponse struct {
	SelfServiceCategory *fleet.SoftwareCategory `json:"self_service_category"`
	Err                 error                   `json:"error,omitempty"`
}

func (r addSelfServiceCategoriesResponse) Error() error { return r.Err }

func addSelfServiceCategoriesEndpoint(ctx context.Context, request any, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*addSelfServiceCategoriesRequest)
	category, err := svc.NewSoftwareCategory(ctx, req.TeamID, req.Name)
	if err != nil {
		return addSelfServiceCategoriesResponse{Err: err}, nil
	}
	return addSelfServiceCategoriesResponse{SelfServiceCategory: category}, nil
}

func (svc *Service) NewSoftwareCategory(ctx context.Context, teamID *uint, name string) (*fleet.SoftwareCategory, error) {
	if teamID == nil {
		svc.authz.SkipAuthorization(ctx) // so that the proper HTTP status code is returned
		return nil, ctxerr.Wrap(ctx, fleet.NewInvalidArgumentError("fleet_id", "fleet_id is required"))
	}
	if err := svc.authz.Authorize(ctx, &fleet.SoftwareCategory{TeamID: *teamID}, fleet.ActionWrite); err != nil {
		return nil, err
	}
	if err := svc.softwareCategoryTeam(ctx, teamID); err != nil {
		return nil, err
	}
	name = strings.TrimSpace(name)
	if err := (fleet.SoftwareCategory{Name: name}).Validate(); err != nil {
		return nil, ctxerr.Wrap(ctx, err)
	}
	category, err := svc.ds.NewSoftwareCategory(ctx, *teamID, name)
	if err != nil {
		return nil, err
	}
	teamName, err := svc.categoryTeamName(ctx, *teamID)
	if err != nil {
		return nil, err
	}
	if err := svc.NewActivity(ctx, authz.UserFromContext(ctx), fleet.ActivityTypeAddedSelfServiceCategory{
		SelfServiceCategoryName: category.Name,
		TeamID:                  teamID,
		TeamName:                teamName,
	}); err != nil {
		return nil, ctxerr.Wrap(ctx, err, "create activity for added self-service category")
	}
	return category, nil
}

//////////////////////////////////////////////////////////////////////////////
// Update self-service category
//////////////////////////////////////////////////////////////////////////////

type patchSelfServiceCategoriesRequest struct {
	ID   uint   `url:"id"`
	Name string `json:"name"`
}

type patchSelfServiceCategoriesResponse struct {
	SelfServiceCategory *fleet.SoftwareCategory `json:"self_service_category"`
	Err                 error                   `json:"error,omitempty"`
}

func (r patchSelfServiceCategoriesResponse) Error() error { return r.Err }

func patchSelfServiceCategoriesEndpoint(ctx context.Context, request any, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*patchSelfServiceCategoriesRequest)
	category, err := svc.UpdateSoftwareCategory(ctx, req.ID, req.Name)
	if err != nil {
		return patchSelfServiceCategoriesResponse{Err: err}, nil
	}
	return patchSelfServiceCategoriesResponse{SelfServiceCategory: category}, nil
}

func (svc *Service) UpdateSoftwareCategory(ctx context.Context, id uint, name string) (*fleet.SoftwareCategory, error) {
	current, err := svc.ds.SoftwareCategory(ctx, id)
	if err != nil {
		svc.authz.SkipAuthorization(ctx) // so that the proper HTTP status code is returned
		return nil, err
	}
	if err := svc.authz.Authorize(ctx, current, fleet.ActionWrite); err != nil {
		return nil, err
	}
	name = strings.TrimSpace(name)
	if err := (fleet.SoftwareCategory{Name: name}).Validate(); err != nil {
		return nil, ctxerr.Wrap(ctx, err)
	}
	if fleet.SoftwareCategoryNamesEqual(current.Name, name) {
		return current, nil
	}
	updated, err := svc.ds.UpdateSoftwareCategory(ctx, id, name)
	if err != nil {
		return nil, err
	}
	teamID := updated.TeamID
	teamName, err := svc.categoryTeamName(ctx, teamID)
	if err != nil {
		return nil, err
	}
	if err := svc.NewActivity(ctx, authz.UserFromContext(ctx), fleet.ActivityTypeEditedSelfServiceCategory{
		SelfServiceCategoryName: updated.Name,
		TeamID:                  &teamID,
		TeamName:                teamName,
	}); err != nil {
		return nil, ctxerr.Wrap(ctx, err, "create activity for edited self-service category")
	}
	return updated, nil
}

//////////////////////////////////////////////////////////////////////////////
// Delete self-service category
//////////////////////////////////////////////////////////////////////////////

type deleteSelfServiceCategoriesRequest struct {
	ID uint `url:"id"`
}

type deleteSelfServiceCategoriesResponse struct {
	Err error `json:"error,omitempty"`
}

func (r deleteSelfServiceCategoriesResponse) Error() error { return r.Err }
func (r deleteSelfServiceCategoriesResponse) Status() int  { return http.StatusNoContent }

func deleteSelfServiceCategoriesEndpoint(ctx context.Context, request any, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*deleteSelfServiceCategoriesRequest)
	if err := svc.DeleteSoftwareCategory(ctx, req.ID); err != nil {
		return deleteSelfServiceCategoriesResponse{Err: err}, nil
	}
	return deleteSelfServiceCategoriesResponse{}, nil
}

func (svc *Service) DeleteSoftwareCategory(ctx context.Context, id uint) error {
	current, err := svc.ds.SoftwareCategory(ctx, id)
	if err != nil {
		svc.authz.SkipAuthorization(ctx) // so that the proper HTTP status code is returned
		return err
	}
	if err := svc.authz.Authorize(ctx, current, fleet.ActionWrite); err != nil {
		return err
	}
	if err := svc.ds.DeleteSoftwareCategory(ctx, id); err != nil {
		return err
	}
	teamID := current.TeamID
	teamName, err := svc.categoryTeamName(ctx, teamID)
	if err != nil {
		return err
	}
	if err := svc.NewActivity(ctx, authz.UserFromContext(ctx), fleet.ActivityTypeDeletedSelfServiceCategory{
		SelfServiceCategoryName: current.Name,
		TeamID:                  &teamID,
		TeamName:                teamName,
	}); err != nil {
		return ctxerr.Wrap(ctx, err, "create activity for deleted self-service category")
	}
	return nil
}
