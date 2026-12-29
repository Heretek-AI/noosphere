package service

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/Heretek-AI/noosphere/server/contexts/ctxerr"
	"github.com/Heretek-AI/noosphere/server/contexts/installersize"
	"github.com/Heretek-AI/noosphere/server/fleet"
	"github.com/google/uuid"
)

type createStagedUploadRequest struct {
	Target  fleet.StagedUploadTarget `json:"target"`
	FleetID uint                     `json:"fleet_id"`
	Size    int64                    `json:"size"`
}

type createStagedUploadResponse struct {
	*fleet.StagedUpload
	Err error `json:"error,omitempty"`
}

func (r createStagedUploadResponse) Error() error { return r.Err }

func createStagedUploadEndpoint(ctx context.Context, request any, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*createStagedUploadRequest)
	upload, err := svc.CreateStagedUpload(ctx, req.Target, req.FleetID, req.Size)
	if err != nil {
		return createStagedUploadResponse{Err: err}, nil
	}
	return createStagedUploadResponse{StagedUpload: upload}, nil
}

func (svc *Service) CreateStagedUpload(ctx context.Context, target fleet.StagedUploadTarget, teamID uint, size int64) (*fleet.StagedUpload, error) {
	var teamIDPtr *uint
	if teamID != 0 {
		teamIDPtr = &teamID
	}
	switch target {
	case fleet.StagedUploadTargetSoftwarePackage:
		if err := svc.authz.Authorize(ctx, &fleet.SoftwareInstaller{TeamID: teamIDPtr}, fleet.ActionWrite); err != nil {
			return nil, err
		}
	case fleet.StagedUploadTargetBootstrapPackage:
		if err := svc.authz.Authorize(ctx, &fleet.AppleMDM{}, fleet.ActionWrite); err != nil {
			return nil, err
		}
	default:
		return nil, fleet.NewInvalidArgumentError("target", "Unsupported upload target").WithStatus(http.StatusBadRequest)
	}
	if err := svc.ensureTeamExists(ctx, teamIDPtr); err != nil {
		return nil, err
	}
	if size <= 0 {
		return nil, fleet.NewInvalidArgumentError("size", "size is required").WithStatus(http.StatusBadRequest)
	}
	if max := svc.MaxInstallerSizeBytes(); size > max {
		return nil, fleet.NewInvalidArgumentError("size", fmt.Sprintf("The maximum file size is %s.", installersize.Human(max))).WithStatus(http.StatusBadRequest)
	}
	if svc.stagedUploadStore == nil || !svc.config.StagedUploadAvailable() {
		return nil, fleet.NewInvalidArgumentError("staged_upload", "Staged uploads are not available.").WithStatus(http.StatusBadRequest)
	}
	uploadID := uuid.NewString()
	url, err := svc.stagedUploadStore.PresignPut(ctx, uploadID, size, fleet.StagedUploadURLExpiry)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "presign staged upload")
	}
	return &fleet.StagedUpload{
		UploadID:  uploadID,
		URL:       url,
		ExpiresAt: time.Now().Add(fleet.StagedUploadURLExpiry),
	}, nil
}
