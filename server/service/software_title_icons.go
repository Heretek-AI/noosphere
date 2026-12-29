package service

import (
	"context"
	"errors"
	"fmt"
	"image"
	_ "image/png"
	"io"
	"math"
	"mime/multipart"
	"net/http"
	"strconv"

	"github.com/Heretek-AI/noosphere/pkg/file"
	"github.com/Heretek-AI/noosphere/server/authz"
	"github.com/Heretek-AI/noosphere/server/contexts/ctxerr"
	"github.com/Heretek-AI/noosphere/server/fleet"
	platform_http "github.com/Heretek-AI/noosphere/server/platform/http"
)

type getSoftwareTitleIconsRequest struct {
	TitleID uint  `url:"title_id"`
	TeamID  *uint `query:"fleet_id"`
}
type getSoftwareTitleIconsResponse struct {
	Err         error  `json:"error,omitempty"`
	ImageData   []byte `json:"-"`
	ContentType string `json:"-"`
	Filename    string `json:"-"`
	Size        int64  `json:"-"`
}

func (r getSoftwareTitleIconsResponse) Error() error { return r.Err }

type getSoftwareTitleIconsRedirectResponse struct {
	Err         error  `json:"error,omitempty"`
	RedirectURL string `json:"-"`
}

func (r getSoftwareTitleIconsRedirectResponse) Error() error { return r.Err }

func (r getSoftwareTitleIconsRedirectResponse) HijackRender(ctx context.Context, w http.ResponseWriter) {
	if r.Err != nil {
		return
	}

	w.Header().Set("Location", r.RedirectURL)
	w.WriteHeader(http.StatusFound)
}

func (r getSoftwareTitleIconsResponse) HijackRender(ctx context.Context, w http.ResponseWriter) {
	if r.Err != nil {
		return
	}

	w.Header().Set("Content-Type", r.ContentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`inline; filename="%s"`, r.Filename))
	w.Header().Set("Content-Length", fmt.Sprintf("%d", r.Size))

	_, _ = w.Write(r.ImageData)
}

func getSoftwareTitleIconsEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*getSoftwareTitleIconsRequest)

	if req.TeamID == nil {
		return getSoftwareTitleIconsResponse{Err: &fleet.BadRequestError{Message: "fleet_id is required"}}, nil
	}
	if req.TitleID == 0 {
		return getSoftwareTitleIconsResponse{Err: &fleet.BadRequestError{Message: "invalid title_id"}}, nil
	}

	iconData, size, filename, err := svc.GetSoftwareTitleIcon(ctx, *req.TeamID, req.TitleID)
	if err != nil {
		var vppErr *fleet.VPPIconAvailable
		if errors.As(err, &vppErr) {
			// 302 redirect to vpp app IconURL
			return getSoftwareTitleIconsRedirectResponse{RedirectURL: vppErr.IconURL}, nil
		}
		return getSoftwareTitleIconsResponse{Err: err}, nil
	}

	return getSoftwareTitleIconsResponse{
		ImageData:   iconData,
		ContentType: "image/png", // only type of icon we currently allow
		Filename:    filename,
		Size:        size,
	}, nil
}

func (svc *Service) GetSoftwareTitleIcon(ctx context.Context, teamID uint, titleID uint) ([]byte, int64, string, error) {
	if err := svc.authz.Authorize(ctx, &fleet.SoftwareTitleIcon{
		TeamID:          teamID,
		SoftwareTitleID: titleID,
	}, fleet.ActionRead); err != nil {
		return nil, 0, "", err
	}
	return svc.getSoftwareTitleIcon(ctx, teamID, titleID)
}

func (svc *Service) getSoftwareTitleIcon(ctx context.Context, teamID uint, titleID uint) ([]byte, int64, string, error) {
	icon, err := svc.ds.GetSoftwareTitleIcon(ctx, teamID, titleID)
	if err == nil {
		if svc.softwareTitleIconStore == nil {
			return nil, 0, "", ctxerr.New(ctx, "software title icon store is not configured")
		}
		rc, size, err := svc.softwareTitleIconStore.Get(ctx, icon.StorageID)
		if err != nil {
			return nil, 0, "", ctxerr.Wrap(ctx, err, "get software title icon bytes")
		}
		defer rc.Close()
		data, err := io.ReadAll(rc)
		if err != nil {
			return nil, 0, "", ctxerr.Wrap(ctx, err, "read software title icon bytes")
		}
		return data, size, icon.Filename, nil
	}
	if !fleet.IsNotFound(err) {
		return nil, 0, "", ctxerr.Wrap(ctx, err, "get software title icon")
	}
	vppApp, vppErr := svc.ds.GetVPPAppMetadataByTeamAndTitleID(ctx, &teamID, titleID)
	if vppErr == nil && vppApp != nil && vppApp.IconURL != nil && *vppApp.IconURL != "" {
		return nil, 0, "", &fleet.VPPIconAvailable{IconURL: *vppApp.IconURL}
	}
	if vppErr != nil && !fleet.IsNotFound(vppErr) {
		return nil, 0, "", ctxerr.Wrap(ctx, vppErr, "get VPP app metadata for icon fallback")
	}
	return nil, 0, "", err
}

type putSoftwareTitleIconRequest struct {
	TitleID    uint  `url:"title_id"`
	TeamID     *uint `query:"fleet_id"`
	File       *multipart.FileHeader
	HashSHA256 *string
	Filename   *string
}

type putSoftwareTitleIconResponse struct {
	Err     error  `json:"error,omitempty"`
	IconUrl string `json:"icon_url,omitempty"`
}

func (r putSoftwareTitleIconResponse) Error() error {
	return r.Err
}

func (putSoftwareTitleIconRequest) DecodeRequest(ctx context.Context, r *http.Request) (interface{}, error) {
	titleID, ok := platform_http.PathVar(r, "title_id")
	if !ok {
		return nil, &fleet.BadRequestError{Message: "title_id is required"}
	}
	titleIDUint64, err := strconv.ParseUint(titleID, 10, 64)
	if err != nil {
		return nil, &fleet.BadRequestError{Message: "invalid title_id"}
	}
	if titleIDUint64 > math.MaxUint {
		return nil, &fleet.BadRequestError{Message: "title_id value too large"}
	}
	teamID := r.URL.Query().Get("fleet_id")
	if teamID == "" {
		return nil, &fleet.BadRequestError{Message: "fleet_id is required"}
	}
	teamIDUint64, err := strconv.ParseUint(teamID, 10, 64)
	if err != nil {
		return nil, &fleet.BadRequestError{Message: "invalid fleet_id"}
	}
	if teamIDUint64 > math.MaxUint {
		return nil, &fleet.BadRequestError{Message: "fleet_id value too large"}
	}
	teamIDUint := uint(teamIDUint64)

	decoded := putSoftwareTitleIconRequest{
		TitleID: uint(titleIDUint64),
		TeamID:  &teamIDUint,
	}

	err = r.ParseMultipartForm(platform_http.MaxMultipartFormSize)
	if err != nil {
		return nil, &fleet.BadRequestError{
			Message:     "failed to parse multipart form",
			InternalErr: err,
		}
	}

	if values := r.MultipartForm.Value["hash_sha256"]; len(values) > 0 {
		decoded.HashSHA256 = &values[0]
	}
	if values := r.MultipartForm.Value["filename"]; len(values) > 0 {
		decoded.Filename = &values[0]
	}
	if len(r.MultipartForm.File["icon"]) > 0 {
		decoded.File = r.MultipartForm.File["icon"][0]
	}

	if decoded.File == nil && (decoded.HashSHA256 == nil || decoded.Filename == nil) {
		return nil, &fleet.BadRequestError{
			Message: "either icon multipart field or hashSHA256 and filename are required",
		}
	}
	if decoded.File != nil && (decoded.HashSHA256 != nil || decoded.Filename != nil) {
		return nil, &fleet.BadRequestError{
			Message: "cannot specify both icon file and hashSHA256/filename",
		}
	}

	// Validate the file if one is provided
	if decoded.File != nil {
		file, err := decoded.File.Open()
		if err != nil {
			return nil, &fleet.BadRequestError{Message: "failed to open file"}
		}
		defer file.Close()

		if err := ValidateIcon(file); err != nil {
			return nil, err
		}
	}

	return &decoded, nil
}

func putSoftwareTitleIconEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*putSoftwareTitleIconRequest)

	payload := &fleet.UploadSoftwareTitleIconPayload{
		TitleID: req.TitleID,
		TeamID:  *req.TeamID,
	}

	if req.File != nil {
		file, err := req.File.Open()
		if err != nil {
			return putSoftwareTitleIconResponse{Err: err}, nil
		}
		defer file.Close()

		tfr, err := fleet.NewTempFileReader(file, nil)
		if err != nil {
			return putSoftwareTitleIconResponse{Err: err}, nil
		}
		defer tfr.Close()
		payload.IconFile = tfr
		payload.Filename = req.File.Filename
	}

	if req.HashSHA256 != nil && req.Filename != nil {
		payload.StorageID = *req.HashSHA256
		payload.Filename = *req.Filename
	}

	softwareTitleIcon, err := svc.UploadSoftwareTitleIcon(ctx, payload)
	if err != nil {
		return putSoftwareTitleIconResponse{Err: err}, nil
	}

	return putSoftwareTitleIconResponse{
		IconUrl: softwareTitleIcon.IconUrl(),
	}, nil
}

func (svc *Service) UploadSoftwareTitleIcon(ctx context.Context, payload *fleet.UploadSoftwareTitleIconPayload) (fleet.SoftwareTitleIcon, error) {
	if payload == nil {
		return fleet.SoftwareTitleIcon{}, &fleet.BadRequestError{Message: "software title icon payload is required"}
	}
	if err := svc.authz.Authorize(ctx, &fleet.SoftwareTitleIcon{
		TeamID:          payload.TeamID,
		SoftwareTitleID: payload.TitleID,
	}, fleet.ActionWrite); err != nil {
		return fleet.SoftwareTitleIcon{}, err
	}
	if svc.softwareTitleIconStore == nil {
		return fleet.SoftwareTitleIcon{}, ctxerr.New(ctx, "software title icon store is not configured")
	}

	// The title must correspond to an installed software package, App Store app,
	// or in-house app before a custom icon can be attached.
	titleFound := false
	if _, err := svc.ds.GetSoftwareInstallerMetadataByTeamAndTitleID(ctx, &payload.TeamID, payload.TitleID, false); err == nil {
		titleFound = true
	} else if !fleet.IsNotFound(err) {
		return fleet.SoftwareTitleIcon{}, ctxerr.Wrap(ctx, err, "get software installer metadata for icon upload")
	}
	if !titleFound {
		if _, err := svc.ds.GetVPPAppMetadataByTeamAndTitleID(ctx, &payload.TeamID, payload.TitleID); err == nil {
			titleFound = true
		} else if !fleet.IsNotFound(err) {
			return fleet.SoftwareTitleIcon{}, ctxerr.Wrap(ctx, err, "get VPP app metadata for icon upload")
		}
	}
	if !titleFound {
		if _, err := svc.ds.GetInHouseAppMetadataByTeamAndTitleID(ctx, &payload.TeamID, payload.TitleID); err == nil {
			titleFound = true
		} else if !fleet.IsNotFound(err) {
			return fleet.SoftwareTitleIcon{}, ctxerr.Wrap(ctx, err, "get in-house app metadata for icon upload")
		}
	}
	if !titleFound {
		return fleet.SoftwareTitleIcon{}, &fleet.BadRequestError{
			Message: "Software title has no software installer, VPP app, or in-house app",
		}
	}

	if payload.IconFile != nil {
		if err := ValidateIcon(payload.IconFile); err != nil {
			return fleet.SoftwareTitleIcon{}, err
		}
		sha, err := file.SHA256FromTempFileReader(payload.IconFile)
		if err != nil {
			return fleet.SoftwareTitleIcon{}, ctxerr.Wrap(ctx, err, "hash software title icon")
		}
		payload.StorageID = sha
	} else {
		if payload.StorageID == "" || payload.Filename == "" {
			return fleet.SoftwareTitleIcon{}, &fleet.BadRequestError{
				Message: "either icon multipart field or hashSHA256 and filename are required",
			}
		}
		exists, err := svc.softwareTitleIconStore.Exists(ctx, payload.StorageID)
		if err != nil {
			return fleet.SoftwareTitleIcon{}, ctxerr.Wrap(ctx, err, "check software title icon exists")
		}
		if !exists {
			return fleet.SoftwareTitleIcon{}, &fleet.BadRequestError{Message: "software title icon does not exist"}
		}
		teamIDs, err := svc.ds.GetTeamIdsForIconStorageId(ctx, payload.StorageID)
		if err != nil {
			return fleet.SoftwareTitleIcon{}, ctxerr.Wrap(ctx, err, "check software title icon team access")
		}
		allowed := len(teamIDs) == 0
		for _, id := range teamIDs {
			if id == payload.TeamID {
				allowed = true
				break
			}
		}
		if !allowed {
			return fleet.SoftwareTitleIcon{}, &fleet.BadRequestError{Message: "software title icon is not available to this fleet"}
		}
	}

	existing, err := svc.ds.GetSoftwareTitleIcon(ctx, payload.TeamID, payload.TitleID)
	if err != nil && !fleet.IsNotFound(err) {
		return fleet.SoftwareTitleIcon{}, ctxerr.Wrap(ctx, err, "get existing software title icon")
	}
	if err == nil && existing != nil && existing.StorageID == payload.StorageID && existing.Filename == payload.Filename {
		return *existing, nil
	}

	if payload.IconFile != nil {
		if err := svc.softwareTitleIconStore.Put(ctx, payload.StorageID, payload.IconFile); err != nil {
			return fleet.SoftwareTitleIcon{}, ctxerr.Wrap(ctx, err, "store software title icon")
		}
	}

	icon, err := svc.ds.CreateOrUpdateSoftwareTitleIcon(ctx, payload)
	if err != nil {
		return fleet.SoftwareTitleIcon{}, ctxerr.Wrap(ctx, err, "create or update software title icon")
	}
	details, err := svc.ds.ActivityDetailsForSoftwareTitleIcon(ctx, payload.TeamID, payload.TitleID)
	if err != nil {
		return fleet.SoftwareTitleIcon{}, ctxerr.Wrap(ctx, err, "get software title icon activity details")
	}
	iconURL := icon.IconUrl()
	activity, err := svc.newSoftwareTitleIconUploadActivity(ctx, details, iconURL)
	if err != nil {
		return fleet.SoftwareTitleIcon{}, err
	}
	if err := svc.NewActivity(ctx, authz.UserFromContext(ctx), activity); err != nil {
		return fleet.SoftwareTitleIcon{}, ctxerr.Wrap(ctx, err, "create activity for software title icon upload")
	}
	return *icon, nil
}

func (svc *Service) newSoftwareTitleIconUploadActivity(ctx context.Context, details fleet.DetailsForSoftwareIconActivity, iconURL string) (fleet.ActivityDetails, error) {
	activityTeamID := details.TeamID
	if details.AdamID != nil {
		var vppToken *fleet.ActivityVPPToken
		if details.VPPTokenID != nil {
			tok, err := svc.ds.GetVPPToken(ctx, *details.VPPTokenID)
			if err != nil {
				return nil, ctxerr.Wrap(ctx, err, "get VPP token for software title icon activity")
			}
			vppToken = &fleet.ActivityVPPToken{
				ID:          tok.ID,
				Location:    tok.Location,
				CountryCode: tok.CountryCode,
			}
		}
		versionName := details.VersionName
		if versionName == "" {
			versionName = fleet.DefaultAppStoreAppVersionName
		}
		var platform fleet.InstallableDevicePlatform
		if details.Platform != nil {
			platform = *details.Platform
		}
		return fleet.ActivityEditedAppStoreApp{
			VPPToken:            vppToken,
			SoftwareTitle:       details.SoftwareTitle,
			SoftwareTitleID:     details.SoftwareTitleID,
			AppStoreID:          *details.AdamID,
			TeamName:            details.TeamName,
			TeamID:              &activityTeamID,
			Platform:            platform,
			SelfService:         details.SelfService,
			SoftwareIconURL:     &iconURL,
			LabelsIncludeAny:    details.LabelsIncludeAny,
			LabelsExcludeAny:    details.LabelsExcludeAny,
			LabelsIncludeAll:    details.LabelsIncludeAll,
			SoftwareDisplayName: details.SoftwareDisplayName,
			VersionName:         versionName,
		}, nil
	}
	return fleet.ActivityTypeEditedSoftware{
		SoftwareTitle:       details.SoftwareTitle,
		SoftwarePackage:     details.Filename,
		TeamName:            details.TeamName,
		TeamID:              &activityTeamID,
		SelfService:         details.SelfService,
		SoftwareIconURL:     &iconURL,
		LabelsIncludeAny:    details.LabelsIncludeAny,
		LabelsExcludeAny:    details.LabelsExcludeAny,
		LabelsIncludeAll:    details.LabelsIncludeAll,
		SoftwareTitleID:     details.SoftwareTitleID,
		SoftwareDisplayName: details.SoftwareDisplayName,
	}, nil
}

func ValidateIcon(file io.ReadSeeker) error {
	// Check file size first
	fileSize, err := file.Seek(0, io.SeekEnd) // Seek to end to get size
	if err != nil {
		return &fleet.BadRequestError{Message: "failed to read file size"}
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil { // Reset to beginning
		return &fleet.BadRequestError{Message: "failed to rewind file"}
	}

	maxSize := int64(100 * 1024) // 100KB
	if fileSize > maxSize {
		return &fleet.BadRequestError{Message: "icon must be less than 100KB"}
	}

	config, format, err := image.DecodeConfig(file)
	if err != nil || format != "png" {
		return &fleet.BadRequestError{Message: "icon must be a PNG image"}
	}

	maxWidth, maxHeight := 1024, 1024
	minWidth, minHeight := 120, 120

	if config.Width > maxWidth || config.Height > maxHeight {
		return &fleet.BadRequestError{Message: fmt.Sprintf("icon must be no larger than %dx%d pixels", maxWidth, maxHeight)}
	}
	if config.Width < minWidth || config.Height < minHeight {
		return &fleet.BadRequestError{Message: fmt.Sprintf("icon must be at least %dx%d pixels", minWidth, minHeight)}
	}
	if config.Width != config.Height {
		return &fleet.BadRequestError{Message: fmt.Sprintf("icon must be a square image (detected %dx%d pixels)", config.Width, config.Height)}
	}

	if _, err := file.Seek(0, 0); err != nil {
		return &fleet.BadRequestError{Message: "failed to rewind file"}
	}

	return nil
}

type deleteSoftwareTitleIconRequest struct {
	TitleID uint  `url:"title_id"`
	TeamID  *uint `query:"fleet_id"`
}

type deleteSoftwareTitleIconResponse struct {
	Err error `json:"error,omitempty"`
}

func (r deleteSoftwareTitleIconResponse) Error() error {
	return r.Err
}

func deleteSoftwareTitleIconEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*deleteSoftwareTitleIconRequest)

	if req.TeamID == nil {
		return getSoftwareTitleIconsResponse{Err: &fleet.BadRequestError{Message: "fleet_id is required"}}, nil
	}
	if req.TitleID == 0 {
		return getSoftwareTitleIconsResponse{Err: &fleet.BadRequestError{Message: "invalid title_id"}}, nil
	}

	err := svc.DeleteSoftwareTitleIcon(ctx, *req.TeamID, req.TitleID)
	if err != nil {
		return deleteSoftwareTitleIconResponse{Err: err}, nil
	}

	return deleteSoftwareTitleIconResponse{}, nil
}

func (svc *Service) DeleteSoftwareTitleIcon(ctx context.Context, teamID uint, titleID uint) error {
	if err := svc.authz.Authorize(ctx, &fleet.SoftwareTitleIcon{
		TeamID:          teamID,
		SoftwareTitleID: titleID,
	}, fleet.ActionWrite); err != nil {
		return err
	}

	details, err := svc.ds.ActivityDetailsForSoftwareTitleIcon(ctx, teamID, titleID)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "get software title icon activity details")
	}
	if err := svc.ds.DeleteSoftwareTitleIcon(ctx, teamID, titleID); err != nil {
		if fleet.IsNotFound(err) {
			return nil
		}
		return ctxerr.Wrap(ctx, err, "delete software title icon")
	}

	activityTeamID := details.TeamID
	var activity fleet.ActivityDetails
	if details.AdamID != nil {
		var vppToken *fleet.ActivityVPPToken
		if details.VPPTokenID != nil {
			tok, err := svc.ds.GetVPPToken(ctx, *details.VPPTokenID)
			if err != nil {
				return ctxerr.Wrap(ctx, err, "get VPP token for software title icon activity")
			}
			vppToken = &fleet.ActivityVPPToken{
				ID:          tok.ID,
				Location:    tok.Location,
				CountryCode: tok.CountryCode,
			}
		}
		versionName := details.VersionName
		if versionName == "" {
			versionName = fleet.DefaultAppStoreAppVersionName
		}
		var platform fleet.InstallableDevicePlatform
		if details.Platform != nil {
			platform = *details.Platform
		}
		activity = fleet.ActivityEditedAppStoreApp{
			VPPToken:            vppToken,
			SoftwareTitle:       details.SoftwareTitle,
			SoftwareTitleID:     details.SoftwareTitleID,
			AppStoreID:          *details.AdamID,
			TeamName:            details.TeamName,
			TeamID:              &activityTeamID,
			Platform:            platform,
			SelfService:         details.SelfService,
			SoftwareIconURL:     details.VPPIconUrl,
			LabelsIncludeAny:    details.LabelsIncludeAny,
			LabelsExcludeAny:    details.LabelsExcludeAny,
			LabelsIncludeAll:    details.LabelsIncludeAll,
			SoftwareDisplayName: details.SoftwareDisplayName,
			VersionName:         versionName,
		}
	} else {
		emptyIconURL := ""
		activity = fleet.ActivityTypeEditedSoftware{
			SoftwareTitle:       details.SoftwareTitle,
			SoftwarePackage:     details.Filename,
			TeamName:            details.TeamName,
			TeamID:              &activityTeamID,
			SelfService:         details.SelfService,
			SoftwareIconURL:     &emptyIconURL,
			LabelsIncludeAny:    details.LabelsIncludeAny,
			LabelsExcludeAny:    details.LabelsExcludeAny,
			LabelsIncludeAll:    details.LabelsIncludeAll,
			SoftwareTitleID:     details.SoftwareTitleID,
			SoftwareDisplayName: details.SoftwareDisplayName,
		}
	}

	if err := svc.NewActivity(ctx, authz.UserFromContext(ctx), activity); err != nil {
		return ctxerr.Wrap(ctx, err, "create activity for software title icon deletion")
	}
	return nil
}
