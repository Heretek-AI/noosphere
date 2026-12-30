package service

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Heretek-AI/noosphere/pkg/file"
	authzctx "github.com/Heretek-AI/noosphere/server/contexts/authz"
	"github.com/Heretek-AI/noosphere/server/contexts/ctxerr"
	hostctx "github.com/Heretek-AI/noosphere/server/contexts/host"
	"github.com/Heretek-AI/noosphere/server/contexts/installersize"
	"github.com/Heretek-AI/noosphere/server/contexts/logging"
	"github.com/Heretek-AI/noosphere/server/fleet"
	apple_mdm "github.com/Heretek-AI/noosphere/server/mdm/apple"
	"github.com/Heretek-AI/noosphere/server/mdm/apple/apple_apps"
	"github.com/Heretek-AI/noosphere/server/mdm/apple/appmanifest"
	"github.com/Heretek-AI/noosphere/server/mdm/apple/vpp"
	"github.com/Heretek-AI/noosphere/server/mdm/nanomdm/mdm"
	"github.com/Heretek-AI/noosphere/server/platform/endpointer"
	platform_logging "github.com/Heretek-AI/noosphere/server/platform/logging"

	"github.com/Heretek-AI/noosphere/server/ptr"
	"github.com/google/uuid"
	"google.golang.org/api/androidmanagement/v1"
)

type uploadSoftwareInstallerRequest struct {
	File              *multipart.FileHeader
	StagedUploadID    string
	Filename          string
	TeamID            *uint
	TitleID           *uint
	InstallScript     string
	PreInstallQuery   string
	PostInstallScript string
	SelfService       bool
	UninstallScript   string
	LabelsIncludeAny  []string
	LabelsExcludeAny  []string
	LabelsIncludeAll  []string
	AutomaticInstall  bool
	// Configuration is the in-house app's managed app configuration as raw XML bytes (iOS / iPadOS only).
	Configuration []byte
}

type updateSoftwareInstallerRequest struct {
	TitleID uint `url:"id"`
	// PackageID is the package id from the per-item URL; nil on the deprecated route.
	PackageID *uint
	// InstallerID selects which package to edit on the deprecated route; required when the title has multiple.
	InstallerID       *uint
	File              *multipart.FileHeader
	StagedUploadID    string
	Filename          string
	TeamID            *uint
	InstallScript     *string
	PreInstallQuery   *string
	PostInstallScript *string
	UninstallScript   *string
	SelfService       *bool
	LabelsIncludeAny  []string
	LabelsExcludeAny  []string
	LabelsIncludeAll  []string
	Categories        []string
	DisplayName       *string
	// Version pins a Fleet-maintained app to a cached version; empty means "Latest", omitted leaves it unchanged.
	Version *string
	// Configuration is the in-house app's managed app configuration as raw XML bytes (iOS / iPadOS only). nil means leave unchanged.
	Configuration []byte
	// Patch creates or keeps the title's patch policy when true and deletes it when false. Omitted leaves it unchanged. FMA-only.
	Patch *bool
	// PatchWhenClosed skips the install while the app is open. Omitted leaves it unchanged. FMA-only.
	PatchWhenClosed *bool
	// NotifyBeforePatching skips the install while the app is open and notifies the end user an hour
	// before the patch is forced. Omitted leaves it unchanged. FMA-only.
	NotifyBeforePatching *bool
	// PatchDeadline skips the install while the app is open and notifies the end user an hour
	// before the fleet's next patch deadline. Omitted leaves it unchanged. FMA-only.
	PatchDeadline *bool
}

type uploadSoftwareInstallerResponse struct {
	// Package and SoftwarePackage carry the same installer; SoftwarePackage is the
	// deprecated alias.
	Package         *fleet.SoftwareInstaller `json:"package,omitempty"`
	SoftwarePackage *fleet.SoftwareInstaller `json:"software_package,omitempty"`
	Err             error                    `json:"error,omitempty"`
}

// TODO: Per-fleet authorization still runs after parsing because fleet_id is in the body.
func (updateSoftwareInstallerRequest) DecodeRequest(ctx context.Context, r *http.Request) (interface{}, error) {
	decoded := updateSoftwareInstallerRequest{}

	// populate software title ID since we're overriding the decoder that would do it for us
	titleID, err := uint32FromRequest(r, "id")
	if err != nil {
		return nil, endpointer.BadRequestErr("IntFromRequest", err)
	}
	decoded.TitleID = uint(titleID)
	if packageID, err := uint32FromRequest(r, "package_id"); err == nil {
		decoded.PackageID = new(uint(packageID))
	} else if !errors.Is(err, endpointer.ErrBadRoute) {
		return nil, endpointer.BadRequestErr("IntFromRequest", err)
	}

	maxInstallerSize := installersize.FromContext(ctx)
	err = parseMultipartForm(r)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return nil, &fleet.BadRequestError{
				Message: fmt.Sprintf("The maximum file size is %s.", installersize.Human(maxInstallerSize)),
				// NOTE: Not wrapping `InternalErr: err` to prevent caller of DecodeRequest from returning a generic HTTP 413.
			}
		}
		var nerr net.Error
		if errors.As(err, &nerr) && nerr.Timeout() {
			return nil, fleet.NewUserMessageError(
				ctxerr.New(ctx, "Couldn't add. Please ensure your internet connection speed is sufficient and stable."),
				http.StatusRequestTimeout,
			)
		}
		return nil, &fleet.BadRequestError{
			Message:     "failed to parse multipart form: " + err.Error(),
			InternalErr: err,
		}
	}

	// unlike for uploadSoftwareInstallerRequest, every field is optional, including the file upload
	if r.MultipartForm.File["software"] != nil || len(r.MultipartForm.File["software"]) > 0 {
		decoded.File = r.MultipartForm.File["software"][0]
		if decoded.File.Size > maxInstallerSize {
			// Should never happen here since the request's body is limited to the maximum size.
			return nil, &fleet.BadRequestError{
				Message: fmt.Sprintf("The maximum file size is %s.", installersize.Human(maxInstallerSize)),
			}
		}
	}
	if decoded.StagedUploadID, decoded.Filename, err = decodeStagedUploadFields(r.MultipartForm, "software"); err != nil {
		return nil, err
	}

	// default is no team
	val, ok := r.Form["fleet_id"]
	if ok {
		fleetID, err := strconv.ParseUint(val[0], 10, 32)
		if err != nil {
			return nil, &fleet.BadRequestError{Message: fmt.Sprintf("Invalid fleet_id: %s", val[0])}
		}
		decoded.TeamID = ptr.Uint(uint(fleetID))
	}

	// The per-item URL names the package, so the deprecated installer_id field is ignored there.
	if idVal, ok := r.MultipartForm.Value["installer_id"]; decoded.PackageID == nil && ok && len(idVal) > 0 && idVal[0] != "" {
		parsedInstallerID, err := strconv.ParseUint(idVal[0], 10, 32)
		if err != nil {
			return nil, &fleet.BadRequestError{Message: fmt.Sprintf("Invalid installer_id: %s", idVal[0])}
		}
		installerID := uint(parsedInstallerID)
		decoded.InstallerID = &installerID
	}

	installScriptMultipart, ok := r.MultipartForm.Value["install_script"]
	if ok && len(installScriptMultipart) > 0 {
		decoded.InstallScript = &installScriptMultipart[0]
	}

	preinstallQueryMultipart, ok := r.MultipartForm.Value["pre_install_query"]
	if ok && len(preinstallQueryMultipart) > 0 {
		decoded.PreInstallQuery = &preinstallQueryMultipart[0]
	}

	postInstallScriptMultipart, ok := r.MultipartForm.Value["post_install_script"]
	if ok && len(postInstallScriptMultipart) > 0 {
		decoded.PostInstallScript = &postInstallScriptMultipart[0]
	}

	uninstallScriptMultipart, ok := r.MultipartForm.Value["uninstall_script"]
	if ok && len(uninstallScriptMultipart) > 0 {
		decoded.UninstallScript = &uninstallScriptMultipart[0]
	}

	if cfg, ok := r.MultipartForm.Value["configuration"]; ok && len(cfg) > 0 {
		decoded.Configuration = []byte(cfg[0])
	}

	// Only set Version when the field is present, so an omitted field stays nil and an empty value means "Latest".
	if versionMultipart, ok := r.MultipartForm.Value["version"]; ok && len(versionMultipart) > 0 {
		decoded.Version = &versionMultipart[0]
	}

	if patchVal, ok := r.MultipartForm.Value["patch"]; ok && len(patchVal) > 0 && patchVal[0] != "" {
		parsed, err := strconv.ParseBool(patchVal[0])
		if err != nil {
			return nil, &fleet.BadRequestError{Message: fmt.Sprintf("failed to decode patch bool in multipart form: %s", err.Error())}
		}
		decoded.Patch = &parsed
	}

	if patchWhenClosedVal, ok := r.MultipartForm.Value["patch_when_closed"]; ok && len(patchWhenClosedVal) > 0 && patchWhenClosedVal[0] != "" {
		parsed, err := strconv.ParseBool(patchWhenClosedVal[0])
		if err != nil {
			return nil, &fleet.BadRequestError{Message: fmt.Sprintf("failed to decode patch_when_closed bool in multipart form: %s", err.Error())}
		}
		decoded.PatchWhenClosed = &parsed
	}

	if notifyBeforePatchingVal, ok := r.MultipartForm.Value["notify_before_patching"]; ok && len(notifyBeforePatchingVal) > 0 && notifyBeforePatchingVal[0] != "" {
		parsed, err := strconv.ParseBool(notifyBeforePatchingVal[0])
		if err != nil {
			return nil, &fleet.BadRequestError{Message: fmt.Sprintf("failed to decode notify_before_patching bool in multipart form: %s", err.Error())}
		}
		decoded.NotifyBeforePatching = &parsed
	}

	if patchDeadlineVal, ok := r.MultipartForm.Value["patch_deadline"]; ok && len(patchDeadlineVal) > 0 && patchDeadlineVal[0] != "" {
		parsed, err := strconv.ParseBool(patchDeadlineVal[0])
		if err != nil {
			return nil, &fleet.BadRequestError{Message: fmt.Sprintf("failed to decode patch_deadline bool in multipart form: %s", err.Error())}
		}
		decoded.PatchDeadline = &parsed
	}

	val, ok = r.MultipartForm.Value["self_service"]
	if ok && len(val) > 0 && val[0] != "" {
		parsed, err := strconv.ParseBool(val[0])
		if err != nil {
			return nil, &fleet.BadRequestError{Message: fmt.Sprintf("failed to decode self_service bool in multipart form: %s", err.Error())}
		}
		decoded.SelfService = &parsed
	}

	// decode labels and categories
	var inclAny, exclAny, inclAll, categories []string
	var existsInclAny, existsExclAny, existsInclAll, existsCategories bool

	inclAny, existsInclAny = r.MultipartForm.Value[string(fleet.LabelsIncludeAny)]
	switch {
	case !existsInclAny:
		decoded.LabelsIncludeAny = nil
	case len(inclAny) == 1 && inclAny[0] == "":
		decoded.LabelsIncludeAny = []string{}
	default:
		decoded.LabelsIncludeAny = inclAny
	}

	exclAny, existsExclAny = r.MultipartForm.Value[string(fleet.LabelsExcludeAny)]
	switch {
	case !existsExclAny:
		decoded.LabelsExcludeAny = nil
	case len(exclAny) == 1 && exclAny[0] == "":
		decoded.LabelsExcludeAny = []string{}
	default:
		decoded.LabelsExcludeAny = exclAny
	}

	inclAll, existsInclAll = r.MultipartForm.Value[string(fleet.LabelsIncludeAll)]
	switch {
	case !existsInclAll:
		decoded.LabelsIncludeAll = nil
	case len(inclAll) == 1 && inclAll[0] == "":
		decoded.LabelsIncludeAll = []string{}
	default:
		decoded.LabelsIncludeAll = inclAll
	}

	categories, existsCategories = r.MultipartForm.Value["categories"]
	switch {
	case !existsCategories:
		decoded.Categories = nil
	case len(categories) == 1 && categories[0] == "":
		decoded.Categories = []string{}
	default:
		decoded.Categories = categories
	}

	displayNameMultiPart, existsDisplayName := r.MultipartForm.Value["display_name"]
	if existsDisplayName && len(displayNameMultiPart) > 0 {
		decoded.DisplayName = ptr.String(displayNameMultiPart[0])
		if len(*decoded.DisplayName) > fleet.SoftwareTitleDisplayNameMaxLength {
			return nil, &fleet.BadRequestError{
				Message: "The maximum display name length is 255 characters.",
			}
		}
	}

	// Check if scripts are base64 encoded (to bypass WAF rules that block script patterns)
	if isScriptsEncoded(r) {
		if decoded.InstallScript != nil {
			decodedScript, err := decodeBase64Script(*decoded.InstallScript)
			if err != nil {
				return nil, &fleet.BadRequestError{Message: "invalid base64 encoding for install_script"}
			}
			decoded.InstallScript = &decodedScript
		}
		if decoded.UninstallScript != nil {
			decodedScript, err := decodeBase64Script(*decoded.UninstallScript)
			if err != nil {
				return nil, &fleet.BadRequestError{Message: "invalid base64 encoding for uninstall_script"}
			}
			decoded.UninstallScript = &decodedScript
		}
		if decoded.PreInstallQuery != nil {
			decodedScript, err := decodeBase64Script(*decoded.PreInstallQuery)
			if err != nil {
				return nil, &fleet.BadRequestError{Message: "invalid base64 encoding for pre_install_query"}
			}
			decoded.PreInstallQuery = &decodedScript
		}
		if decoded.PostInstallScript != nil {
			decodedScript, err := decodeBase64Script(*decoded.PostInstallScript)
			if err != nil {
				return nil, &fleet.BadRequestError{Message: "invalid base64 encoding for post_install_script"}
			}
			decoded.PostInstallScript = &decodedScript
		}
	}

	return &decoded, nil
}

func updateSoftwareInstallerEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*updateSoftwareInstallerRequest)

	installerID := req.PackageID
	if installerID == nil {
		installerID = req.InstallerID
		logDeprecatedSoftwarePath(ctx, "PATCH /software/titles/:id/package",
			"PATCH /software/titles/:software_title_id/packages/:package_id")
	}
	payload := &fleet.UpdateSoftwareInstallerPayload{
		TitleID:              req.TitleID,
		InstallerID:          ptr.ValOrZero(installerID),
		InstallerIDInPath:    req.PackageID != nil,
		TeamID:               req.TeamID,
		InstallScript:        req.InstallScript,
		PreInstallQuery:      req.PreInstallQuery,
		PostInstallScript:    req.PostInstallScript,
		UninstallScript:      req.UninstallScript,
		SelfService:          req.SelfService,
		LabelsIncludeAny:     req.LabelsIncludeAny,
		LabelsExcludeAny:     req.LabelsExcludeAny,
		LabelsIncludeAll:     req.LabelsIncludeAll,
		Categories:           req.Categories,
		DisplayName:          req.DisplayName,
		Configuration:        req.Configuration,
		PinnedVersion:        req.Version,
		Patch:                req.Patch,
		PatchWhenClosed:      req.PatchWhenClosed,
		NotifyBeforePatching: req.NotifyBeforePatching,
		PatchDeadline:        req.PatchDeadline,
	}
	if req.File != nil {
		ff, err := req.File.Open()
		if err != nil {
			return uploadSoftwareInstallerResponse{Err: err}, nil
		}
		defer ff.Close()

		tfr, err := fleet.NewTempFileReader(ff, nil)
		if err != nil {
			return uploadSoftwareInstallerResponse{Err: err}, nil
		}
		defer tfr.Close()

		payload.InstallerFile = tfr
		payload.Filename = req.File.Filename
	}
	if req.StagedUploadID != "" {
		payload.StagedUploadID = req.StagedUploadID
		payload.Filename = req.Filename
	}

	installer, err := svc.UpdateSoftwareInstaller(ctx, payload)
	if err != nil {
		return uploadSoftwareInstallerResponse{Err: err}, nil
	}

	return getSoftwareInstallerResponse{Package: installer, SoftwareInstaller: installer}, nil
}

func (svc *Service) UpdateSoftwareInstaller(ctx context.Context, payload *fleet.UpdateSoftwareInstallerPayload) (*fleet.SoftwareInstaller, error) {
	if payload == nil {
		svc.authz.SkipAuthorization(ctx) // so that the proper HTTP status code is returned
		return nil, fleet.NewInvalidArgumentError("software", "installer payload is required").WithStatus(http.StatusBadRequest)
	}
	if err := svc.authz.Authorize(ctx, &fleet.SoftwareInstaller{TeamID: payload.TeamID}, fleet.ActionWrite); err != nil {
		return nil, err
	}
	if err := svc.ensureTeamExists(ctx, payload.TeamID); err != nil {
		return nil, err
	}
	var existing *fleet.SoftwareInstaller
	var inHouse *fleet.SoftwareInstaller
	var err error
	if payload.InstallerIDInPath || payload.InstallerID != 0 {
		existing, err = svc.ds.GetSoftwareInstallerMetadataByTeamTitleAndInstallerID(ctx, payload.TeamID, payload.TitleID, payload.InstallerID, true)
		if err != nil {
			ih, ihErr := svc.ds.GetInHouseAppMetadataByTeamAndTitleID(ctx, payload.TeamID, payload.TitleID)
			switch {
			case ihErr == nil:
				if ih.InstallerID != payload.InstallerID {
					return nil, ctxerr.Wrap(ctx, newNotFoundError(), "in-house app not found")
				}
				inHouse = ih
			case fleet.IsNotFound(ihErr):
				return nil, err
			default:
				return nil, ctxerr.Wrap(ctx, ihErr, "get in-house app metadata")
			}
		}
	} else {
		pkgs, pkgErr := svc.ds.GetSoftwarePackagesByTeamAndTitleID(ctx, payload.TeamID, payload.TitleID)
		if pkgErr != nil {
			return nil, ctxerr.Wrap(ctx, pkgErr, "get software packages")
		}
		if len(pkgs) > 1 {
			return nil, fleet.NewInvalidArgumentError("installer_id", "installer_id is required for a title with multiple packages").WithStatus(http.StatusBadRequest)
		}
		if len(pkgs) == 1 {
			existing = pkgs[0]
		} else {
			ih, ihErr := svc.ds.GetInHouseAppMetadataByTeamAndTitleID(ctx, payload.TeamID, payload.TitleID)
			switch {
			case ihErr == nil:
				inHouse = ih
			case fleet.IsNotFound(ihErr):
				if _, vppErr := svc.ds.GetVPPAppMetadataByTeamAndTitleID(ctx, payload.TeamID, payload.TitleID); vppErr == nil {
					return nil, fleet.NewInvalidArgumentError("software", "Couldn't update. This software title doesn't have a package.").WithStatus(http.StatusBadRequest)
				}
				return nil, ctxerr.Wrap(ctx, newNotFoundError(), "software installer not found")
			default:
				return nil, ctxerr.Wrap(ctx, ihErr, "get in-house app metadata")
			}
		}
	}
	if payload.DisplayName != nil {
		if len(*payload.DisplayName) > fleet.SoftwareTitleDisplayNameMaxLength {
			return nil, &fleet.BadRequestError{Message: "The maximum display name length is 255 characters."}
		}
		if *payload.DisplayName != "" && strings.TrimSpace(*payload.DisplayName) == "" {
			return nil, fleet.NewInvalidArgumentError("display_name", "Cannot have a display name that is all whitespace.").WithStatus(http.StatusUnprocessableEntity)
		}
	}
	if inHouse != nil {
		return svc.updateInHouseApp(ctx, payload, inHouse)
	}
	if err != nil {
		return nil, err
	}
	user := userFromContext(ctx)
	if user != nil && payload.UserID == 0 {
		payload.UserID = user.ID
	}

	if payload.PinnedVersion != nil {
		if hasNonVersionInstallerUpdates(payload) {
			return nil, fleet.NewInvalidArgumentError("version", "The version can't be changed in the same request as other fields.").WithStatus(http.StatusBadRequest)
		}
		return svc.updateFleetMaintainedAppVersionPin(ctx, payload, existing)
	}
	if existing.FleetMaintainedAppID != nil && (payload.InstallerFile != nil || payload.StagedUploadID != "") {
		return nil, fleet.NewInvalidArgumentError("software", "Couldn't update. The package can't be changed for Fleet-maintained apps.").WithStatus(http.StatusBadRequest)
	}

	installScriptProvided := payload.InstallScript != nil
	uninstallScriptProvided := payload.UninstallScript != nil
	postInstallProvided := payload.PostInstallScript != nil
	preInstallProvided := payload.PreInstallQuery != nil
	selfServiceProvided := payload.SelfService != nil
	packageChanged := false
	filename := existing.Name
	version := existing.Version
	storageID := existing.StorageID
	packageIDs := existing.PackageIDs()
	upgradeCode := existing.UpgradeCode

	if payload.StagedUploadID != "" {
		if svc.stagedUploadStore == nil {
			return nil, fleet.NewInvalidArgumentError("upload_id", "Direct upload isn't available").WithStatus(http.StatusBadRequest)
		}
		rc, _, err := svc.stagedUploadStore.Get(ctx, payload.StagedUploadID)
		if err != nil {
			return nil, fleet.NewInvalidArgumentError("upload_id", "Upload not found").WithStatus(http.StatusBadRequest)
		}
		tfr, err := fleet.NewTempFileReader(rc, nil)
		_ = rc.Close()
		if err != nil {
			return nil, ctxerr.Wrap(ctx, err, "read staged upload")
		}
		defer tfr.Close()
		payload.InstallerFile = tfr
	}
	if payload.InstallerFile != nil {
		if payload.Filename == "" {
			payload.Filename = existing.Name
		}
		tmp := &fleet.UploadSoftwareInstallerPayload{
			Filename:      payload.Filename,
			Title:         existing.SoftwareTitle,
			Version:       existing.Version,
			Platform:      existing.Platform,
			InstallerFile: payload.InstallerFile,
		}
		meta, err := svc.extractInstallerMetadata(ctx, tmp, payload.InstallerFile)
		if err != nil {
			return nil, err
		}
		if err := applyExtractedInstallerMetadata(tmp, meta); err != nil {
			return nil, err
		}
		if fleet.IsScriptPackage(meta.Extension) {
			script := tmp.InstallScript
			payload.InstallScript = &script
			installScriptProvided = true
		}
		filename = payload.Filename
		if tmp.Version != "" {
			version = tmp.Version
		}
		packageIDs = tmp.PackageIDs
		upgradeCode = tmp.UpgradeCode
		sha, err := file.SHA256FromTempFileReader(payload.InstallerFile)
		if err != nil {
			return nil, ctxerr.Wrap(ctx, err, "hash installer")
		}
		storageID = sha
		if svc.softwareInstallStore == nil {
			return nil, ctxerr.New(ctx, "software installer store is not configured")
		}
		exists, err := svc.softwareInstallStore.Exists(ctx, sha)
		if err != nil {
			return nil, ctxerr.Wrap(ctx, err, "check installer store")
		}
		if !exists {
			if err := payload.InstallerFile.Rewind(); err != nil {
				return nil, ctxerr.Wrap(ctx, err, "rewind installer")
			}
			if err := svc.softwareInstallStore.Put(ctx, sha, payload.InstallerFile); err != nil {
				return nil, ctxerr.Wrap(ctx, err, "store installer")
			}
		}
		packageChanged = true
	}

	if fleet.IsScriptPackage(existing.Extension) && payload.InstallerFile == nil {
		payload.InstallScript = nil
		installScriptProvided = false
	}
	installScript := existing.InstallScript
	if payload.InstallScript != nil {
		installScript = *payload.InstallScript
	}
	uninstallScript := existing.UninstallScript
	if payload.UninstallScript != nil {
		uninstallScript = *payload.UninstallScript
	}
	postInstallScript := existing.PostInstallScript
	if payload.PostInstallScript != nil {
		postInstallScript = *payload.PostInstallScript
	}
	preInstallQuery := existing.PreInstallQuery
	if payload.PreInstallQuery != nil {
		preInstallQuery = *payload.PreInstallQuery
	}
	selfService := existing.SelfService
	if payload.SelfService != nil {
		selfService = *payload.SelfService
	}
	if strings.EqualFold(existing.Extension, "exe") {
		if installScript == "" {
			return nil, fleet.NewInvalidArgumentError("software", "Couldn't edit. Install script is required for .exe packages.").WithStatus(http.StatusBadRequest)
		}
		if uninstallScript == "" {
			return nil, fleet.NewInvalidArgumentError("software", "Couldn't edit. Uninstall script is required for .exe packages.").WithStatus(http.StatusBadRequest)
		}
	}
	installScript = substituteInstallerIdentifiers(installScript, strings.ToLower(existing.Extension), packageIDs, upgradeCode)
	uninstallScript = substituteInstallerIdentifiers(uninstallScript, strings.ToLower(existing.Extension), packageIDs, upgradeCode)
	postInstallScript = substituteInstallerIdentifiers(postInstallScript, strings.ToLower(existing.Extension), packageIDs, upgradeCode)
	if err := svc.validateInstallerScripts(ctx, existing.Platform, existing.Extension, installScript, uninstallScript, postInstallScript); err != nil {
		return nil, err
	}

	labelsChanged := payload.LabelsIncludeAny != nil || payload.LabelsExcludeAny != nil || payload.LabelsIncludeAll != nil
	var includedHostsBefore map[uint]struct{}
	if labelsChanged {
		includedHostsBefore, err = svc.ds.GetIncludedHostIDMapForSoftwareInstaller(ctx, existing.InstallerID)
		if err != nil {
			return nil, ctxerr.Wrap(ctx, err, "get included hosts before software installer update")
		}
		scope, err := svc.labelsScopeForSoftware(ctx, payload.TeamID, payload.LabelsIncludeAny, payload.LabelsExcludeAny, payload.LabelsIncludeAll)
		if err != nil {
			return nil, err
		}
		payload.ValidatedLabels = scope
	} else {
		payload.ValidatedLabels = nil
	}
	if payload.Categories != nil {
		ids, err := svc.vppCategoryIDs(ctx, payload.TeamID, payload.Categories)
		if err != nil {
			return nil, err
		}
		payload.CategoryIDs = ids
	} else {
		payload.CategoryIDs = nil
	}

	if !packageChanged && !installScriptProvided && !uninstallScriptProvided && !postInstallProvided && !preInstallProvided &&
		!selfServiceProvided && !labelsChanged && payload.Categories == nil && payload.DisplayName == nil &&
		payload.Configuration == nil && payload.PinnedVersion == nil && payload.Patch == nil &&
		payload.PatchWhenClosed == nil && payload.NotifyBeforePatching == nil && payload.PatchDeadline == nil {
		return existing, nil
	}

	titleID := payload.TitleID
	if existing.TitleID != nil {
		titleID = *existing.TitleID
	}
	if packageChanged && storageID != "" {
		siblings, err := svc.ds.GetSoftwarePackagesByTeamAndTitleID(ctx, payload.TeamID, titleID)
		if err != nil {
			return nil, ctxerr.Wrap(ctx, err, "get software packages")
		}
		for _, sibling := range siblings {
			if sibling.InstallerID != existing.InstallerID && sibling.StorageID == storageID {
				return nil, fleet.ConflictError{Message: fmt.Sprintf(fleet.SoftwarePackageHashConflictMessage, filename)}
			}
		}
	}
	payload.TitleID = titleID
	payload.InstallerID = existing.InstallerID
	payload.Filename = filename
	payload.Version = version
	payload.StorageID = storageID
	payload.PackageIDs = packageIDs
	payload.UpgradeCode = upgradeCode
	payload.InstallScript = &installScript
	payload.UninstallScript = &uninstallScript
	payload.PostInstallScript = &postInstallScript
	payload.PreInstallQuery = &preInstallQuery
	payload.SelfService = &selfService
	payload.InstallScriptEdited = existing.InstallScriptEdited || (installScriptProvided && installScript != existing.InstallScript)
	payload.UninstallScriptEdited = existing.UninstallScriptEdited || (uninstallScriptProvided && uninstallScript != existing.UninstallScript)

	metadataChanged := packageChanged ||
		installScript != existing.InstallScript ||
		uninstallScript != existing.UninstallScript ||
		postInstallScript != existing.PostInstallScript ||
		preInstallQuery != existing.PreInstallQuery
	if err := svc.ds.SaveInstallerUpdates(ctx, payload); err != nil {
		return nil, err
	}
	if err := svc.ds.ProcessInstallerUpdateSideEffects(ctx, existing.InstallerID, metadataChanged || labelsChanged, packageChanged); err != nil {
		return nil, ctxerr.Wrap(ctx, err, "process installer update side effects")
	}
	if labelsChanged {
		includedHostsAfter, err := svc.ds.GetIncludedHostIDMapForSoftwareInstaller(ctx, existing.InstallerID)
		if err != nil {
			return nil, ctxerr.Wrap(ctx, err, "get included hosts after software installer update")
		}
		var newlyIncluded []uint
		for hostID := range includedHostsAfter {
			if _, ok := includedHostsBefore[hostID]; !ok {
				newlyIncluded = append(newlyIncluded, hostID)
			}
		}
		if len(newlyIncluded) > 0 {
			if err := svc.ds.ClearSoftwareInstallerAutoInstallPolicyStatusForHosts(ctx, existing.InstallerID, newlyIncluded); err != nil {
				return nil, ctxerr.Wrap(ctx, err, "clear auto install policy status for newly in-scope hosts")
			}
		}
	}
	if svc.installAttemptCounter != nil {
		if err := svc.installAttemptCounter.ResetInstallerAttempts(ctx, []uint{existing.InstallerID}); err != nil && svc.logger != nil {
			svc.logger.WarnContext(ctx, "failed to reset software install attempts after edit", "err", err)
		}
	}
	if err := svc.updateMaintainedAppPatchPolicy(ctx, payload, titleID, existing); err != nil {
		return nil, err
	}
	refreshed, err := svc.ds.GetSoftwareInstallerMetadataByTeamTitleAndInstallerID(ctx, payload.TeamID, payload.TitleID, existing.InstallerID, true)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "get updated software installer")
	}
	if payload.StagedUploadID != "" && svc.stagedUploadStore != nil {
		_ = svc.stagedUploadStore.Delete(ctx, payload.StagedUploadID)
	}
	if svc.activitySvc != nil {
		act := svc.updateInstallerActivity(ctx, refreshed, payload.TitleID, payload.TeamID, payload.PinnedVersion)
		if err := svc.NewActivity(ctx, user, act); err != nil {
			return nil, err
		}
	}
	return refreshed, nil
}

func (svc *Service) updateInHouseApp(ctx context.Context, payload *fleet.UpdateSoftwareInstallerPayload, existing *fleet.SoftwareInstaller) (*fleet.SoftwareInstaller, error) {
	if existing.TitleID != nil {
		payload.TitleID = *existing.TitleID
	}
	if payload.PinnedVersion != nil {
		return nil, fleet.NewInvalidArgumentError("version", "The version can only be changed for Fleet-maintained apps.").WithStatus(http.StatusBadRequest)
	}
	filename := existing.Name
	version := existing.Version
	storageID := existing.StorageID
	if payload.StagedUploadID != "" {
		if svc.stagedUploadStore == nil {
			return nil, fleet.NewInvalidArgumentError("upload_id", "Direct upload isn't available").WithStatus(http.StatusBadRequest)
		}
		rc, _, err := svc.stagedUploadStore.Get(ctx, payload.StagedUploadID)
		if err != nil {
			return nil, fleet.NewInvalidArgumentError("upload_id", "Upload not found").WithStatus(http.StatusBadRequest)
		}
		tfr, err := fleet.NewTempFileReader(rc, nil)
		_ = rc.Close()
		if err != nil {
			return nil, ctxerr.Wrap(ctx, err, "read staged upload")
		}
		defer tfr.Close()
		payload.InstallerFile = tfr
	}
	if payload.InstallerFile != nil {
		if payload.Filename == "" {
			payload.Filename = existing.Name
		}
		tmp := &fleet.UploadSoftwareInstallerPayload{
			Filename:      payload.Filename,
			Title:         existing.SoftwareTitle,
			Version:       existing.Version,
			Platform:      existing.Platform,
			InstallerFile: payload.InstallerFile,
		}
		meta, err := svc.extractInstallerMetadata(ctx, tmp, payload.InstallerFile)
		if err != nil {
			return nil, err
		}
		if err := applyExtractedInstallerMetadata(tmp, meta); err != nil {
			return nil, err
		}
		compatible := len(meta.Platforms) == 0 && existing.Platform == ""
		for _, platform := range meta.Platforms {
			if string(platform) == existing.Platform {
				compatible = true
				break
			}
		}
		if !compatible {
			return nil, fleet.NewInvalidArgumentError("software", "The selected package is for a different platform.").WithStatus(http.StatusBadRequest)
		}
		filename = payload.Filename
		if tmp.Version != "" {
			version = tmp.Version
		}
		sha, err := file.SHA256FromTempFileReader(payload.InstallerFile)
		if err != nil {
			return nil, ctxerr.Wrap(ctx, err, "hash installer")
		}
		storageID = sha
		if svc.softwareInstallStore == nil {
			return nil, ctxerr.New(ctx, "software installer store is not configured")
		}
		exists, err := svc.softwareInstallStore.Exists(ctx, sha)
		if err != nil {
			return nil, ctxerr.Wrap(ctx, err, "check installer store")
		}
		if !exists {
			if err := payload.InstallerFile.Rewind(); err != nil {
				return nil, ctxerr.Wrap(ctx, err, "rewind installer")
			}
			if err := svc.softwareInstallStore.Put(ctx, sha, payload.InstallerFile); err != nil {
				return nil, ctxerr.Wrap(ctx, err, "store installer")
			}
		}
	}
	if payload.SelfService != nil && *payload.SelfService && existing.Platform == string(fleet.TVOSPlatform) {
		return nil, fleet.NewInvalidArgumentError("self_service", "Self-service isn't available for tvOS. Apple TVs have no end user interface to install from.").WithStatus(http.StatusUnprocessableEntity)
	}
	labelsChanged := payload.LabelsIncludeAny != nil || payload.LabelsExcludeAny != nil || payload.LabelsIncludeAll != nil
	if labelsChanged {
		scope, err := svc.labelsScopeForSoftware(ctx, payload.TeamID, payload.LabelsIncludeAny, payload.LabelsExcludeAny, payload.LabelsIncludeAll)
		if err != nil {
			return nil, err
		}
		payload.ValidatedLabels = scope
	} else {
		payload.ValidatedLabels = nil
	}
	if payload.Categories != nil {
		ids, err := svc.vppCategoryIDs(ctx, payload.TeamID, payload.Categories)
		if err != nil {
			return nil, err
		}
		payload.CategoryIDs = ids
	} else {
		payload.CategoryIDs = nil
	}
	if len(payload.Configuration) > 0 {
		if err := fleet.ValidateAppleAppConfiguration(payload.Configuration); err != nil {
			return nil, err
		}
	}
	payload.InstallerID = existing.InstallerID
	payload.Filename = filename
	payload.Version = version
	payload.StorageID = storageID
	if err := svc.ds.SaveInHouseAppUpdates(ctx, payload); err != nil {
		return nil, err
	}
	refreshed, err := svc.ds.GetInHouseAppMetadataByTeamAndTitleID(ctx, payload.TeamID, payload.TitleID)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "get updated in-house app")
	}
	if err := wrapInstallerConfigurationForAPI(refreshed); err != nil {
		return nil, ctxerr.Wrap(ctx, err, "wrapping in-house app configuration for response")
	}
	if payload.StagedUploadID != "" && svc.stagedUploadStore != nil {
		_ = svc.stagedUploadStore.Delete(ctx, payload.StagedUploadID)
	}
	if svc.activitySvc != nil {
		act := svc.updateInstallerActivity(ctx, refreshed, payload.TitleID, payload.TeamID, nil)
		if err := svc.NewActivity(ctx, userFromContext(ctx), act); err != nil {
			return nil, err
		}
	}
	return refreshed, nil
}

// wrapInstallerConfigurationForAPI turns the raw managed app configuration XML
// stored on an in-house app into the JSON string API responses carry.
func wrapInstallerConfigurationForAPI(installer *fleet.SoftwareInstaller) error {
	if installer == nil || len(installer.Configuration) == 0 {
		return nil
	}
	wrapped, err := json.Marshal(string(installer.Configuration))
	if err != nil {
		return err
	}
	installer.Configuration = wrapped
	return nil
}

func (svc *Service) updateMaintainedAppPatchPolicy(ctx context.Context, payload *fleet.UpdateSoftwareInstallerPayload, titleID uint, existing *fleet.SoftwareInstaller) error {
	if payload.Patch == nil && payload.PatchWhenClosed == nil && payload.NotifyBeforePatching == nil && payload.PatchDeadline == nil {
		return nil
	}
	if existing.FleetMaintainedAppID == nil {
		return fleet.NewInvalidArgumentError("patch", "Patch options are only supported for Fleet-maintained apps.").WithStatus(http.StatusBadRequest)
	}
	existingPolicy, err := svc.ds.GetPatchPolicy(ctx, payload.TeamID, titleID)
	if err != nil && !fleet.IsNotFound(err) {
		return ctxerr.Wrap(ctx, err, "get patch policy")
	}
	if payload.Patch != nil && !*payload.Patch {
		if existingPolicy == nil {
			return nil
		}
		if _, err := svc.DeletePolicies(ctx, []uint{existingPolicy.ID}); err != nil {
			return ctxerr.Wrap(ctx, err, "delete patch policy")
		}
		return nil
	}
	if existingPolicy == nil && (payload.Patch == nil || !*payload.Patch) &&
		!ptrBool(payload.PatchWhenClosed) && !ptrBool(payload.NotifyBeforePatching) && !ptrBool(payload.PatchDeadline) {
		return nil
	}
	patchWhenClosed := ptrBool(payload.PatchWhenClosed)
	notifyBeforePatching := ptrBool(payload.NotifyBeforePatching)
	patchDeadline := ptrBool(payload.PatchDeadline)
	if existingPolicy != nil {
		patchWhenClosed = existingPolicy.PatchWhenClosed
		notifyBeforePatching = existingPolicy.NotifyBeforePatching
		patchDeadline = existingPolicy.PatchDeadline
		if payload.PatchWhenClosed != nil {
			patchWhenClosed = *payload.PatchWhenClosed
		}
		if payload.NotifyBeforePatching != nil {
			notifyBeforePatching = *payload.NotifyBeforePatching
		}
		if payload.PatchDeadline != nil {
			patchDeadline = *payload.PatchDeadline
		}
		if fleet.PatchOptionsConflict(patchWhenClosed, notifyBeforePatching, patchDeadline) {
			return fleet.NewUserMessageError(fleet.ErrPolicyPatchOptionsMutuallyExclusive, http.StatusUnprocessableEntity)
		}
		modify := fleet.ModifyPolicyPayload{
			PatchWhenClosed:      payload.PatchWhenClosed,
			NotifyBeforePatching: payload.NotifyBeforePatching,
			PatchDeadline:        payload.PatchDeadline,
		}
		if !patchWhenClosed && !notifyBeforePatching && !patchDeadline {
			modify.ForcePatch = new(true)
		}
		if _, err := svc.ModifyPolicy(ctx, existingPolicy.ID, modify); err != nil {
			return err
		}
		return nil
	}
	if fleet.PatchOptionsConflict(patchWhenClosed, notifyBeforePatching, patchDeadline) {
		return fleet.NewUserMessageError(fleet.ErrPolicyPatchOptionsMutuallyExclusive, http.StatusUnprocessableEntity)
	}
	teamID := payload.TeamID
	if teamID == nil {
		teamID = new(uint)
	}
	req := fleet.CreatePolicyRequest{
		TeamID:                       teamID,
		Type:                         new(fleet.PolicyTypePatch),
		SoftwareTitleID:              &titleID,
		PatchWhenClosed:              patchWhenClosed,
		NotifyBeforePatching:         notifyBeforePatching,
		PatchDeadline:                patchDeadline,
		ForcePatch:                   !patchWhenClosed && !notifyBeforePatching && !patchDeadline,
		ContinuousAutomationsEnabled: patchWhenClosed || notifyBeforePatching || patchDeadline,
	}
	if _, err := svc.NewPolicy(ctx, req); err != nil {
		return err
	}
	return nil
}

func ptrBool(v *bool) bool {
	return v != nil && *v
}

// hasNonVersionInstallerUpdates reports whether the PATCH payload changes anything
// besides pinning a Fleet-maintained app version.
func hasNonVersionInstallerUpdates(payload *fleet.UpdateSoftwareInstallerPayload) bool {
	return payload.InstallerFile != nil || payload.StagedUploadID != "" ||
		payload.InstallScript != nil || payload.PreInstallQuery != nil || payload.PostInstallScript != nil ||
		payload.UninstallScript != nil || payload.SelfService != nil ||
		payload.LabelsIncludeAny != nil || payload.LabelsExcludeAny != nil || payload.LabelsIncludeAll != nil ||
		payload.Categories != nil || payload.DisplayName != nil || len(payload.Configuration) > 0 ||
		payload.Patch != nil || payload.PatchWhenClosed != nil || payload.NotifyBeforePatching != nil || payload.PatchDeadline != nil
}

func (svc *Service) updateFleetMaintainedAppVersionPin(ctx context.Context, payload *fleet.UpdateSoftwareInstallerPayload, existing *fleet.SoftwareInstaller) (*fleet.SoftwareInstaller, error) {
	if existing.FleetMaintainedAppID == nil {
		return nil, fleet.NewInvalidArgumentError("version", "The version can only be changed for Fleet-maintained apps.").WithStatus(http.StatusBadRequest)
	}
	if existing.TitleID == nil {
		return nil, ctxerr.New(ctx, "software installer has no title")
	}
	titleID := *existing.TitleID
	versions, err := svc.ds.GetFleetMaintainedVersionsByTitleID(ctx, payload.TeamID, titleID)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "list cached Fleet-maintained app versions")
	}
	pin := *payload.PinnedVersion
	if strings.HasPrefix(pin, "^") && len(pin) == 1 {
		pin = ""
	}
	var target *fleet.FleetMaintainedVersion
	for i := range versions {
		v := &versions[i]
		if pin != "" && !fmaVersionMatchesPin(v.Version, pin) {
			continue
		}
		if target != nil && !batchVersionGreater(v.Version, target.Version) {
			continue
		}
		meta, err := svc.ds.GetSoftwareInstallerMetadataByTeamTitleAndInstallerID(ctx, payload.TeamID, titleID, v.ID, false)
		if err != nil {
			return nil, ctxerr.Wrap(ctx, err, "get cached Fleet-maintained app version")
		}
		if meta.FleetMaintainedAppID == nil || *meta.FleetMaintainedAppID != *existing.FleetMaintainedAppID {
			continue
		}
		target = v
	}
	if target == nil {
		msg := fmt.Sprintf("Couldn't edit %q: specified version is not available. Available versions are listed in the Fleet UI under Actions > Versions.", existing.SoftwareTitle)
		status := http.StatusBadRequest
		if strings.HasPrefix(*payload.PinnedVersion, "^") {
			msg = fmt.Sprintf("Couldn't edit %q: specified major version is not available.", existing.SoftwareTitle)
			status = http.StatusNotFound
		}
		return nil, fleet.NewInvalidArgumentError("version", msg).WithStatus(status)
	}
	if err := svc.ds.SetFleetMaintainedAppActiveInstaller(ctx, &fleet.UpdateSoftwareInstallerPayload{
		TitleID:       titleID,
		TeamID:        payload.TeamID,
		PinnedVersion: payload.PinnedVersion,
	}, target.ID); err != nil {
		return nil, ctxerr.Wrap(ctx, err, "switch active Fleet-maintained app version")
	}
	refreshed, err := svc.ds.GetSoftwareInstallerMetadataByTeamTitleAndInstallerID(ctx, payload.TeamID, titleID, target.ID, true)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "get updated software installer")
	}
	if payload.StagedUploadID != "" && svc.stagedUploadStore != nil {
		_ = svc.stagedUploadStore.Delete(ctx, payload.StagedUploadID)
	}
	if svc.activitySvc != nil {
		activityPin := payload.PinnedVersion
		if activityPin != nil && *activityPin == "" {
			activityPin = nil
		}
		act := svc.updateInstallerActivity(ctx, refreshed, titleID, payload.TeamID, activityPin)
		if err := svc.NewActivity(ctx, userFromContext(ctx), act); err != nil {
			return nil, err
		}
	}
	return refreshed, nil
}

// TODO: Per-fleet authorization still runs after parsing because fleet_id is in the body.
func (uploadSoftwareInstallerRequest) DecodeRequest(ctx context.Context, r *http.Request) (interface{}, error) {
	decoded := uploadSoftwareInstallerRequest{}

	maxInstallerSize := installersize.FromContext(ctx)
	err := parseMultipartForm(r)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return nil, &fleet.BadRequestError{
				Message: fmt.Sprintf("The maximum file size is %s.", installersize.Human(maxInstallerSize)),
				// NOTE: Not wrapping `InternalErr: err` to prevent caller of DecodeRequest from returning a generic HTTP 413.
			}
		}
		var nerr net.Error
		if errors.As(err, &nerr) && nerr.Timeout() {
			return nil, fleet.NewUserMessageError(
				ctxerr.New(ctx, "Couldn't add. Please ensure your internet connection speed is sufficient and stable."),
				http.StatusRequestTimeout,
			)
		}
		return nil, &fleet.BadRequestError{
			Message:     "failed to parse multipart form: " + err.Error(),
			InternalErr: err,
		}
	}

	if decoded.StagedUploadID, decoded.Filename, err = decodeStagedUploadFields(r.MultipartForm, "software"); err != nil {
		return nil, err
	}
	if decoded.StagedUploadID == "" {
		if len(r.MultipartForm.File["software"]) == 0 {
			return nil, &fleet.BadRequestError{
				Message:     "software multipart field is required",
				InternalErr: err,
			}
		}
		decoded.File = r.MultipartForm.File["software"][0]
		decoded.Filename = decoded.File.Filename
		if decoded.File.Size > maxInstallerSize {
			// Should never happen here since the request's body is limited to the
			// maximum size.
			return nil, &fleet.BadRequestError{
				Message: fmt.Sprintf("The maximum file size is %s.", installersize.Human(maxInstallerSize)),
			}
		}
	}

	// default is no team
	val, ok := r.Form["fleet_id"]
	if ok {
		fleetID, err := strconv.ParseUint(val[0], 10, 32)
		if err != nil {
			return nil, &fleet.BadRequestError{Message: fmt.Sprintf("Invalid fleet_id: %s", val[0])}
		}
		decoded.TeamID = ptr.Uint(uint(fleetID))
	}

	if v, ok := r.MultipartForm.Value["software_title_id"]; ok && len(v) > 0 && v[0] != "" {
		parsedTitleID, err := strconv.ParseUint(v[0], 10, 32)
		if err != nil {
			return nil, &fleet.BadRequestError{Message: fmt.Sprintf("Invalid software_title_id: %s", v[0])}
		}
		titleID := uint(parsedTitleID)
		decoded.TitleID = &titleID
	}

	val, ok = r.MultipartForm.Value["install_script"]
	if ok && len(val) > 0 {
		decoded.InstallScript = val[0]
	}

	val, ok = r.MultipartForm.Value["uninstall_script"]
	if ok && len(val) > 0 {
		decoded.UninstallScript = val[0]
	}

	val, ok = r.MultipartForm.Value["pre_install_query"]
	if ok && len(val) > 0 {
		decoded.PreInstallQuery = val[0]
	}

	val, ok = r.MultipartForm.Value["post_install_script"]
	if ok && len(val) > 0 {
		decoded.PostInstallScript = val[0]
	}

	if cfg, ok := r.MultipartForm.Value["configuration"]; ok && len(cfg) > 0 {
		decoded.Configuration = []byte(cfg[0])
	}

	val, ok = r.MultipartForm.Value["self_service"]
	if ok && len(val) > 0 && val[0] != "" {
		parsed, err := strconv.ParseBool(val[0])
		if err != nil {
			return nil, &fleet.BadRequestError{Message: fmt.Sprintf("failed to decode self_service bool in multipart form: %s", err.Error())}
		}
		decoded.SelfService = parsed
	}

	// decode labels
	var inclAny, exclAny, inclAll []string
	var existsInclAny, existsExclAny, existsInclAll bool

	inclAny, existsInclAny = r.MultipartForm.Value[string(fleet.LabelsIncludeAny)]
	switch {
	case !existsInclAny:
		decoded.LabelsIncludeAny = nil
	case len(inclAny) == 1 && inclAny[0] == "":
		decoded.LabelsIncludeAny = []string{}
	default:
		decoded.LabelsIncludeAny = inclAny
	}

	exclAny, existsExclAny = r.MultipartForm.Value[string(fleet.LabelsExcludeAny)]
	switch {
	case !existsExclAny:
		decoded.LabelsExcludeAny = nil
	case len(exclAny) == 1 && exclAny[0] == "":
		decoded.LabelsExcludeAny = []string{}
	default:
		decoded.LabelsExcludeAny = exclAny
	}

	inclAll, existsInclAll = r.MultipartForm.Value[string(fleet.LabelsIncludeAll)]
	switch {
	case !existsInclAll:
		decoded.LabelsIncludeAll = nil
	case len(inclAll) == 1 && inclAll[0] == "":
		decoded.LabelsIncludeAll = []string{}
	default:
		decoded.LabelsIncludeAll = inclAll
	}

	val, ok = r.MultipartForm.Value["automatic_install"]
	if ok && len(val) > 0 && val[0] != "" {
		parsed, err := strconv.ParseBool(val[0])
		if err != nil {
			return nil, &fleet.BadRequestError{Message: fmt.Sprintf("failed to decode automatic_install bool in multipart form: %s", err.Error())}
		}
		decoded.AutomaticInstall = parsed
	}

	// Check if scripts are base64 encoded (to bypass WAF rules that block script patterns)
	if isScriptsEncoded(r) {
		var err error
		if decoded.InstallScript, err = decodeBase64Script(decoded.InstallScript); err != nil {
			return nil, &fleet.BadRequestError{Message: "invalid base64 encoding for install_script"}
		}
		if decoded.UninstallScript, err = decodeBase64Script(decoded.UninstallScript); err != nil {
			return nil, &fleet.BadRequestError{Message: "invalid base64 encoding for uninstall_script"}
		}
		if decoded.PreInstallQuery, err = decodeBase64Script(decoded.PreInstallQuery); err != nil {
			return nil, &fleet.BadRequestError{Message: "invalid base64 encoding for pre_install_query"}
		}
		if decoded.PostInstallScript, err = decodeBase64Script(decoded.PostInstallScript); err != nil {
			return nil, &fleet.BadRequestError{Message: "invalid base64 encoding for post_install_script"}
		}
	}

	return &decoded, nil
}

func (r uploadSoftwareInstallerResponse) Error() error { return r.Err }

func uploadSoftwareInstallerEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*uploadSoftwareInstallerRequest)
	var tfr *fleet.TempFileReader
	if req.File != nil {
		ff, err := req.File.Open()
		if err != nil {
			return uploadSoftwareInstallerResponse{Err: err}, nil
		}
		defer ff.Close()

		tfr, err = fleet.NewTempFileReader(ff, nil)
		if err != nil {
			return uploadSoftwareInstallerResponse{Err: err}, nil
		}
		defer tfr.Close()
	}

	payload := &fleet.UploadSoftwareInstallerPayload{
		TeamID:            req.TeamID,
		TitleID:           req.TitleID,
		InstallScript:     req.InstallScript,
		PreInstallQuery:   req.PreInstallQuery,
		PostInstallScript: req.PostInstallScript,
		InstallerFile:     tfr,
		StagedUploadID:    req.StagedUploadID,
		Filename:          req.Filename,
		SelfService:       req.SelfService,
		UninstallScript:   req.UninstallScript,
		LabelsIncludeAny:  req.LabelsIncludeAny,
		LabelsExcludeAny:  req.LabelsExcludeAny,
		LabelsIncludeAll:  req.LabelsIncludeAll,
		AutomaticInstall:  req.AutomaticInstall,
		Configuration:     req.Configuration,
	}

	installer, err := svc.UploadSoftwareInstaller(ctx, payload)
	if err != nil {
		return uploadSoftwareInstallerResponse{Err: err}, nil
	}

	return &uploadSoftwareInstallerResponse{Package: installer, SoftwarePackage: installer}, nil
}

// decodeStagedUploadFields reads the upload_id and filename parts that stand in
// for an uploaded file.
func decodeStagedUploadFields(form *multipart.Form, fileField string) (uploadID, filename string, err error) {
	if v := form.Value["upload_id"]; len(v) > 0 {
		uploadID = v[0]
	}
	if uploadID == "" {
		return "", "", nil
	}
	if _, err := uuid.Parse(uploadID); err != nil {
		return "", "", &fleet.BadRequestError{Message: "Invalid upload_id"}
	}
	if len(form.File[fileField]) > 0 {
		return "", "", &fleet.BadRequestError{Message: fmt.Sprintf("only one of %s or upload_id can be provided", fileField)}
	}
	if v := form.Value["filename"]; len(v) > 0 && v[0] != "" {
		filename = filepath.Base(v[0])
	}
	if filename == "" {
		return "", "", &fleet.BadRequestError{Message: "filename multipart field is required with upload_id"}
	}
	return uploadID, filename, nil
}

func (svc *Service) UploadSoftwareInstaller(ctx context.Context, payload *fleet.UploadSoftwareInstallerPayload) (*fleet.SoftwareInstaller, error) {
	if payload == nil {
		svc.authz.SkipAuthorization(ctx) // so that the proper HTTP status code is returned
		return nil, fleet.NewInvalidArgumentError("software", "installer payload is required").WithStatus(http.StatusBadRequest)
	}
	if err := svc.authz.Authorize(ctx, &fleet.SoftwareInstaller{TeamID: payload.TeamID}, fleet.ActionWrite); err != nil {
		return nil, err
	}
	if err := svc.ensureTeamExists(ctx, payload.TeamID); err != nil {
		return nil, err
	}
	return svc.installerFromUploadPayload(ctx, payload)
}

type deleteSoftwareInstallerRequest struct {
	TeamID *uint `query:"fleet_id"`
	// InstallerID deletes one package; omitted deletes all of the title's packages.
	InstallerID *uint `query:"installer_id,optional"`
	// VersionID deletes one App Store app version, omitting it deletes every version of the title.
	VersionID *uint `query:"version_id,optional"`
	TitleID   uint  `url:"title_id"`
	// PackageID and AppStoreAppVersionID come from the per-item URLs and override the query selectors; nil on the
	// deprecated route.
	PackageID            *uint `url:"package_id,optional" json:"-"`
	AppStoreAppVersionID *uint `url:"version_id,optional" json:"-"`
}

type deleteSoftwareInstallerResponse struct {
	Err error `json:"error,omitempty"`
}

func (r deleteSoftwareInstallerResponse) Error() error { return r.Err }
func (r deleteSoftwareInstallerResponse) Status() int  { return http.StatusNoContent }

func deleteSoftwareInstallerEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*deleteSoftwareInstallerRequest)
	installerID, versionID := req.InstallerID, req.VersionID
	switch {
	case req.PackageID != nil:
		installerID, versionID = req.PackageID, nil
	case req.AppStoreAppVersionID != nil:
		installerID, versionID = nil, req.AppStoreAppVersionID
	case versionID != nil:
		logDeprecatedSoftwarePath(ctx, "DELETE /software/titles/:software_title_id/available_for_install",
			"DELETE /software/titles/:software_title_id/app_store_apps/:version_id")
	default:
		logDeprecatedAmbiguousSoftwarePath(ctx, "DELETE /software/titles/:software_title_id/available_for_install",
			"DELETE /software/titles/:software_title_id/packages/:package_id",
			"DELETE /software/titles/:software_title_id/app_store_apps/:version_id")
	}
	err := svc.DeleteSoftwareInstaller(ctx, req.TitleID, req.TeamID, installerID, versionID)
	if err != nil {
		return deleteSoftwareInstallerResponse{Err: err}, nil
	}
	return deleteSoftwareInstallerResponse{}, nil
}

// logDeprecatedSoftwarePath warns that a request used a title-level software URL replaced by a per-item URL.
func logDeprecatedSoftwarePath(ctx context.Context, deprecatedPath, path string) {
	if platform_logging.TopicEnabled(platform_logging.DeprecatedFieldTopic) {
		logging.WithLevel(ctx, slog.LevelWarn)
		logging.WithExtras(ctx,
			"deprecated_path", deprecatedPath,
			"deprecation_warning", fmt.Sprintf("The %q endpoint is deprecated. Use %q instead.", deprecatedPath, path),
		)
	}
}

func logDeprecatedAmbiguousSoftwarePath(ctx context.Context, deprecatedPath string, packagePath string, appStoreAppPath string) {
	if platform_logging.TopicEnabled(platform_logging.DeprecatedFieldTopic) {
		logging.WithLevel(ctx, slog.LevelWarn)
		logging.WithExtras(ctx,
			"deprecated_path", deprecatedPath,
			"deprecation_warning", fmt.Sprintf("The %q endpoint is deprecated. Use %q for Fleet-maintained apps, custom packages, and in-house apps, or %q for App Store apps.",
				deprecatedPath, packagePath, appStoreAppPath),
		)
	}
}

// logDeprecatedQueryParam warns that a request used a deprecated query-param name
// that is kept working as an alias for the new one.
func logDeprecatedQueryParam(ctx context.Context, deprecated, replacement string) {
	if platform_logging.TopicEnabled(platform_logging.DeprecatedFieldTopic) {
		logging.WithLevel(ctx, slog.LevelWarn)
		logging.WithExtras(ctx,
			"deprecated_parameter", deprecated,
			"deprecation_warning", fmt.Sprintf("The %q parameter is deprecated. Use %q instead.", deprecated, replacement),
		)
	}
}

func (svc *Service) DeleteSoftwareInstaller(ctx context.Context, titleID uint, teamID *uint, installerID *uint, appStoreAppVersionID *uint) error {
	if err := svc.authz.Authorize(ctx, &fleet.SoftwareInstaller{TeamID: teamID}, fleet.ActionWrite); err != nil {
		return err
	}
	if teamID == nil {
		return fleet.NewInvalidArgumentError("fleet_id", "fleet_id is required").WithStatus(http.StatusBadRequest)
	}
	teamName, err := svc.softwareInstallerTeamName(ctx, teamID)
	if err != nil {
		return err
	}
	deleteInHouseApp := func(app *fleet.SoftwareInstaller) error {
		if err := svc.ds.DeleteInHouseApp(ctx, app.InstallerID); err != nil {
			return err
		}
		if svc.activitySvc != nil {
			incAny, excAny, incAll := activityLabelsFromInstaller(app)
			act := fleet.ActivityTypeDeletedSoftware{
				SoftwareTitle:       app.SoftwareTitle,
				SoftwarePackage:     app.Name,
				TeamName:            teamName,
				TeamID:              activityTeamID(teamID),
				SelfService:         app.SelfService,
				SoftwareIconURL:     app.IconUrl,
				SoftwareDisplayName: app.DisplayName,
				LabelsIncludeAny:    incAny,
				LabelsExcludeAny:    excAny,
				LabelsIncludeAll:    incAll,
			}
			if err := svc.NewActivity(ctx, userFromContext(ctx), act); err != nil {
				return err
			}
		}
		return nil
	}
	deleteAppStoreVersion := func(version *fleet.VPPAppStoreApp) error {
		if err := svc.ds.DeleteVPPAppFromTeam(ctx, teamID, fleet.VPPAppID{AdamID: version.AdamID, Platform: version.Platform}, &version.VPPAppsTeamsID); err != nil {
			return err
		}
		if svc.activitySvc != nil {
			incAny, excAny, incAll := activityLabelsFromVPP(version.LabelsIncludeAny, version.LabelsExcludeAny, version.LabelsIncludeAll)
			cfg := version.Configuration
			if len(cfg) > 0 && version.Platform.SupportsManagedAppConfiguration() {
				if wrapped, err := json.Marshal(string(cfg)); err == nil {
					cfg = wrapped
				}
			}
			act := fleet.ActivityDeletedAppStoreApp{
				SoftwareTitle:       version.Name,
				SoftwareDisplayName: version.DisplayName,
				AppStoreID:          version.AdamID,
				TeamName:            teamName,
				TeamID:              teamID,
				Platform:            version.Platform,
				SoftwareIconURL:     version.IconURL,
				LabelsIncludeAny:    incAny,
				LabelsExcludeAny:    excAny,
				LabelsIncludeAll:    incAll,
				VersionName:         version.VersionName,
				Configuration:       cfg,
			}
			if err := svc.NewActivity(ctx, userFromContext(ctx), act); err != nil {
				return err
			}
		}
		return nil
	}
	if appStoreAppVersionID != nil {
		versions, err := svc.ds.GetAppStoreAppVersionsByTeamAndTitleID(ctx, *teamID, titleID)
		if err != nil {
			return ctxerr.Wrap(ctx, err, "get App Store app versions")
		}
		for _, v := range versions {
			if v.VPPAppsTeamsID == *appStoreAppVersionID {
				return deleteAppStoreVersion(v)
			}
		}
		return ctxerr.Wrap(ctx, newNotFoundError(), "App Store app version not found")
	}
	if installerID != nil {
		existing, err := svc.ds.GetSoftwareInstallerMetadataByTeamTitleAndInstallerID(ctx, teamID, titleID, *installerID, false)
		if err != nil {
			inHouse, ihErr := svc.ds.GetInHouseAppMetadataByTeamAndTitleID(ctx, teamID, titleID)
			if ihErr == nil {
				if inHouse.InstallerID != *installerID {
					return ctxerr.Wrap(ctx, newNotFoundError(), "in-house app not found")
				}
				return deleteInHouseApp(inHouse)
			}
			return err
		}
		if err := svc.ds.DeleteSoftwareInstaller(ctx, *installerID); err != nil {
			return err
		}
		if svc.activitySvc != nil {
			incAny, excAny, incAll := activityLabelsFromInstaller(existing)
			act := fleet.ActivityTypeDeletedSoftware{
				SoftwareTitle:       existing.SoftwareTitle,
				SoftwarePackage:     existing.Name,
				TeamName:            teamName,
				TeamID:              activityTeamID(teamID),
				SelfService:         existing.SelfService,
				SoftwareIconURL:     existing.IconUrl,
				SoftwareDisplayName: existing.DisplayName,
				LabelsIncludeAny:    incAny,
				LabelsExcludeAny:    excAny,
				LabelsIncludeAll:    incAll,
			}
			if err := svc.NewActivity(ctx, userFromContext(ctx), act); err != nil {
				return err
			}
		}
		return nil
	}

	pkgs, pkgErr := svc.ds.GetSoftwarePackagesByTeamAndTitleID(ctx, teamID, titleID)
	if pkgErr != nil && !fleet.IsNotFound(pkgErr) {
		return ctxerr.Wrap(ctx, pkgErr, "get software packages")
	}
	versions, versionErr := svc.ds.GetAppStoreAppVersionsByTeamAndTitleID(ctx, *teamID, titleID)
	if versionErr != nil && !fleet.IsNotFound(versionErr) {
		return ctxerr.Wrap(ctx, versionErr, "get App Store app versions")
	}
	if len(pkgs) == 0 && len(versions) == 0 {
		inHouse, ihErr := svc.ds.GetInHouseAppMetadataByTeamAndTitleID(ctx, teamID, titleID)
		switch {
		case ihErr == nil:
			return deleteInHouseApp(inHouse)
		case fleet.IsNotFound(ihErr):
			return ctxerr.Wrap(ctx, newNotFoundError(), "software title has no installer to delete")
		default:
			return ctxerr.Wrap(ctx, ihErr, "get in-house app metadata")
		}
	}
	for _, pkg := range pkgs {
		if err := svc.DeleteSoftwareInstaller(ctx, titleID, teamID, &pkg.InstallerID, nil); err != nil && !fleet.IsNotFound(err) {
			return err
		}
	}
	for _, version := range versions {
		if err := deleteAppStoreVersion(version); err != nil && !fleet.IsNotFound(err) {
			return err
		}
	}
	return nil
}

type getSoftwareInstallerRequest struct {
	Alt string `query:"alt,optional"`
	// TeamID is required. Kept as *uint so a missing query parameter returns a
	// validation error instead of matching team 0.
	TeamID  *uint `query:"fleet_id"`
	TitleID uint  `url:"title_id"`
	// InstallerID pins the download to a specific package on a multi-package
	// title. Omit for single-package titles or to fall back to the first-added
	// package.
	InstallerID *uint `query:"installer_id,optional"`
	// PackageID is the new name for InstallerID. One of them (not both) may be set.
	PackageID *uint `query:"package_id,optional"`
}

// resolvePackageID picks between the installer_id and package_id aliases. Both
// set returns 400; the old name alone logs a deprecation warning.
func (r *getSoftwareInstallerRequest) resolvePackageID(ctx context.Context) (*uint, error) {
	if r.InstallerID != nil && r.PackageID != nil {
		return nil, &fleet.BadRequestError{
			Message: "Conflicting parameters: cannot specify both `installer_id` (deprecated) and `package_id` in the same request",
		}
	}
	if r.PackageID != nil {
		return r.PackageID, nil
	}
	if r.InstallerID != nil {
		logDeprecatedQueryParam(ctx, "installer_id", "package_id")
		return r.InstallerID, nil
	}
	return nil, nil
}

type downloadSoftwareInstallerRequest struct {
	TitleID uint   `url:"title_id"`
	Token   string `url:"token"`
}

type getSoftwarePackageRequest struct {
	Alt       string `query:"alt,optional"`
	TeamID    *uint  `query:"fleet_id"`
	TitleID   uint   `url:"title_id"`
	PackageID uint   `url:"package_id"`
}

func getSoftwareInstallerEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*getSoftwareInstallerRequest)

	logDeprecatedSoftwarePath(ctx, "GET /software/titles/:id/package", "GET /software/titles/:software_title_id/packages/:package_id")
	installerID, err := req.resolvePackageID(ctx)
	if err != nil {
		// skipauth: request-shape conflict is a 400 before an authz check is applicable.
		if az, ok := authzctx.FromContext(ctx); ok {
			az.SetChecked()
		}
		return orbitDownloadSoftwareInstallerResponse{Err: err}, nil
	}
	payload, err := svc.DownloadSoftwareInstaller(ctx, false, req.Alt, req.TitleID, req.TeamID, installerID)
	if err != nil {
		return orbitDownloadSoftwareInstallerResponse{Err: err}, nil
	}

	return orbitDownloadSoftwareInstallerResponse{payload: payload}, nil
}

func getSoftwareInstallerTokenEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*getSoftwareInstallerRequest)

	logDeprecatedSoftwarePath(ctx, "POST /software/titles/:software_title_id/package/token",
		"POST /software/titles/:software_title_id/packages/:package_id/token")
	installerID, err := req.resolvePackageID(ctx)
	if err != nil {
		// skipauth: request-shape conflict is a 400 before an authz check is applicable.
		if az, ok := authzctx.FromContext(ctx); ok {
			az.SetChecked()
		}
		return getSoftwareInstallerTokenResponse{Err: err}, nil
	}
	token, err := svc.GenerateSoftwareInstallerToken(ctx, req.Alt, req.TitleID, req.TeamID, installerID)
	if err != nil {
		return getSoftwareInstallerTokenResponse{Err: err}, nil
	}
	return getSoftwareInstallerTokenResponse{Token: token}, nil
}

func getSoftwarePackageEndpoint(ctx context.Context, request any, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*getSoftwarePackageRequest)
	payload, err := svc.DownloadSoftwareInstaller(ctx, false, req.Alt, req.TitleID, req.TeamID, &req.PackageID)
	if err != nil {
		return orbitDownloadSoftwareInstallerResponse{Err: err}, nil
	}
	return orbitDownloadSoftwareInstallerResponse{payload: payload}, nil
}

func getSoftwarePackageTokenEndpoint(ctx context.Context, request any, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*getSoftwarePackageRequest)
	token, err := svc.GenerateSoftwareInstallerToken(ctx, req.Alt, req.TitleID, req.TeamID, &req.PackageID)
	if err != nil {
		return getSoftwareInstallerTokenResponse{Err: err}, nil
	}
	return getSoftwareInstallerTokenResponse{Token: token}, nil
}

func downloadSoftwareInstallerEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*downloadSoftwareInstallerRequest)

	meta, err := svc.GetSoftwareInstallerTokenMetadata(ctx, req.Token, req.TitleID)
	if err != nil {
		return orbitDownloadSoftwareInstallerResponse{Err: err}, nil
	}

	// Zero InstallerID means the token was minted without a specific pin — fall
	// back to first-added by passing nil.
	var installerID *uint
	if meta.InstallerID != 0 {
		installerID = &meta.InstallerID
	}
	payload, err := svc.DownloadSoftwareInstaller(ctx, true, "media", meta.TitleID, &meta.TeamID, installerID)
	if err != nil {
		return orbitDownloadSoftwareInstallerResponse{Err: err}, nil
	}

	return orbitDownloadSoftwareInstallerResponse{payload: payload}, nil
}

func (svc *Service) GenerateSoftwareInstallerToken(ctx context.Context, alt string, titleID uint, teamID *uint, installerID *uint) (string, error) {
	if alt != "" && alt != "media" {
		svc.authz.SkipAuthorization(ctx)
		return "", fleet.NewInvalidArgumentError("alt", "only alt=media is supported")
	}
	if teamID == nil {
		svc.authz.SkipAuthorization(ctx)
		return "", fleet.NewInvalidArgumentError("fleet_id", "fleet_id is required").WithStatus(http.StatusBadRequest)
	}
	if err := svc.authz.Authorize(ctx, &fleet.SoftwareInstaller{TeamID: teamID}, fleet.ActionRead); err != nil {
		return "", err
	}
	pkg, err := svc.findSoftwarePackage(ctx, teamID, titleID, installerID)
	if err != nil {
		return "", err
	}
	if svc.keyValueStore == nil {
		return "", ctxerr.New(ctx, "key-value store is not configured")
	}
	meta := fleet.SoftwareInstallerTokenMetadata{TitleID: titleID, TeamID: *teamID}
	if installerID != nil {
		meta.InstallerID = *installerID
	} else if pkg != nil {
		meta.InstallerID = 0
	}
	raw, err := json.Marshal(meta)
	if err != nil {
		return "", ctxerr.Wrap(ctx, err, "marshal installer token metadata")
	}
	token := uuid.NewString()
	if err := svc.keyValueStore.Set(ctx, softwareInstallerTokenKeyPrefix+token, string(raw), fleet.SoftwareInstallerSignedURLExpiry); err != nil {
		return "", ctxerr.Wrap(ctx, err, "store installer token")
	}
	return token, nil
}

func (svc *Service) GetSoftwareInstallerTokenMetadata(ctx context.Context, token string, titleID uint) (*fleet.SoftwareInstallerTokenMetadata, error) {
	// Called by the token-authenticated download endpoint.
	svc.authz.SkipAuthorization(ctx)
	invalidToken := fleet.NewUserMessageError(errors.New("invalid or already-used installer token"), http.StatusForbidden)
	if token == "" || svc.keyValueStore == nil {
		return nil, invalidToken
	}
	key := softwareInstallerTokenKeyPrefix + token
	raw, err := svc.keyValueStore.Get(ctx, key)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "get installer token")
	}
	if raw == nil || *raw == "" {
		return nil, invalidToken
	}
	var meta fleet.SoftwareInstallerTokenMetadata
	if err := json.Unmarshal([]byte(*raw), &meta); err != nil {
		return nil, invalidToken
	}
	if meta.TitleID != titleID {
		return nil, invalidToken
	}
	if deleter, ok := svc.keyValueStore.(interface {
		Delete(context.Context, string) error
	}); ok {
		_ = deleter.Delete(ctx, key)
	} else {
		_ = svc.keyValueStore.Set(ctx, key, "", time.Second)
	}
	return &meta, nil
}

func (svc *Service) GetSoftwareInstallerMetadata(ctx context.Context, skipAuthz bool, titleID uint, teamID *uint) (*fleet.SoftwareInstaller, error) {
	if teamID == nil {
		return nil, fleet.NewInvalidArgumentError("fleet_id", "fleet_id is required").WithStatus(http.StatusBadRequest)
	}
	if !skipAuthz {
		if err := svc.authz.Authorize(ctx, &fleet.SoftwareInstaller{TeamID: teamID}, fleet.ActionRead); err != nil {
			return nil, err
		}
	} else {
		svc.authz.SkipAuthorization(ctx)
	}
	return svc.findSoftwarePackage(ctx, teamID, titleID, nil)
}

type getSoftwareInstallerResponse struct {
	// Package and SoftwareInstaller carry the same installer; SoftwareInstaller is
	// the deprecated alias.
	Package           *fleet.SoftwareInstaller `json:"package,omitempty"`
	SoftwareInstaller *fleet.SoftwareInstaller `json:"software_installer,omitempty"`
	Err               error                    `json:"error,omitempty"`
}

func (r getSoftwareInstallerResponse) Error() error { return r.Err }

type getSoftwareInstallerTokenResponse struct {
	Err   error  `json:"error,omitempty"`
	Token string `json:"token"`
}

func (r getSoftwareInstallerTokenResponse) Error() error { return r.Err }

type orbitDownloadSoftwareInstallerResponse struct {
	Err error `json:"error,omitempty"`
	// fields used by hijackRender for the response.
	payload *fleet.DownloadSoftwareInstallerPayload
}

func (r orbitDownloadSoftwareInstallerResponse) Error() error { return r.Err }

func (r orbitDownloadSoftwareInstallerResponse) HijackRender(ctx context.Context, w http.ResponseWriter) {
	w.Header().Set("Content-Length", strconv.Itoa(int(r.payload.Size)))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment;filename="%s"`, r.payload.Filename))

	// Lifted here, not in the server's timeout middleware, so it only happens once the
	// request is authorized: error responses are encoded before HijackRender is reached.
	if err := http.NewResponseController(w).SetWriteDeadline(time.Time{}); err != nil {
		logging.WithExtras(ctx, "write_deadline_err", err)
	}

	// OK to just log the error here as writing anything on
	// `http.ResponseWriter` sets the status code to 200 (and it can't be
	// changed.) Clients should rely on matching content-length with the
	// header provided
	if n, err := io.Copy(w, r.payload.Installer); err != nil {
		logging.WithExtras(ctx, "err", err, "bytes_copied", n)
	}
	r.payload.Installer.Close()
}

func (svc *Service) DownloadSoftwareInstaller(ctx context.Context, skipAuthz bool, alt string, titleID uint,
	teamID *uint, installerID *uint) (*fleet.DownloadSoftwareInstallerPayload,
	error,
) {
	if alt != "media" {
		svc.authz.SkipAuthorization(ctx)
		return nil, fleet.NewInvalidArgumentError("alt", "only alt=media is supported")
	}
	if teamID == nil {
		svc.authz.SkipAuthorization(ctx)
		return nil, fleet.NewInvalidArgumentError("fleet_id", "fleet_id is required").WithStatus(http.StatusBadRequest)
	}
	if skipAuthz {
		svc.authz.SkipAuthorization(ctx)
	} else if err := svc.authz.Authorize(ctx, &fleet.SoftwareInstaller{TeamID: teamID}, fleet.ActionRead); err != nil {
		return nil, err
	}
	installer, err := svc.findSoftwarePackage(ctx, teamID, titleID, installerID)
	if err != nil {
		return nil, err
	}
	return svc.downloadInstallerPayload(ctx, installer)
}

func (svc *Service) downloadInstallerPayload(ctx context.Context, installer *fleet.SoftwareInstaller) (*fleet.DownloadSoftwareInstallerPayload, error) {
	if svc.softwareInstallStore == nil {
		return nil, ctxerr.New(ctx, "software installer store is not configured")
	}
	rc, size, err := svc.softwareInstallStore.Get(ctx, installer.StorageID)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "get software installer")
	}
	return &fleet.DownloadSoftwareInstallerPayload{
		Filename:  installer.Name,
		Installer: rc,
		Size:      size,
	}, nil
}

func (svc *Service) findSoftwarePackage(ctx context.Context, teamID *uint, titleID uint, installerID *uint) (*fleet.SoftwareInstaller, error) {
	pkgs, err := svc.ds.GetSoftwarePackagesByTeamAndTitleID(ctx, teamID, titleID)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "get software packages")
	}
	if installerID != nil {
		for _, p := range pkgs {
			if p.InstallerID == *installerID {
				return p, nil
			}
		}
	} else if len(pkgs) > 0 {
		return pkgs[0], nil
	}
	inHouse, err := svc.ds.GetInHouseAppMetadataByTeamAndTitleID(ctx, teamID, titleID)
	if err != nil {
		if fleet.IsNotFound(err) {
			return nil, ctxerr.Wrap(ctx, newNotFoundError(), "software installer not found")
		}
		return nil, ctxerr.Wrap(ctx, err, "get in-house app metadata")
	}
	if installerID == nil || inHouse.InstallerID == *installerID {
		return inHouse, nil
	}
	return nil, ctxerr.Wrap(ctx, newNotFoundError(), "software installer not found")
}

/////////////////////////////////////////////////////////////////////////////////
// Request to install software in a host
/////////////////////////////////////////////////////////////////////////////////

type installSoftwareRequest struct {
	HostID          uint `url:"host_id"`
	SoftwareTitleID uint `url:"software_title_id"`
}

type installSoftwareResponse struct {
	Err error `json:"error,omitempty"`
}

func (r installSoftwareResponse) Error() error { return r.Err }

func (r installSoftwareResponse) Status() int { return http.StatusAccepted }

func installSoftwareTitleEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*installSoftwareRequest)

	err := svc.InstallSoftwareTitle(ctx, req.HostID, req.SoftwareTitleID)
	if err != nil {
		return installSoftwareResponse{Err: err}, nil
	}

	return installSoftwareResponse{}, nil
}

func (svc *Service) InstallSoftwareTitle(ctx context.Context, hostID uint, softwareTitleID uint) error {
	host, err := svc.ds.Host(ctx, hostID)
	if err != nil {
		svc.authz.SkipAuthorization(ctx)
		return err
	}
	if err := svc.authz.Authorize(ctx, &fleet.HostSoftwareInstallerResultAuthz{HostTeamID: host.TeamID}, fleet.ActionWrite); err != nil {
		return err
	}
	_, err = svc.installSoftwareTitleForHost(ctx, host, softwareTitleID, false)
	return err
}

func (svc *Service) CheckCanInstallVPPApps(ctx context.Context, appleDevice bool, host *fleet.Host) error {
	if host == nil {
		return fleet.NewInvalidArgumentError("host", "host is required").WithStatus(http.StatusBadRequest)
	}
	if appleDevice {
		appConfig, err := svc.ds.AppConfig(ctx)
		if err != nil {
			return ctxerr.Wrap(ctx, err, "get app config")
		}
		if appConfig == nil || !appConfig.MDM.EnabledAndConfigured {
			return fleet.NewInvalidArgumentError("software", "Couldn't install. MDM is turned off. Please make sure that MDM is turned on to install App Store apps.").WithStatus(http.StatusUnprocessableEntity)
		}
		connected, err := svc.ds.IsHostConnectedToFleetMDM(ctx, host)
		if err != nil {
			return ctxerr.Wrap(ctx, err, "check if host is connected to Fleet MDM")
		}
		if !connected {
			return fleet.NewInvalidArgumentError("software", "Error: Couldn't install. To install App Store app, turn on MDM for this host.").WithStatus(http.StatusBadRequest)
		}
	}
	return nil
}

func (svc *Service) InstallVPPAppPostValidation(ctx context.Context, host *fleet.Host, vppApp *fleet.VPPApp, opts fleet.HostSoftwareInstallOptions) (string, error) {
	if host == nil || vppApp == nil {
		return "", fleet.NewInvalidArgumentError("software", "host and VPP app are required").WithStatus(http.StatusBadRequest)
	}
	appleDevice := vppApp.Platform.IsApplePlatform()
	if err := svc.CheckCanInstallVPPApps(ctx, appleDevice, host); err != nil {
		return "", err
	}
	if vppApp.VPPTokenID != nil {
		tok, err := svc.ds.GetVPPToken(ctx, *vppApp.VPPTokenID)
		if err != nil {
			return "", ctxerr.Wrap(ctx, err, "get VPP token for install")
		}
		if vppTokenExpired(tok) {
			return "", fleet.NewInvalidArgumentError("software", fmt.Sprintf("Couldn't install. VPP token %q is expired. Please renew it and try again.", tok.Location)).WithStatus(http.StatusUnprocessableEntity)
		}
		opts.VPPTokenID = tok.ID
	}
	opts.VPPAppTeamID = vppApp.AppTeamID

	// Microsoft Store apps on Windows are delivered by fleetd and have no
	// Apple VPP license or managed app configuration.
	if vppApp.Platform == fleet.WindowsPlatform {
		if host.Platform != string(fleet.WindowsPlatform) {
			return "", fleet.NewInvalidArgumentError("software", "Couldn't install. Microsoft Store apps can only be installed on Windows hosts.").WithStatus(http.StatusBadRequest)
		}
		if host.OrbitNodeKey == nil || *host.OrbitNodeKey == "" {
			return "", fleet.NewInvalidArgumentError("software", "Couldn't install. This host doesn't have fleetd installed. Deploy fleetd to install Microsoft Store apps.").WithStatus(http.StatusUnprocessableEntity)
		}
		if vppApp.TitleID != 0 {
			pending, err := svc.ds.MapStoreAppTitlesPending(ctx, host.ID)
			if err != nil {
				return "", ctxerr.Wrap(ctx, err, "check pending Microsoft Store app installs")
			}
			if _, ok := pending[vppApp.TitleID]; ok {
				return "", fleet.NewInvalidArgumentError("software", "Couldn't install software. Host already has a pending install/uninstall for this software title.").WithStatus(http.StatusBadRequest)
			}
		}
		if opts.PolicyID == nil && opts.WithRetries {
			if err := svc.ds.ResetNonPolicyStoreAppInstallAttempts(ctx, host.ID, vppApp.AppTeamID); err != nil {
				return "", ctxerr.Wrap(ctx, err, "reset non-policy Microsoft Store app install attempts")
			}
		}
		return svc.ds.InsertMicrosoftStoreAppInstallRequest(ctx, host.ID, vppApp.AppTeamID, opts)
	}

	// Load the stored managed app configuration for this version; callers that
	// fetch the app row via GetVPPAppByTeamAndTitleID don't get it populated.
	if len(vppApp.Configuration) == 0 && vppApp.AppTeamID != 0 {
		cfg, err := svc.ds.GetVPPAppConfiguration(ctx, vppApp.AppTeamID)
		if err != nil && !fleet.IsNotFound(err) {
			return "", ctxerr.Wrap(ctx, err, "get VPP app configuration")
		}
		if err == nil {
			vppApp.Configuration = cfg
		}
	}

	// Preflight managed app configuration validation and substitution so invalid
	// configurations or unresolvable Fleet variables fail the install with a
	// visible reason instead of reserving a license or queueing a command that
	// can never succeed.
	commandUUID := uuid.NewString()
	failInstall := func(reason string) (string, error) {
		user, act, recErr := svc.ds.RecordFailedVPPAppInstall(ctx, host.ID, vppApp.VPPAppID, commandUUID, reason, opts)
		if recErr != nil {
			return "", ctxerr.Wrap(ctx, recErr, "record failed VPP app install")
		}
		if act != nil {
			if actErr := svc.NewActivity(ctx, user, act); actErr != nil {
				return "", ctxerr.Wrap(ctx, actErr, "create failed VPP app install activity")
			}
		}
		if opts.ForSetupExperience {
			return "", &fleet.PreflightInstallFailedError{Reason: reason}
		}
		return "", nil
	}
	if len(vppApp.Configuration) > 0 && vppApp.Platform.SupportsManagedAppConfiguration() {
		if err := fleet.ValidateAppleAppConfiguration(vppApp.Configuration); err != nil {
			return failInstall("The app's configuration isn't valid XML.")
		}
	}
	if len(vppApp.Configuration) > 0 {
		if _, err := apple_mdm.SubstituteFleetVarsInAppConfig(ctx, svc.ds, vppApp.Configuration, apple_mdm.AppConfigSubstitutionHost{
			HostID:         host.ID,
			UUID:           host.UUID,
			HardwareSerial: host.HardwareSerial,
			Platform:       host.Platform,
		}); err != nil {
			var unresolvable *apple_mdm.UnresolvableAppConfigVarError
			if errors.As(err, &unresolvable) {
				return failInstall(unresolvable.Error())
			}
			return "", ctxerr.Wrap(ctx, err, "preflight app configuration substitution")
		}
	}

	associatedEventID, err := svc.associateVPPAppSeat(ctx, host, vppApp, &opts)
	if err != nil {
		return "", err
	}
	if err := svc.ds.InsertHostVPPSoftwareInstall(ctx, host.ID, vppApp.VPPAppID, commandUUID, associatedEventID, opts); err != nil {
		if associatedEventID != "" {
			svc.releaseVPPSeatByID(ctx, host, vppApp, &opts)
		}
		return "", err
	}
	return commandUUID, nil
}

// associateVPPAppSeat reserves a VPP license seat for the host on the app's
// VPP token and returns the Apple association event ID. Device-assigned
// licenses use the host serial; Account-Driven User Enrollment hosts use the
// Managed Apple ID's VPP client user ID.
func (svc *Service) associateVPPAppSeat(ctx context.Context, host *fleet.Host, vppApp *fleet.VPPApp, opts *fleet.HostSoftwareInstallOptions) (string, error) {
	if vppApp.VPPTokenID == nil {
		return "", fleet.NewInvalidArgumentError("software", "Couldn't install. VPP token is not configured for this app.").WithStatus(http.StatusUnprocessableEntity)
	}
	tok, err := svc.ds.GetVPPToken(ctx, *vppApp.VPPTokenID)
	if err != nil {
		return "", ctxerr.Wrap(ctx, err, "get VPP token for license association")
	}
	opts.VPPTokenID = tok.ID
	if vppTokenExpired(tok) {
		return "", fleet.NewInvalidArgumentError("software", fmt.Sprintf("Couldn't install. VPP token %q is expired. Please renew it and try again.", tok.Location)).WithStatus(http.StatusUnprocessableEntity)
	}
	assets, err := vpp.GetAssets(ctx, tok.Token, &vpp.AssetFilter{AdamID: vppApp.AdamID})
	if err != nil {
		return "", ctxerr.Wrap(ctx, err, "get VPP assets for install")
	}
	var asset *vpp.Asset
	for i := range assets {
		if assets[i].AdamID == vppApp.AdamID {
			asset = &assets[i]
			break
		}
	}
	if asset == nil {
		return "", fleet.NewInvalidArgumentError("software", fmt.Sprintf("Couldn't install. App Store app %q is not available on VPP token %q.", vppApp.Name, tok.Location)).WithStatus(http.StatusUnprocessableEntity)
	}
	if asset.AvailableCount == 0 {
		return "", fleet.NewInvalidArgumentError("software", fmt.Sprintf("Couldn't install. No available licenses for %q on VPP token %q.", vppApp.Name, tok.Location)).WithStatus(http.StatusUnprocessableEntity)
	}
	pricingParam := asset.PricingParam
	if pricingParam == "" {
		pricingParam = "STDQ"
	}
	associateAsset := *asset
	if associateAsset.PricingParam == "" {
		associateAsset.PricingParam = pricingParam
	}
	req := &vpp.AssociateAssetsRequest{Assets: []vpp.Asset{associateAsset}}

	nanoEnroll, err := svc.ds.GetNanoMDMEnrollment(ctx, host.UUID)
	if err != nil {
		if !fleet.IsNotFound(err) {
			return "", ctxerr.Wrap(ctx, err, "get nano MDM enrollment for VPP install")
		}
	} else if nanoEnroll != nil && nanoEnroll.Type == mdm.EnrollType(mdm.UserEnrollmentDevice).String() {
		managedAppleID, err := svc.ds.GetHostManagedAppleID(ctx, host.ID)
		if err != nil {
			if fleet.IsNotFound(err) {
				return "", fleet.NewInvalidArgumentError("software", "Couldn't install. Host has no Managed Apple ID for user-scoped VPP install.").WithStatus(http.StatusUnprocessableEntity)
			}
			return "", ctxerr.Wrap(ctx, err, "get host managed Apple ID")
		}
		if managedAppleID == "" {
			return "", fleet.NewInvalidArgumentError("software", "Couldn't install. Host has no Managed Apple ID for user-scoped VPP install.").WithStatus(http.StatusUnprocessableEntity)
		}
		clientUser, err := svc.ds.GetVPPClientUser(ctx, tok.ID, managedAppleID)
		if err != nil && !fleet.IsNotFound(err) {
			return "", ctxerr.Wrap(ctx, err, "get VPP client user")
		}
		if clientUser == nil {
			clientID := uuid.NewString()
			appleUserID, err := vpp.RegisterUser(ctx, tok.Token, clientID, managedAppleID)
			if err != nil {
				return "", ctxerr.Wrap(ctx, err, "register VPP client user")
			}
			row := &fleet.VPPClientUser{
				VPPTokenID:     tok.ID,
				ManagedAppleID: managedAppleID,
				ClientUserID:   clientID,
				Status:         fleet.VPPClientUserStatusRegistered,
			}
			if appleUserID != "" {
				row.AppleUserID = &appleUserID
			}
			if err := svc.ds.InsertVPPClientUser(ctx, row); err != nil {
				return "", ctxerr.Wrap(ctx, err, "store VPP client user")
			}
			clientUser = row
		}
		req.ClientUserIds = []string{clientUser.ClientUserID}
	} else {
		if host.HardwareSerial == "" {
			return "", fleet.NewInvalidArgumentError("software", "Couldn't install. Host has no hardware serial for VPP license association.").WithStatus(http.StatusUnprocessableEntity)
		}
		req.SerialNumbers = []string{host.HardwareSerial}
	}

	eventID, err := vpp.AssociateAssets(ctx, tok.Token, req)
	if err != nil {
		return "", ctxerr.Wrap(ctx, err, "associate VPP assets")
	}
	return eventID, nil
}

func (svc *Service) releaseVPPSeatByID(ctx context.Context, host *fleet.Host, vppApp *fleet.VPPApp, opts *fleet.HostSoftwareInstallOptions) {
	if opts.VPPTokenID == 0 {
		return
	}
	tok, err := svc.ds.GetVPPToken(ctx, opts.VPPTokenID)
	if err != nil {
		return
	}
	req := &vpp.DisassociateAssetsRequest{Assets: []vpp.Asset{{AdamID: vppApp.AdamID, PricingParam: "STDQ"}}}
	nanoEnroll, _ := svc.ds.GetNanoMDMEnrollment(ctx, host.UUID)
	if nanoEnroll != nil && nanoEnroll.Type == mdm.EnrollType(mdm.UserEnrollmentDevice).String() {
		managedAppleID, _ := svc.ds.GetHostManagedAppleID(ctx, host.ID)
		if managedAppleID == "" {
			return
		}
		clientUser, err := svc.ds.GetVPPClientUser(ctx, tok.ID, managedAppleID)
		if err != nil || clientUser == nil {
			return
		}
		req.ClientUserIds = []string{clientUser.ClientUserID}
	} else {
		if host.HardwareSerial == "" {
			return
		}
		req.SerialNumbers = []string{host.HardwareSerial}
	}
	_, _ = vpp.DisassociateAssets(tok.Token, req)
}

func (svc *Service) InstallInHouseAppForSetupExperience(ctx context.Context, host *fleet.Host, inHouseAppID uint, softwareTitleID uint) (string, error) {
	if host == nil {
		return "", fleet.NewInvalidArgumentError("host", "host is required").WithStatus(http.StatusBadRequest)
	}
	appUUID := uuid.NewString()
	opts := fleet.HostSoftwareInstallOptions{ForSetupExperience: true}
	cfg, err := svc.ds.GetInHouseAppConfiguration(ctx, inHouseAppID)
	if err == nil && len(cfg) > 0 {
		if _, subErr := apple_mdm.SubstituteFleetVarsInAppConfig(ctx, svc.ds, cfg, apple_mdm.AppConfigSubstitutionHost{
			HostID:         host.ID,
			UUID:           host.UUID,
			HardwareSerial: host.HardwareSerial,
			Platform:       host.Platform,
		}); subErr != nil {
			var unresolvable *apple_mdm.UnresolvableAppConfigVarError
			if errors.As(subErr, &unresolvable) {
				reason := unresolvable.Error()
				user, act, recErr := svc.ds.RecordFailedInHouseAppInstall(ctx, host.ID, inHouseAppID, appUUID, reason, opts)
				if recErr != nil {
					return "", ctxerr.Wrap(ctx, recErr, "record failed in-house app install")
				}
				if act != nil {
					if actErr := svc.NewActivity(ctx, user, act); actErr != nil {
						return "", ctxerr.Wrap(ctx, actErr, "create failed in-house app install activity")
					}
				}
				return "", &fleet.PreflightInstallFailedError{Reason: reason}
			}
			return "", ctxerr.Wrap(ctx, subErr, "preflight in-house app configuration substitution")
		}
	} else if err != nil && !fleet.IsNotFound(err) {
		return "", ctxerr.Wrap(ctx, err, "get in-house app configuration")
	}
	if err := svc.ds.InsertHostInHouseAppInstall(ctx, host.ID, inHouseAppID, softwareTitleID, appUUID, opts); err != nil {
		return "", err
	}
	return appUUID, nil
}

////////////////////////////////////////////////////////////////////////////////
// Uninstall software
////////////////////////////////////////////////////////////////////////////////

type uninstallSoftwareRequest struct {
	HostID          uint `url:"host_id"`
	SoftwareTitleID uint `url:"software_title_id"`
}

func uninstallSoftwareTitleEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*uninstallSoftwareRequest)

	err := svc.UninstallSoftwareTitle(ctx, req.HostID, req.SoftwareTitleID)
	if err != nil {
		return installSoftwareResponse{Err: err}, nil
	}

	return installSoftwareResponse{}, nil
}

func (svc *Service) UninstallSoftwareTitle(ctx context.Context, hostID uint, softwareTitleID uint) error {
	host, err := svc.ds.Host(ctx, hostID)
	if err != nil {
		svc.authz.SkipAuthorization(ctx)
		return err
	}
	selfService := false
	if _, ok := hostctx.FromContext(ctx); ok {
		svc.authz.SkipAuthorization(ctx)
		selfService = true
	} else if err := svc.authz.Authorize(ctx, &fleet.HostSoftwareInstallerResultAuthz{HostTeamID: host.TeamID}, fleet.ActionWrite); err != nil {
		return err
	}
	if host.Platform != "" && (host.OrbitNodeKey == nil || *host.OrbitNodeKey == "") {
		return fleet.NewInvalidArgumentError("software", "Couldn't uninstall. This host doesn't have fleetd installed. Deploy fleetd to uninstall software.").WithStatus(http.StatusUnprocessableEntity)
	}
	pkgs, err := svc.ds.GetSoftwarePackagesByTeamAndTitleID(ctx, host.TeamID, softwareTitleID)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "get software packages")
	}
	if len(pkgs) == 0 {
		appMeta, metaErr := svc.ds.GetVPPAppMetadataByTeamAndTitleID(ctx, host.TeamID, softwareTitleID)
		if metaErr != nil {
			if fleet.IsNotFound(metaErr) {
				return fleet.NewInvalidArgumentError("software", "Couldn't uninstall. Software title is not available for uninstall. Please add software package or App Store app to uninstall.").WithStatus(http.StatusBadRequest)
			}
			return ctxerr.Wrap(ctx, metaErr, "get App Store app title")
		}
		if appMeta.Platform != fleet.WindowsPlatform {
			return fleet.NewInvalidArgumentError("software", "Couldn't uninstall. Uninstalling App Store apps from this fleet is not supported.").WithStatus(http.StatusBadRequest)
		}
		if host.Platform != string(fleet.WindowsPlatform) {
			return fleet.NewInvalidArgumentError("software", "Couldn't uninstall. Microsoft Store apps can only be uninstalled on Windows hosts.").WithStatus(http.StatusBadRequest)
		}
		if host.OrbitNodeKey == nil || *host.OrbitNodeKey == "" {
			return fleet.NewInvalidArgumentError("software", "Couldn't uninstall. This host doesn't have fleetd installed. Deploy fleetd to uninstall Microsoft Store apps.").WithStatus(http.StatusUnprocessableEntity)
		}
		if selfService && !appMeta.SelfService {
			return fleet.NewInvalidArgumentError("software", "Couldn't uninstall software. This software title is not available for self-service.").WithStatus(http.StatusBadRequest)
		}
		if len(appMeta.LabelsIncludeAny) > 0 || len(appMeta.LabelsExcludeAny) > 0 || len(appMeta.LabelsIncludeAll) > 0 {
			included, err := svc.ds.GetIncludedHostIDMapForVPPApp(ctx, appMeta.VPPAppsTeamsID)
			if err != nil {
				return ctxerr.Wrap(ctx, err, "get included hosts for App Store app")
			}
			if _, ok := included[host.ID]; !ok {
				return fleet.NewInvalidArgumentError("software", "Couldn't uninstall. Host isn't member of the labels defined for this software title.").WithStatus(http.StatusBadRequest)
			}
		}
		pending, err := svc.ds.MapStoreAppTitlesPending(ctx, host.ID)
		if err != nil {
			return ctxerr.Wrap(ctx, err, "check pending Microsoft Store app activities")
		}
		if _, ok := pending[softwareTitleID]; ok {
			return fleet.NewInvalidArgumentError("software", "Couldn't uninstall software. Host already has a pending install/uninstall for this software title.").WithStatus(http.StatusBadRequest)
		}
		execID := uuid.NewString()
		if err := svc.ds.InsertMicrosoftStoreAppUninstallRequest(ctx, execID, host.ID, appMeta.VPPAppsTeamsID, selfService); err != nil {
			return err
		}
		return nil
	}
	pkg := pkgs[0]
	for _, p := range pkgs {
		if p.SelfService == selfService {
			pkg = p
			break
		}
	}
	if pkg.Platform != "" && host.Platform != "" && fleet.PlatformFromHost(host.Platform) != pkg.Platform {
		return fleet.NewInvalidArgumentError("software", "Couldn't uninstall. This software isn't supported on this host's platform.").WithStatus(http.StatusBadRequest)
	}
	if host.Platform != "" {
		pending, err := svc.hostHasPendingSoftwareActivity(ctx, host.ID, pkg.InstallerID, softwareTitleID)
		if err != nil {
			return err
		}
		if pending {
			return fleet.NewInvalidArgumentError("software", "Couldn't uninstall software. Host already has a pending install/uninstall for this software title.").WithStatus(http.StatusBadRequest)
		}
	}
	execID := uuid.NewString()
	if err := svc.ds.InsertSoftwareUninstallRequest(ctx, execID, host.ID, pkg.InstallerID, selfService); err != nil {
		return err
	}
	return nil
}

////////////////////////////////////////////////////////////////////////////////
// Get software uninstall results (host details and self service)
////////////////////////////////////////////////////////////////////////////////

type getSoftwareInstallResultsRequest struct {
	InstallUUID string `url:"install_uuid"`
}

type getDeviceSoftwareInstallResultsRequest struct {
	Token       string `url:"token"`
	InstallUUID string `url:"install_uuid"`
}

func (r *getDeviceSoftwareInstallResultsRequest) deviceAuthToken() string {
	return r.Token
}

type getSoftwareInstallResultsResponse struct {
	Err     error                              `json:"error,omitempty"`
	Results *fleet.HostSoftwareInstallerResult `json:"results,omitempty"`
}

func (r getSoftwareInstallResultsResponse) Error() error { return r.Err }

func getDeviceSoftwareInstallResultsEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	_, ok := hostctx.FromContext(ctx)
	if !ok {
		err := ctxerr.Wrap(ctx, fleet.NewAuthRequiredError("internal error: missing host from request context"))
		return getSoftwareInstallResultsResponse{Err: err}, nil
	}

	req := request.(*getDeviceSoftwareInstallResultsRequest)
	results, err := svc.GetSoftwareInstallResults(ctx, req.InstallUUID)
	if err != nil {
		return getSoftwareInstallResultsResponse{Err: err}, nil
	}

	return &getSoftwareInstallResultsResponse{Results: results}, nil
}

func getSoftwareInstallResultsEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*getSoftwareInstallResultsRequest)

	results, err := svc.GetSoftwareInstallResults(ctx, req.InstallUUID)
	if err != nil {
		return getSoftwareInstallResultsResponse{Err: err}, nil
	}

	return &getSoftwareInstallResultsResponse{Results: results}, nil
}

func (svc *Service) GetSoftwareInstallResults(ctx context.Context, resultUUID string) (*fleet.HostSoftwareInstallerResult, error) {
	results, err := svc.ds.GetSoftwareInstallResults(ctx, resultUUID)
	if err != nil {
		svc.authz.SkipAuthorization(ctx) // so that the proper HTTP status code is returned
		return nil, err
	}
	results.EnhanceOutputDetails()
	if host, ok := hostctx.FromContext(ctx); ok {
		if results.HostID != host.ID {
			return nil, ctxerr.Wrap(ctx, newNotFoundError(), "software install result not found for host")
		}
		svc.authz.SkipAuthorization(ctx)
		return results, nil
	}
	if err := svc.authz.Authorize(ctx, &fleet.HostSoftwareInstallerResultAuthz{HostTeamID: results.HostTeamID}, fleet.ActionRead); err != nil {
		return nil, err
	}
	return results, nil
}

////////////////////////////////////////////////////////////////////////////////
// Get software uninstall results from My device page
////////////////////////////////////////////////////////////////////////////////

type getDeviceSoftwareUninstallResultsRequest struct {
	Token       string `url:"token"`
	ExecutionID string `url:"execution_id"`
}

func (r *getDeviceSoftwareUninstallResultsRequest) deviceAuthToken() string {
	return r.Token
}

func getDeviceSoftwareUninstallResultsEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	host, ok := hostctx.FromContext(ctx)
	if !ok {
		err := ctxerr.Wrap(ctx, fleet.NewAuthRequiredError("internal error: missing host from request context"))
		return getSoftwareInstallResultsResponse{Err: err}, nil
	}

	req := request.(*getDeviceSoftwareUninstallResultsRequest)
	scriptResult, err := svc.GetSelfServiceUninstallScriptResult(ctx, host, req.ExecutionID)
	if err != nil {
		return fleet.GetScriptResultResponse{Err: err}, nil
	}

	return setUpGetScriptResultResponse(scriptResult), nil
}

func (svc *Service) GetSelfServiceUninstallScriptResult(ctx context.Context, host *fleet.Host, execID string) (*fleet.HostScriptResult, error) {
	svc.authz.SkipAuthorization(ctx)
	if host == nil {
		return nil, fleet.NewInvalidArgumentError("host", "host is required").WithStatus(http.StatusBadRequest)
	}
	result, err := svc.ds.GetSelfServiceUninstallScriptExecutionResult(ctx, execID, host.ID)
	if err != nil {
		return nil, err
	}
	if result != nil {
		result.Hostname = host.DisplayName()
	}
	return result, nil
}

////////////////////////////////////////////////////////////////////////////////
// Batch replace software installers
////////////////////////////////////////////////////////////////////////////////

type batchSetSoftwareInstallersRequest struct {
	TeamName string                            `json:"-" query:"fleet_name,optional"`
	DryRun   bool                              `json:"-" query:"dry_run,optional"` // if true, apply validation but do not save changes
	Software []*fleet.SoftwareInstallerPayload `json:"software"`
}

type batchSetSoftwareInstallersResponse struct {
	RequestUUID string `json:"request_uuid"`
	Err         error  `json:"error,omitempty"`
}

func (r batchSetSoftwareInstallersResponse) Error() error { return r.Err }
func (r batchSetSoftwareInstallersResponse) Status() int  { return http.StatusAccepted }

func batchSetSoftwareInstallersEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*batchSetSoftwareInstallersRequest)
	requestUUID, err := svc.BatchSetSoftwareInstallers(ctx, req.TeamName, req.Software, req.DryRun)
	if err != nil {
		return batchSetSoftwareInstallersResponse{Err: err}, nil
	}
	return batchSetSoftwareInstallersResponse{RequestUUID: requestUUID}, nil
}

type batchSetSoftwareInstallersResultRequest struct {
	RequestUUID string `url:"request_uuid"`
	TeamName    string `query:"fleet_name,optional"`
	DryRun      bool   `query:"dry_run,optional"` // if true, apply validation but do not save changes
}

type batchSetSoftwareInstallersResultResponse struct {
	Status   string                          `json:"status"`
	Message  string                          `json:"message"`
	Packages []fleet.SoftwarePackageResponse `json:"packages"`
	// DeletedPackages lists the packages the batch deleted (dry run: would
	// delete) because their title matches no entry in the request payload.
	DeletedPackages []fleet.DeletedSoftwarePackage `json:"deleted_packages,omitempty"`
	// Categories lists the self-service categories the batch's software references.
	Categories []string `json:"categories,omitempty"`
	// DownloadProgress reports each package's download status while the batch runs.
	DownloadProgress []fleet.SoftwarePackageDownloadProgress `json:"download_progress,omitempty"`

	Err error `json:"error,omitempty"`
}

func (r batchSetSoftwareInstallersResultResponse) Error() error { return r.Err }

func batchSetSoftwareInstallersResultEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*batchSetSoftwareInstallersResultRequest)
	result, err := svc.GetBatchSetSoftwareInstallersResult(ctx, req.TeamName, req.RequestUUID, req.DryRun)
	if err != nil {
		return batchSetSoftwareInstallersResultResponse{Err: err}, nil
	}
	return batchSetSoftwareInstallersResultResponse{
		Status:           result.Status,
		Message:          result.Message,
		Packages:         result.Packages,
		DeletedPackages:  result.DeletedPackages,
		Categories:       result.Categories,
		DownloadProgress: result.DownloadProgress,
	}, nil
}

func (svc *Service) GetBatchSetSoftwareInstallersResult(ctx context.Context, tmName string, requestUUID string, dryRun bool) (*fleet.BatchSetSoftwareInstallersResult, error) {
	if svc.keyValueStore == nil {
		svc.authz.SkipAuthorization(ctx)
		return nil, ctxerr.New(ctx, "batch progress store is not configured")
	}
	raw, err := svc.keyValueStore.Get(ctx, requestUUID)
	if err != nil {
		svc.authz.SkipAuthorization(ctx)
		return nil, ctxerr.Wrap(ctx, err, "get batch status")
	}
	if raw == nil {
		svc.authz.SkipAuthorization(ctx)
		return nil, ctxerr.Wrap(ctx, newNotFoundError(), "batch request not found")
	}
	status := *raw
	message := ""
	if idx := strings.Index(status, ":"); idx >= 0 {
		message = status[idx+1:]
		status = status[:idx]
	}

	var teamID *uint
	if tmName != "" {
		tm, err := svc.ds.TeamByName(ctx, tmName)
		if err != nil {
			svc.authz.SkipAuthorization(ctx) // so that the proper HTTP status code is returned
			return nil, ctxerr.Wrap(ctx, err, "get fleet for software batch result")
		}
		id := tm.ID
		teamID = &id
	}
	// A running batch reports only progress, so any logged-in user can poll it.
	// Completed/failed results require read access to the fleet's software.
	if status == fleet.BatchSetSoftwareInstallersStatusProcessing {
		svc.authz.SkipAuthorization(ctx)
	} else if err := svc.authz.Authorize(ctx, &fleet.SoftwareInstaller{TeamID: teamID}, fleet.ActionRead); err != nil {
		return nil, err
	}

	result := &fleet.BatchSetSoftwareInstallersResult{Status: status, Message: message}
	if rawResult, err := svc.keyValueStore.Get(ctx, requestUUID+":result"); err == nil && rawResult != nil {
		var stored fleet.BatchSetSoftwareInstallersResult
		if err := json.Unmarshal([]byte(*rawResult), &stored); err == nil {
			result.Packages = stored.Packages
			result.DeletedPackages = stored.DeletedPackages
			result.Categories = stored.Categories
			result.DownloadProgress = stored.DownloadProgress
		}
	}
	return result, nil
}

//////////////////////////////////////////////////////////////////////////////
// Self Service Install
//////////////////////////////////////////////////////////////////////////////

type fleetSelfServiceSoftwareInstallRequest struct {
	Token           string `url:"token"`
	SoftwareTitleID uint   `url:"software_title_id"`
}

func (r *fleetSelfServiceSoftwareInstallRequest) deviceAuthToken() string {
	return r.Token
}

type submitSelfServiceSoftwareInstallResponse struct {
	Err error `json:"error,omitempty"`
}

func (r submitSelfServiceSoftwareInstallResponse) Error() error { return r.Err }
func (r submitSelfServiceSoftwareInstallResponse) Status() int  { return http.StatusAccepted }

func submitSelfServiceSoftwareInstall(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	host, ok := hostctx.FromContext(ctx)
	if !ok {
		err := ctxerr.Wrap(ctx, fleet.NewAuthRequiredError("internal error: missing host from request context"))
		return submitSelfServiceSoftwareInstallResponse{Err: err}, nil
	}

	req := request.(*fleetSelfServiceSoftwareInstallRequest)
	if err := svc.SelfServiceInstallSoftwareTitle(ctx, host, req.SoftwareTitleID); err != nil {
		return submitSelfServiceSoftwareInstallResponse{Err: err}, nil
	}

	return submitSelfServiceSoftwareInstallResponse{}, nil
}

func (svc *Service) SelfServiceInstallSoftwareTitle(ctx context.Context, host *fleet.Host, softwareTitleID uint) error {
	svc.authz.SkipAuthorization(ctx)
	if host == nil {
		return fleet.NewInvalidArgumentError("host", "host is required").WithStatus(http.StatusBadRequest)
	}
	_, err := svc.installSoftwareTitleForHost(ctx, host, softwareTitleID, true)
	return err
}

type fleetSelfServiceSoftwareInstallAllRequest struct {
	Token      string `url:"token"`
	CategoryID *uint  `query:"category_id,optional"`
	// Query mirrors the `query` param on the self-service list endpoint. When
	// set, only titles whose name, bundle_identifier, or custom display_name
	// matches are queued, so the button installs exactly what the user sees
	// on screen.
	Query string `query:"query,optional"`
}

func (r *fleetSelfServiceSoftwareInstallAllRequest) deviceAuthToken() string {
	return r.Token
}

type submitSelfServiceSoftwareInstallAllResponse struct {
	Err error `json:"error,omitempty"`
}

func (r submitSelfServiceSoftwareInstallAllResponse) Error() error { return r.Err }
func (r submitSelfServiceSoftwareInstallAllResponse) Status() int  { return http.StatusAccepted }

func submitSelfServiceSoftwareInstallAll(ctx context.Context, request any, svc fleet.Service) (fleet.Errorer, error) {
	host, ok := hostctx.FromContext(ctx)
	if !ok {
		err := ctxerr.Wrap(ctx, fleet.NewAuthRequiredError("internal error: missing host from request context"))
		return submitSelfServiceSoftwareInstallAllResponse{Err: err}, nil
	}

	req := request.(*fleetSelfServiceSoftwareInstallAllRequest)
	if err := svc.SelfServiceInstallAllSoftwareTitles(ctx, host, req.CategoryID, req.Query); err != nil {
		return submitSelfServiceSoftwareInstallAllResponse{Err: err}, nil
	}

	return submitSelfServiceSoftwareInstallAllResponse{}, nil
}

func (svc *Service) SelfServiceInstallAllSoftwareTitles(ctx context.Context, host *fleet.Host, categoryID *uint, matchQuery string) error {
	svc.authz.SkipAuthorization(ctx)
	if host == nil {
		return fleet.NewInvalidArgumentError("host", "host is required").WithStatus(http.StatusBadRequest)
	}
	software, _, err := svc.ListHostSoftware(ctx, host.ID, fleet.HostSoftwareTitleListOptions{
		ListOptions:     fleet.ListOptions{PerPage: fleet.PerPageUnlimited},
		SelfServiceOnly: true,
	})
	if err != nil {
		return err
	}
	var categoryName string
	if categoryID != nil {
		cat, err := svc.ds.SoftwareCategory(ctx, *categoryID)
		if err != nil {
			if fleet.IsNotFound(err) {
				return fleet.NewInvalidArgumentError("category_id", fmt.Sprintf("Software category %d does not exist.", *categoryID)).WithStatus(http.StatusBadRequest)
			}
			return err
		}
		hostTeamID := ptr.ValOrZero(host.TeamID)
		if cat.TeamID != hostTeamID {
			return fleet.NewInvalidArgumentError("category_id", fmt.Sprintf("Software category %d does not exist for this host's fleet.", *categoryID)).WithStatus(http.StatusBadRequest)
		}
		categoryName = cat.Name
	}
	query := strings.ToLower(strings.TrimSpace(matchQuery))
	count := uint(0)
	for _, sw := range software {
		if sw == nil {
			continue
		}
		if sw.Status != nil && (*sw.Status == fleet.SoftwareInstalled || *sw.Status == fleet.SoftwareInstallPending || *sw.Status == fleet.SoftwarePending) {
			continue
		}
		if query != "" {
			haystack := strings.ToLower(sw.Name + " " + sw.DisplayName)
			if sw.SoftwarePackage != nil {
				haystack += " " + strings.ToLower(sw.SoftwarePackage.Name)
			}
			if !strings.Contains(haystack, query) {
				continue
			}
		}
		if categoryName != "" {
			found := false
			if sw.SoftwarePackage != nil {
				for _, c := range sw.SoftwarePackage.Categories {
					if c == categoryName {
						found = true
						break
					}
				}
			}
			if sw.AppStoreApp != nil {
				for _, c := range sw.AppStoreApp.Categories {
					if c == categoryName {
						found = true
						break
					}
				}
			}
			if !found {
				continue
			}
		}
		installed, err := svc.installSoftwareTitleForHost(ctx, host, sw.ID, true)
		if err != nil {
			// Titles that cannot be installed on this host (platform, MDM, label
			// scope) are skipped so one unavailable item doesn't block the rest.
			continue
		}
		if installed {
			count++
		}
	}
	if count > 0 && svc.activitySvc != nil {
		act := fleet.ActivityTypeInstalledAllSelfServiceSoftware{
			HostID:                host.ID,
			HostDisplayName:       host.DisplayName(),
			SelfServiceCategoryID: categoryID,
			SoftwareTitlesCount:   count,
		}
		if categoryName != "" {
			act.SelfServiceCategoryName = &categoryName
		}
		if err := svc.NewActivity(ctx, nil, act); err != nil {
			return err
		}
	}
	return nil
}

type fleetDeviceSoftwareUninstallRequest struct {
	Token           string `url:"token"`
	SoftwareTitleID uint   `url:"software_title_id"`
}

func (r *fleetDeviceSoftwareUninstallRequest) deviceAuthToken() string {
	return r.Token
}

type submitDeviceSoftwareUninstallResponse struct {
	Err error `json:"error,omitempty"`
}

func (r submitDeviceSoftwareUninstallResponse) Error() error { return r.Err }
func (r submitDeviceSoftwareUninstallResponse) Status() int  { return http.StatusAccepted }

func submitDeviceSoftwareUninstall(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	host, ok := hostctx.FromContext(ctx)
	if !ok {
		err := ctxerr.Wrap(ctx, fleet.NewAuthRequiredError("internal error: missing host from request context"))
		return submitDeviceSoftwareUninstallResponse{Err: err}, nil
	}

	req := request.(*fleetDeviceSoftwareUninstallRequest)
	if err := svc.UninstallSoftwareTitle(ctx, host.ID, req.SoftwareTitleID); err != nil {
		return submitDeviceSoftwareUninstallResponse{Err: err}, nil
	}

	return submitDeviceSoftwareUninstallResponse{}, nil
}

func (svc *Service) HasSelfServiceSoftwareInstallers(ctx context.Context, host *fleet.Host) (bool, error) {
	alreadyAuthenticated := svc.authz.IsAuthenticatedWith(ctx, authzctx.AuthnDeviceToken) ||
		svc.authz.IsAuthenticatedWith(ctx, authzctx.AuthnDeviceURL)
	if !alreadyAuthenticated {
		if err := svc.authz.Authorize(ctx, host, fleet.ActionRead); err != nil {
			return false, err
		}
	}

	return svc.ds.HasSelfServiceSoftwareInstallers(ctx, host.Platform, host.TeamID)
}

//////////////////////////////////////////////////////////////////////////////
// VPP App Store Apps Batch Install
//////////////////////////////////////////////////////////////////////////////

type batchAssociateAppStoreAppsRequest struct {
	TeamName string                  `json:"-" query:"fleet_name,optional"`
	DryRun   bool                    `json:"-" query:"dry_run,optional"`
	Apps     []fleet.VPPBatchPayload `json:"app_store_apps"`
}

func (b *batchAssociateAppStoreAppsRequest) DecodeBody(ctx context.Context, r io.Reader, u url.Values, c []*x509.Certificate) error {
	if err := json.NewDecoder(r).Decode(b); err != nil {
		var typeErr *json.UnmarshalTypeError
		if errors.As(err, &typeErr) {
			return ctxerr.Wrap(ctx, fleet.NewUserMessageError(fmt.Errorf("Couldn't edit software. %q must be a %s, found %s", typeErr.Field, typeErr.Type.String(), typeErr.Value), http.StatusBadRequest))
		}
	}

	return nil
}

type batchAssociateAppStoreAppsResponse struct {
	Apps []fleet.VPPAppResponse `json:"app_store_apps"`
	// Categories lists the self-service categories the batch's apps reference.
	Categories []string `json:"categories,omitempty"`
	Err        error    `json:"error,omitempty"`
}

func (r batchAssociateAppStoreAppsResponse) Error() error { return r.Err }

func batchAssociateAppStoreAppsEndpoint(ctx context.Context, request any, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*batchAssociateAppStoreAppsRequest)
	apps, categories, err := svc.BatchAssociateVPPApps(ctx, req.TeamName, req.Apps, req.DryRun)
	if err != nil {
		return batchAssociateAppStoreAppsResponse{Err: err}, nil
	}
	return batchAssociateAppStoreAppsResponse{Apps: apps, Categories: categories}, nil
}

func (svc *Service) BatchAssociateVPPApps(ctx context.Context, teamName string, payloads []fleet.VPPBatchPayload, dryRun bool) ([]fleet.VPPAppResponse, []string, error) {
	hasMSStore := false
	for _, p := range payloads {
		if isMicrosoftStorePayload(p) {
			hasMSStore = true
		}
		if p.Platform != "" && p.Platform != fleet.WindowsPlatform && !isMicrosoftStorePayload(p) &&
			softwareInstallerScriptFieldPresent(p.InstallScript, p.UninstallScript, p.PreInstallQuery, p.PostInstallScript) {
			field := firstSoftwareInstallerScriptField(p.InstallScript, p.UninstallScript, p.PreInstallQuery, p.PostInstallScript)
			svc.authz.SkipAuthorization(ctx)
			return nil, nil, fleet.NewInvalidArgumentError("apps", fleet.GitOpsAppStoreAppError(p.AppStoreID, fleet.AppStoreAppScriptFieldUnsupportedMessage(field, p.Platform, true))).WithStatus(http.StatusBadRequest)
		}
	}
	if hasMSStore {
		return svc.batchAssociateMicrosoftStoreApps(ctx, teamName, payloads, dryRun)
	}
	var teamID *uint
	if teamName != "" {
		tm, err := svc.ds.TeamByName(ctx, teamName)
		if err != nil {
			svc.authz.SkipAuthorization(ctx) // so that the proper HTTP status code is returned
			return nil, nil, err
		}
		id := tm.ID
		teamID = &id
	}
	if err := svc.authz.Authorize(ctx, &fleet.VPPApp{TeamID: teamID}, fleet.ActionWrite); err != nil {
		return nil, nil, err
	}
	needsAppleMDM := false
	needsAndroidMDM := false
	for _, p := range payloads {
		if p.Platform == fleet.AndroidPlatform {
			needsAndroidMDM = true
		} else if p.Platform != fleet.WindowsPlatform {
			needsAppleMDM = true
		}
	}
	if needsAndroidMDM {
		androidNotConfigured := fleet.NewInvalidArgumentError("mdm",
			"Android MDM is not enabled. For more information about setting up MDM, please visit https://heretek-ai.github.io/noosphere-site/learn-more-about/how-to-connect-android-enterprise").
			WithStatus(http.StatusBadRequest)
		if err := svc.VerifyMDMAndroidConfigured(ctx); err != nil {
			return nil, nil, androidNotConfigured
		}
		if _, err := svc.ds.GetEnterprise(ctx); err != nil {
			if fleet.IsNotFound(err) {
				svc.authz.SkipAuthorization(ctx)
				return nil, nil, androidNotConfigured
			}
			return nil, nil, ctxerr.Wrap(ctx, err, "get Android enterprise")
		}
	}
	if needsAppleMDM {
		if err := svc.requireAppleMDMForApps(ctx); err != nil {
			return nil, nil, err
		}
	}
	if len(payloads) == 0 {
		if !dryRun {
			changed, err := svc.ds.SetTeamVPPApps(ctx, teamID, []fleet.VPPAppTeam{}, nil)
			if err != nil {
				return nil, nil, err
			}
			if changed {
				if err := svc.recordBatchSetupExperienceActivities(ctx, teamName, teamID, payloads); err != nil {
					return nil, nil, err
				}
			}
		}
		return []fleet.VPPAppResponse{}, nil, nil
	}

	availableTokens, err := svc.teamVPPTokens(ctx, teamID)
	if err != nil {
		return nil, nil, err
	}
	tokenByLocation := make(map[string]*fleet.VPPTokenDB, len(availableTokens))
	for _, tok := range availableTokens {
		tokenByLocation[tok.Location] = tok
	}
	defaultToken := func() (*fleet.VPPTokenDB, error) {
		if len(availableTokens) == 0 {
			return nil, fleet.NewInvalidArgumentError("app_store_apps", "Couldn't associate apps. No VPP token is configured for this fleet.").WithStatus(http.StatusUnprocessableEntity)
		}
		if len(availableTokens) > 1 {
			return nil, fleet.NewInvalidArgumentError("app_store_apps", "Couldn't associate apps. This fleet has more than one VPP token. Please specify a location.").WithStatus(http.StatusUnprocessableEntity)
		}
		return availableTokens[0], nil
	}
	tokenFor := func(location string) (*fleet.VPPTokenDB, error) {
		if location != "" {
			tok, ok := tokenByLocation[location]
			if !ok {
				return nil, fleet.NewInvalidArgumentError("location", fmt.Sprintf("Couldn't associate apps. VPP token %q isn't assigned to this fleet.", location)).WithStatus(http.StatusUnprocessableEntity)
			}
			return tok, nil
		}
		return defaultToken()
	}

	// Resolve token for each payload and group the Adam IDs to fetch metadata.
	type tokenFetch struct {
		token *fleet.VPPTokenDB
		ids   []string
	}
	fetches := map[uint]*tokenFetch{}
	payloadToken := make([]*fleet.VPPTokenDB, len(payloads))
	androidMetadata := map[string]*androidmanagement.Application{}
	for i, p := range payloads {
		if p.AppStoreID == "" {
			return nil, nil, fleet.NewInvalidArgumentError("app_store_id", "app_store_id is required").WithStatus(http.StatusUnprocessableEntity)
		}
		var tok *fleet.VPPTokenDB
		if p.Platform == fleet.AndroidPlatform {
			if err := svc.validateAndroidApplicationIDNotAgent(p.AppStoreID); err != nil {
				return nil, nil, err
			}
			if _, ok := androidMetadata[p.AppStoreID]; !ok {
				meta, err := svc.fetchAndroidAppMetadata(ctx, p.AppStoreID)
				if err != nil {
					return nil, nil, err
				}
				androidMetadata[p.AppStoreID] = meta
			}
			payloadToken[i] = nil
			continue
		}
		if p.Platform == fleet.WindowsPlatform {
			payloadToken[i] = nil
			continue
		}
		var err error
		tok, err = tokenFor(p.Location)
		if err != nil {
			return nil, nil, err
		}
		payloadToken[i] = tok
		f := fetches[tok.ID]
		if f == nil {
			f = &tokenFetch{token: tok}
			fetches[tok.ID] = f
		}
		if !slices.Contains(f.ids, p.AppStoreID) {
			f.ids = append(f.ids, p.AppStoreID)
		}
	}

	type tokenResult struct {
		owned      map[string]struct{}
		metadata   map[string]map[fleet.InstallableDevicePlatform]fleet.VPPApp
		cfgChecked bool
	}
	results := make(map[uint]*tokenResult, len(fetches))
	for id, f := range fetches {
		assets, err := vpp.GetAssets(ctx, f.token.Token, nil)
		if err != nil {
			return nil, nil, ctxerr.Wrap(ctx, err, "getting VPP assets from Apple")
		}
		owned := make(map[string]struct{}, len(assets))
		for _, a := range assets {
			owned[a.AdamID] = struct{}{}
		}
		cfg, err := svc.vppMetadataConfig(ctx)
		if err != nil {
			return nil, nil, err
		}
		meta, err := apple_apps.GetMetadata(f.ids, f.token.CountryCode, f.token.Token, cfg)
		if err != nil {
			return nil, nil, ctxerr.Wrap(ctx, err, "getting VPP app metadata from Apple")
		}
		byID := make(map[string]map[fleet.InstallableDevicePlatform]fleet.VPPApp, len(meta))
		for adamID, m := range meta {
			byID[adamID] = map[fleet.InstallableDevicePlatform]fleet.VPPApp{}
			for platform, app := range apple_apps.ToVPPApps(m) {
				byID[adamID][platform] = app
			}
		}
		results[id] = &tokenResult{owned: owned, metadata: byID, cfgChecked: true}
	}

	type batchVersionKey struct {
		appID       fleet.VPPAppID
		versionName string
	}
	type batchVersionInfo struct {
		names    []string
		hasEmpty bool
		hasNamed bool
	}
	var incoming []fleet.VPPAppTeam
	var vppApps []*fleet.VPPApp
	var allCategories []string
	seenCategory := map[string]struct{}{}
	seenIncoming := map[batchVersionKey]struct{}{}
	versionsByApp := map[fleet.VPPAppID]*batchVersionInfo{}
	recordVersion := func(appID fleet.VPPAppID, rawName, versionName string) {
		info := versionsByApp[appID]
		if info == nil {
			info = &batchVersionInfo{}
			versionsByApp[appID] = info
		}
		if rawName == "" {
			info.hasEmpty = true
		} else {
			info.hasNamed = true
		}
		info.names = append(info.names, versionName)
	}
	for i, p := range payloads {
		if p.Platform == fleet.WindowsPlatform {
			return nil, nil, fleet.NewInvalidArgumentError("platform", fmt.Sprintf("Platform %s requires its store-specific app catalog and isn't available through VPP batch association.", p.Platform.DisplayName())).WithStatus(http.StatusUnprocessableEntity)
		}
		if p.Platform == fleet.AndroidPlatform {
			meta := androidMetadata[p.AppStoreID]
			appID := fleet.VPPAppID{AdamID: p.AppStoreID, Platform: fleet.AndroidPlatform}
			versionName := vppVersionName(p.VersionName)
			key := batchVersionKey{appID: appID, versionName: versionName}
			if _, dup := seenIncoming[key]; dup {
				continue
			}
			seenIncoming[key] = struct{}{}
			recordVersion(appID, p.VersionName, versionName)
			if err := svc.validateVPPConfigString(versionName); err != nil {
				return nil, nil, err
			}
			labelsScope, err := svc.labelsScopeForSoftware(ctx, teamID, p.LabelsIncludeAny, p.LabelsExcludeAny, p.LabelsIncludeAll)
			if err != nil {
				return nil, nil, err
			}
			categories := translateSoftwareCategoryNames(p.Categories)
			if categories == nil {
				// GitOps batch association clears categories when none are listed.
				categories = []string{}
			}
			categoryIDs, err := svc.vppCategoryIDs(ctx, teamID, categories)
			if err != nil {
				return nil, nil, err
			}
			for _, c := range categories {
				if _, ok := seenCategory[c]; !ok {
					seenCategory[c] = struct{}{}
					allCategories = append(allCategories, c)
				}
			}
			var cfg []byte
			if len(p.Configuration) > 0 && string(p.Configuration) != "null" {
				if isAndroidWebAppID(p.AppStoreID) {
					return nil, nil, fleet.NewInvalidArgumentError("configuration", androidWebAppConfigurationReason).WithStatus(http.StatusUnprocessableEntity)
				}
				cfg, err = svc.validateAndroidAppConfiguration(ctx, p.Configuration)
				if err != nil {
					return nil, nil, err
				}
			}
			autoUpdateEnabled, autoUpdateStart, autoUpdateEnd, err := normalizeVPPAutoUpdateConfig(
				fleet.AndroidPlatform, p.AutoUpdateEnabled, p.AutoUpdateStartTime, p.AutoUpdateEndTime,
			)
			if err != nil {
				return nil, nil, err
			}
			displayName := p.DisplayName
			incoming = append(incoming, fleet.VPPAppTeam{
				VPPAppID:            appID,
				SelfService:         true,
				VersionName:         versionName,
				InstallDuringSetup:  p.InstallDuringSetup,
				LabelsIncludeAny:    p.LabelsIncludeAny,
				LabelsExcludeAny:    p.LabelsExcludeAny,
				LabelsIncludeAll:    p.LabelsIncludeAll,
				ValidatedLabels:     labelsScope,
				Categories:          categories,
				CategoryIDs:         categoryIDs,
				DisplayName:         &displayName,
				Configuration:       cfg,
				AutoUpdateEnabled:   autoUpdateEnabled,
				AutoUpdateStartTime: autoUpdateStart,
				AutoUpdateEndTime:   autoUpdateEnd,
			})
			vppApps = append(vppApps, &fleet.VPPApp{
				VPPAppTeam: fleet.VPPAppTeam{
					VPPAppID:    appID,
					VersionName: versionName,
				},
				Name:             meta.Title,
				BundleIdentifier: p.AppStoreID,
				IconURL:          meta.IconUrl,
			})
			continue
		}
		tok := payloadToken[i]
		res := results[tok.ID]
		if _, owned := res.owned[p.AppStoreID]; !owned {
			return nil, nil, fleet.NewInvalidArgumentError("app_store_id", fmt.Sprintf("Couldn't associate app %q. It isn't owned by the %q VPP token.", p.AppStoreID, tok.OrgName)).WithStatus(http.StatusUnprocessableEntity)
		}
		platforms := res.metadata[p.AppStoreID]
		if len(platforms) == 0 {
			return nil, nil, fleet.NewInvalidArgumentError("app_store_id", fmt.Sprintf("Apple did not return metadata for app %q.", p.AppStoreID)).WithStatus(http.StatusUnprocessableEntity)
		}
		selectedPlatforms := make([]fleet.InstallableDevicePlatform, 0, len(platforms))
		if p.Platform != "" {
			if _, ok := platforms[p.Platform]; !ok {
				return nil, nil, fleet.NewInvalidArgumentError("platform", fmt.Sprintf("App %q is not available for %s.", p.AppStoreID, p.Platform.DisplayName())).WithStatus(http.StatusUnprocessableEntity)
			}
			selectedPlatforms = append(selectedPlatforms, p.Platform)
		} else {
			for plat := range platforms {
				selectedPlatforms = append(selectedPlatforms, plat)
			}
			slices.Sort(selectedPlatforms)
		}
		versionName := vppVersionName(p.VersionName)
		if err := svc.validateVPPConfigString(versionName); err != nil {
			return nil, nil, err
		}
		labelsScope, err := svc.labelsScopeForSoftware(ctx, teamID, p.LabelsIncludeAny, p.LabelsExcludeAny, p.LabelsIncludeAll)
		if err != nil {
			return nil, nil, err
		}
		categories := translateSoftwareCategoryNames(p.Categories)
		if categories == nil {
			// GitOps batch association clears categories when none are listed.
			categories = []string{}
		}
		categoryIDs, err := svc.vppCategoryIDs(ctx, teamID, categories)
		if err != nil {
			return nil, nil, err
		}
		for _, c := range categories {
			if _, ok := seenCategory[c]; !ok {
				seenCategory[c] = struct{}{}
				allCategories = append(allCategories, c)
			}
		}
		tokenID := tok.ID
		for _, platform := range selectedPlatforms {
			meta := platforms[platform]
			appID := fleet.VPPAppID{AdamID: p.AppStoreID, Platform: platform}
			key := batchVersionKey{appID: appID, versionName: versionName}
			if _, dup := seenIncoming[key]; dup {
				continue
			}
			seenIncoming[key] = struct{}{}
			recordVersion(appID, p.VersionName, versionName)
			cfg, _, err := decodeVPPConfiguration(platform, p.Configuration)
			if err != nil {
				return nil, nil, err
			}
			if err := svc.validateVPPConfigVitalRefs(ctx, platform, cfg); err != nil {
				return nil, nil, err
			}
			autoUpdateEnabled, autoUpdateStart, autoUpdateEnd, err := normalizeVPPAutoUpdateConfig(
				platform, p.AutoUpdateEnabled, p.AutoUpdateStartTime, p.AutoUpdateEndTime,
			)
			if err != nil {
				return nil, nil, err
			}
			displayName := p.DisplayName
			incoming = append(incoming, fleet.VPPAppTeam{
				VPPAppID:            appID,
				SelfService:         p.SelfService,
				VPPTokenID:          &tokenID,
				VersionName:         versionName,
				InstallDuringSetup:  p.InstallDuringSetup,
				LabelsIncludeAny:    p.LabelsIncludeAny,
				LabelsExcludeAny:    p.LabelsExcludeAny,
				LabelsIncludeAll:    p.LabelsIncludeAll,
				ValidatedLabels:     labelsScope,
				Categories:          categories,
				CategoryIDs:         categoryIDs,
				DisplayName:         &displayName,
				Configuration:       cfg,
				AutoUpdateEnabled:   autoUpdateEnabled,
				AutoUpdateStartTime: autoUpdateStart,
				AutoUpdateEndTime:   autoUpdateEnd,
				InstallScript:       p.InstallScript,
				UninstallScript:     p.UninstallScript,
				PreInstallQuery:     p.PreInstallQuery,
				PostInstallScript:   p.PostInstallScript,
			})
			vppApps = append(vppApps, &fleet.VPPApp{
				VPPAppTeam: fleet.VPPAppTeam{
					VPPAppID:    appID,
					VPPTokenID:  &tokenID,
					VersionName: versionName,
				},
				Name:             meta.Name,
				BundleIdentifier: meta.BundleIdentifier,
				IconURL:          meta.IconURL,
				LatestVersion:    meta.LatestVersion,
				CountryCode:      tok.CountryCode,
			})
		}
	}
	for appID, info := range versionsByApp {
		if info.hasEmpty && info.hasNamed {
			return nil, nil, fleet.NewInvalidArgumentError("apps", "The app has an entry without versions and an entry with versions.").WithStatus(http.StatusUnprocessableEntity)
		}
		if len(info.names) > fleet.MaxAppStoreAppVersions {
			return nil, nil, fleet.NewInvalidArgumentError("apps", fmt.Sprintf("An app can have at most %d versions per fleet.", fleet.MaxAppStoreAppVersions)).WithStatus(http.StatusUnprocessableEntity)
		}
		if appID.Platform == fleet.MacOSPlatform && len(info.names) > 1 {
			return nil, nil, fleet.NewInvalidArgumentError("apps", "macOS App Store apps can only have one version.").WithStatus(http.StatusUnprocessableEntity)
		}
		groups, err := svc.ds.GetDuplicateStringGroupsUnderCollation(ctx, info.names)
		if err != nil {
			return nil, nil, ctxerr.Wrap(ctx, err, "checking duplicate app version names")
		}
		for _, group := range groups {
			if len(group.Indices) < 2 {
				continue
			}
			name := info.names[group.Indices[len(group.Indices)-1]]
			return nil, nil, fleet.NewInvalidArgumentError("apps", fmt.Sprintf("More than one version is named %q.", name)).WithStatus(http.StatusUnprocessableEntity)
		}
	}
	if dryRun {
		return []fleet.VPPAppResponse{}, allCategories, nil
	}
	if err := svc.ds.BatchInsertVPPApps(ctx, vppApps); err != nil {
		return nil, nil, err
	}
	titleIDs := make(map[string]uint, len(vppApps))
	for _, app := range vppApps {
		titleIDs[app.VPPAppID.String()] = app.TitleID
	}
	changed, err := svc.ds.SetTeamVPPApps(ctx, teamID, incoming, titleIDs)
	if err != nil {
		return nil, nil, err
	}
	if changed {
		if err := svc.recordBatchSetupExperienceActivities(ctx, teamName, teamID, payloads); err != nil {
			return nil, nil, err
		}
	}
	apps, err := svc.ds.GetVPPApps(ctx, teamID)
	if err != nil {
		return nil, nil, err
	}
	return apps, allCategories, nil
}

type getInHouseAppManifestRequest struct {
	TitleID uint   `url:"title_id"`
	Token   string `url:"token"`
}

type getInHouseAppManifestResponse struct {
	// Manifest field is used in HijackRender for the response.
	Manifest []byte

	Err error `json:"error,omitempty"`
}

func (r getInHouseAppManifestResponse) Error() error { return r.Err }

func (r getInHouseAppManifestResponse) HijackRender(ctx context.Context, w http.ResponseWriter) {
	// make the browser download the content to a file
	w.Header().Add("Content-Disposition", `attachment; filename="in-house-app-manifest.plist"`)
	// explicitly set the content length before the write, so the caller can
	// detect short writes (if it fails to send the full content properly)
	w.Header().Set("Content-Length", strconv.FormatInt(int64(len(r.Manifest)), 10))
	// this content type will make macos open the profile with the proper application
	w.Header().Set("Content-Type", "application/x-apple-aspen-config; charset=utf-8")
	// prevent detection of content, obey the provided content-type
	w.Header().Set("X-Content-Type-Options", "nosniff")

	if n, err := w.Write(r.Manifest); err != nil {
		logging.WithExtras(ctx, "err", err, "written", n)
	}
}

func getInHouseAppManifestEndpoint(ctx context.Context, request any, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*getInHouseAppManifestRequest)
	manifest, err := svc.GetInHouseAppManifest(ctx, req.TitleID, req.Token)
	if err != nil {
		return &getInHouseAppManifestResponse{Err: err}, nil
	}

	return &getInHouseAppManifestResponse{Manifest: manifest}, nil
}

func (svc *Service) GetInHouseAppManifest(ctx context.Context, titleID uint, token string) ([]byte, error) {
	svc.authz.SkipAuthorization(ctx)
	meta, err := svc.ds.GetInHouseAppInstallTokenMetadata(ctx, token)
	if err != nil {
		if fleet.IsNotFound(err) {
			return nil, fleet.NewUserMessageError(errors.New("in-house app install token is invalid or expired"), http.StatusForbidden)
		}
		return nil, err
	}
	if meta == nil || meta.SoftwareTitleID != titleID {
		return nil, ctxerr.Wrap(ctx, newNotFoundError(), "in-house app install token not found")
	}
	var teamID *uint
	if meta.TeamID != 0 {
		t := meta.TeamID
		teamID = &t
	}
	app, err := svc.ds.GetInHouseAppMetadataByTeamAndTitleID(ctx, teamID, titleID)
	if err != nil {
		return nil, err
	}
	sha, err := hex.DecodeString(app.StorageID)
	if err != nil || len(sha) != sha256.Size {
		return nil, ctxerr.New(ctx, "in-house app has an invalid SHA-256 storage identifier")
	}
	appConfig, err := svc.ds.AppConfig(ctx)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "get app config")
	}
	manifestURL := fmt.Sprintf("%s/api/latest/fleet/software/titles/%d/in_house_app/%s", appConfig.MDMUrl(), titleID, token)
	manifestEndpointURL := fmt.Sprintf("%s/api/latest/fleet/software/titles/%d/in_house_app/manifest/%s", appConfig.MDMUrl(), titleID, token)
	if svc.softwareInstallStore != nil {
		signedURL, signErr := svc.softwareInstallStore.Sign(ctx, app.StorageID, fleet.SoftwareInstallerSignedURLExpiry)
		switch {
		case signErr == nil && signedURL != "":
			manifestURL = signedURL
		case signErr == nil:
			// Preserve the manifest URL when a store accepts Sign but has no
			// signed URL to return.
			manifestURL = manifestEndpointURL
		}
	} else {
		manifestURL = manifestEndpointURL
	}
	manifest := appmanifest.NewFromSha(sha, manifestURL)
	return manifest.Plist()
}

type getInHouseAppPackageRequest struct {
	TitleID uint   `url:"title_id"`
	Token   string `url:"token"`
}

type getInHouseAppPackageResponse struct {
	payload *fleet.DownloadSoftwareInstallerPayload

	Err error `json:"error,omitempty"`
}

func (r getInHouseAppPackageResponse) HijackRender(ctx context.Context, w http.ResponseWriter) {
	w.Header().Set("Content-Length", strconv.Itoa(int(r.payload.Size)))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment;filename="%s"`, r.payload.Filename))

	// OK to just log the error here as writing anything on
	// `http.ResponseWriter` sets the status code to 200 (and it can't be
	// changed.) Clients should rely on matching content-length with the
	// header provided
	if n, err := io.Copy(w, r.payload.Installer); err != nil {
		logging.WithExtras(ctx, "err", err, "bytes_copied", n)
	}
	r.payload.Installer.Close()
}

func (r getInHouseAppPackageResponse) Error() error { return r.Err }

func getInHouseAppPackageEndpoint(ctx context.Context, request any, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*getInHouseAppPackageRequest)
	file, err := svc.GetInHouseAppPackage(ctx, req.TitleID, req.Token)
	if err != nil {
		return &getInHouseAppPackageResponse{Err: err}, nil
	}

	return &getInHouseAppPackageResponse{payload: file}, nil
}

func (svc *Service) GetInHouseAppPackage(ctx context.Context, titleID uint, token string) (*fleet.DownloadSoftwareInstallerPayload, error) {
	svc.authz.SkipAuthorization(ctx)
	meta, err := svc.ds.GetInHouseAppInstallTokenMetadata(ctx, token)
	if err != nil {
		return nil, err
	}
	if meta == nil || meta.SoftwareTitleID != titleID {
		return nil, ctxerr.Wrap(ctx, newNotFoundError(), "in-house app install token not found")
	}
	var teamID *uint
	if meta.TeamID != 0 {
		t := meta.TeamID
		teamID = &t
	}
	app, err := svc.ds.GetInHouseAppMetadataByTeamAndTitleID(ctx, teamID, titleID)
	if err != nil {
		return nil, err
	}
	return svc.downloadInstallerPayload(ctx, app)
}
