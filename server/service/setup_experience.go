package service

import (
	"context"
	"fmt"
	"github.com/Heretek-AI/noosphere/pkg/file"
	"io"
	"mime/multipart"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Heretek-AI/noosphere/server/authz"
	"github.com/Heretek-AI/noosphere/server/contexts/ctxdb"
	"github.com/Heretek-AI/noosphere/server/contexts/ctxerr"
	"github.com/Heretek-AI/noosphere/server/fleet"
	"github.com/Heretek-AI/noosphere/server/ptr"
)

type putSetupExperienceSoftwareRequest struct {
	Platform string `json:"platform"`
	TeamID   uint   `json:"fleet_id"`
	TitleIDs []uint `json:"software_title_ids"`
}

func (r *putSetupExperienceSoftwareRequest) ValidateRequest() error {
	return validateSetupExperiencePlatform(r.Platform)
}

type putSetupExperienceSoftwareResponse struct {
	Err error `json:"error,omitempty"`
}

func (r putSetupExperienceSoftwareResponse) Error() error { return r.Err }

func putSetupExperienceSoftware(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*putSetupExperienceSoftwareRequest)
	platform := transformPlatformForSetupExperience(req.Platform)
	err := svc.SetSetupExperienceSoftware(ctx, platform, req.TeamID, req.TitleIDs)
	if err != nil {
		return &putSetupExperienceSoftwareResponse{Err: err}, nil
	}
	return &putSetupExperienceSoftwareResponse{}, nil
}

func (svc *Service) SetSetupExperienceSoftware(ctx context.Context, platform string, teamID uint, titleIDs []uint) error {
	if err := svc.authz.Authorize(ctx, &fleet.Team{ID: teamID}, fleet.ActionWrite); err != nil {
		return err
	}

	var teamName string
	if teamID != 0 {
		team, err := svc.ds.TeamLite(ctx, teamID)
		if err != nil {
			return ctxerr.Wrap(ctx, err, "get fleet for setup experience software")
		}
		teamName = team.Name
	}

	if titleIDs == nil {
		titleIDs = []uint{}
	}
	if err := svc.ds.SetSetupExperienceSoftwareTitles(ctx, platform, teamID, titleIDs); err != nil {
		return ctxerr.Wrap(ctx, err, "set setup experience software")
	}

	if err := svc.NewActivity(ctx, authz.UserFromContext(ctx), fleet.ActivityEditedSetupExperienceSoftware{
		Platform: platform,
		TeamID:   teamID,
		TeamName: teamName,
	}); err != nil {
		return ctxerr.Wrap(ctx, err, "create edited setup experience software activity")
	}
	return nil
}

type getSetupExperienceSoftwareRequest struct {
	// Platforms can be a comma separated list
	Platforms string `query:"platform,optional"`
	fleet.ListOptions
	TeamID uint `query:"fleet_id"`
}

func (r *getSetupExperienceSoftwareRequest) ValidateRequest() error {
	return validateSetupExperiencePlatform(r.Platforms)
}

type getSetupExperienceSoftwareResponse struct {
	SoftwareTitles []fleet.SoftwareTitleListResult `json:"software_titles"`
	Count          int                             `json:"count"`
	Meta           *fleet.PaginationMetadata       `json:"meta"`
	Err            error                           `json:"error,omitempty"`
}

func (r getSetupExperienceSoftwareResponse) Error() error { return r.Err }

func getSetupExperienceSoftware(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*getSetupExperienceSoftwareRequest)
	platform := transformPlatformListForSetupExperience(req.Platforms)
	titles, count, meta, err := svc.ListSetupExperienceSoftware(ctx, platform, req.TeamID, req.ListOptions)
	if err != nil {
		return &getSetupExperienceSoftwareResponse{Err: err}, nil
	}
	return &getSetupExperienceSoftwareResponse{SoftwareTitles: titles, Count: count, Meta: meta}, nil
}

func (svc *Service) ListSetupExperienceSoftware(ctx context.Context, platform string, teamID uint, opts fleet.ListOptions) ([]fleet.SoftwareTitleListResult, int, *fleet.PaginationMetadata, error) {
	if err := svc.authz.Authorize(ctx, &fleet.Team{ID: teamID}, fleet.ActionRead); err != nil {
		return nil, 0, nil, err
	}
	if teamID != 0 {
		if _, err := svc.ds.TeamLite(ctx, teamID); err != nil {
			return nil, 0, nil, ctxerr.Wrap(ctx, err, "get fleet for setup experience software")
		}
	}

	titles, count, meta, err := svc.ds.ListSetupExperienceSoftwareTitles(ctx, platform, teamID, opts)
	if err != nil {
		return nil, 0, nil, ctxerr.Wrap(ctx, err, "list setup experience software")
	}
	if titles == nil {
		titles = []fleet.SoftwareTitleListResult{}
	}
	return titles, count, meta, nil
}

type getSetupExperienceScriptRequest struct {
	TeamID *uint  `query:"fleet_id,optional"`
	Alt    string `query:"alt,optional"`
}

type getSetupExperienceScriptResponse struct {
	*fleet.Script
	Err error `json:"error,omitempty"`
}

func (r getSetupExperienceScriptResponse) Error() error { return r.Err }

func getSetupExperienceScriptEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*getSetupExperienceScriptRequest)
	downloadRequested := req.Alt == "media"
	// // TODO: do we want to allow end users to specify team_id=0? if so, we'll need convert it to nil here so that we can
	// // use it in the auth layer where team_id=0 is not allowed?
	script, content, err := svc.GetSetupExperienceScript(ctx, req.TeamID, downloadRequested)
	if err != nil {
		return getSetupExperienceScriptResponse{Err: err}, nil
	}

	if downloadRequested {
		return fleet.DownloadFileResponse{
			Content:  content,
			Filename: fmt.Sprintf("%s %s", time.Now().Format(time.DateOnly), script.Name),
		}, nil
	}

	return getSetupExperienceScriptResponse{Script: script}, nil
}

func (svc *Service) GetSetupExperienceScript(ctx context.Context, teamID *uint, withContent bool) (*fleet.Script, []byte, error) {
	if err := svc.authz.Authorize(ctx, &fleet.Script{TeamID: teamID}, fleet.ActionRead); err != nil {
		return nil, nil, err
	}
	script, err := svc.ds.GetSetupExperienceScript(ctx, teamID)
	if err != nil {
		return nil, nil, ctxerr.Wrap(ctx, err, "get setup experience script")
	}
	if !withContent {
		return script, nil, nil
	}
	contents, err := svc.ds.GetAnyScriptContents(ctx, script.ScriptContentID)
	if err != nil {
		return nil, nil, ctxerr.Wrap(ctx, err, "get setup experience script contents")
	}
	return script, contents, nil
}

type setSetupExperienceScriptRequest struct {
	TeamID *uint
	Script *multipart.FileHeader
}

func (setSetupExperienceScriptRequest) DecodeRequest(ctx context.Context, r *http.Request) (interface{}, error) {
	var decoded setSetupExperienceScriptRequest

	err := parseMultipartForm(r)
	if err != nil {
		return nil, &fleet.BadRequestError{
			Message:     "failed to parse multipart form",
			InternalErr: err,
		}
	}

	val := r.Form["fleet_id"]
	if len(val) > 0 {
		fleetID, err := strconv.ParseUint(val[0], 10, 64)
		if err != nil {
			return nil, &fleet.BadRequestError{Message: fmt.Sprintf("failed to decode fleet_id in multipart form: %s", err.Error())}
		}
		// // TODO: do we want to allow end users to specify team_id=0? if so, we'll need to convert it to nil here so that we can
		// // use it in the auth layer where team_id=0 is not allowed?
		decoded.TeamID = ptr.Uint(uint(fleetID)) // nolint:gosec // ignore G115
	}

	fhs, ok := r.MultipartForm.File["script"]
	if !ok || len(fhs) < 1 {
		return nil, &fleet.BadRequestError{Message: "no file headers for script"}
	}
	decoded.Script = fhs[0]

	return &decoded, nil
}

type setSetupExperienceScriptResponse struct {
	Err error `json:"error,omitempty"`
}

func (r setSetupExperienceScriptResponse) Error() error { return r.Err }

func setSetupExperienceScriptEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*setSetupExperienceScriptRequest)

	scriptFile, err := req.Script.Open()
	if err != nil {
		return setSetupExperienceScriptResponse{Err: err}, nil
	}
	defer scriptFile.Close()

	if err := svc.SetSetupExperienceScript(ctx, req.TeamID, filepath.Base(req.Script.Filename), scriptFile); err != nil {
		return setSetupExperienceScriptResponse{Err: err}, nil
	}

	return setSetupExperienceScriptResponse{}, nil
}

func (svc *Service) SetSetupExperienceScript(ctx context.Context, teamID *uint, name string, r io.Reader) error {
	if err := svc.authz.Authorize(ctx, &fleet.Script{TeamID: teamID}, fleet.ActionWrite); err != nil {
		return err
	}
	if r == nil {
		return ctxerr.Wrap(ctx, fleet.NewInvalidArgumentError("script", "script file is required"))
	}
	contents, err := io.ReadAll(r)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "read setup experience script")
	}
	script := &fleet.Script{
		TeamID:         teamID,
		Name:           name,
		ScriptContents: file.Dos2UnixNewlines(string(contents)),
	}
	if err := fleet.ValidateEmbeddedSecretsAndCustomHostVitals(ctx, svc.ds, []string{script.ScriptContents}); err != nil {
		return fleet.NewInvalidArgumentError("script", err.Error())
	}
	if err := fleet.ValidateFleetVariablesInScript(script.ScriptContents); err != nil {
		return err
	}
	if err := script.ValidateNewScript(); err != nil {
		return fleet.NewInvalidArgumentError("script", err.Error())
	}
	changed, err := svc.ds.SetSetupExperienceScript(ctx, script)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "set setup experience script")
	}
	if changed && svc.activitySvc != nil {
		teamName, err := svc.softwareInstallerTeamName(ctx, teamID)
		if err != nil {
			return err
		}
		if err := svc.NewActivity(ctx, authz.UserFromContext(ctx), fleet.ActivityCreatedSetupExperienceScript{
			FleetID:    activityTeamID(teamID),
			FleetName:  teamName,
			ScriptName: script.Name,
		}); err != nil {
			return ctxerr.Wrap(ctx, err, "create activity for created setup experience script")
		}
	}
	return nil
}

type deleteSetupExperienceScriptRequest struct {
	TeamID *uint `query:"fleet_id,optional"`
}

type deleteSetupExperienceScriptResponse struct {
	Err error `json:"error,omitempty"`
}

func (r deleteSetupExperienceScriptResponse) Error() error { return r.Err }

func deleteSetupExperienceScriptEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*deleteSetupExperienceScriptRequest)
	// // TODO: do we want to allow end users to specify team_id=0? if so, we'll need convert it to nil here so that we can
	// // use it in the auth layer where team_id=0 is not allowed?
	if err := svc.DeleteSetupExperienceScript(ctx, req.TeamID); err != nil {
		return deleteSetupExperienceScriptResponse{Err: err}, nil
	}

	return deleteSetupExperienceScriptResponse{}, nil
}

func (svc *Service) DeleteSetupExperienceScript(ctx context.Context, teamID *uint) error {
	if err := svc.authz.Authorize(ctx, &fleet.Script{TeamID: teamID}, fleet.ActionWrite); err != nil {
		return err
	}
	existing, err := svc.ds.GetSetupExperienceScript(ctx, teamID)
	if err != nil {
		if fleet.IsNotFound(err) {
			return nil
		}
		return ctxerr.Wrap(ctx, err, "get setup experience script")
	}
	if err := svc.ds.DeleteSetupExperienceScript(ctx, teamID); err != nil {
		return ctxerr.Wrap(ctx, err, "delete setup experience script")
	}
	if svc.activitySvc != nil {
		teamName, err := svc.softwareInstallerTeamName(ctx, teamID)
		if err != nil {
			return err
		}
		if err := svc.NewActivity(ctx, authz.UserFromContext(ctx), fleet.ActivityDeletedSetupExperienceScript{
			FleetID:    activityTeamID(teamID),
			FleetName:  teamName,
			ScriptName: existing.Name,
		}); err != nil {
			return ctxerr.Wrap(ctx, err, "create activity for deleted setup experience script")
		}
	}
	return nil
}

func (svc *Service) SetupExperienceNextStep(ctx context.Context, host *fleet.Host) (bool, error) {
	// Internal server-driven flow; no user auth.
	svc.authz.SkipAuthorization(ctx)
	if host == nil {
		return false, ctxerr.New(ctx, "nil host for setup experience")
	}
	if !fleet.IsSetupExperienceSupported(host.Platform) {
		return true, nil
	}
	hostUUID, err := fleet.HostUUIDForSetupExperience(host)
	if err != nil {
		return false, ctxerr.Wrap(ctx, err, "get host UUID for setup experience")
	}
	teamID := ptr.ValOrZero(host.TeamID)
	statuses, err := svc.ds.ListSetupExperienceResultsByHostUUID(ctx, hostUUID, teamID)
	if err != nil {
		return false, ctxerr.Wrap(ctx, err, "list setup experience status results")
	}
	if len(statuses) == 0 {
		return true, nil
	}

	for _, status := range statuses {
		if status.Status == fleet.SetupExperienceStatusCancelled {
			continue
		}
		if err := status.IsValid(); err != nil {
			return false, ctxerr.Wrap(ctx, err, "invalid setup experience status row")
		}
		if status.Status == fleet.SetupExperienceStatusSuccess || status.Status == fleet.SetupExperienceStatusFailure {
			continue
		}
		if status.Status == fleet.SetupExperienceStatusRunning {
			// A script result can be saved without its step status being updated (for
			// example when the result request fails after persisting). Reconcile it on
			// the next poll so the setup experience can advance.
			if status.ScriptExecutionID != nil {
				hsr, err := svc.ds.GetHostScriptExecutionResult(ctx, *status.ScriptExecutionID)
				if err != nil && !fleet.IsNotFound(err) {
					return false, ctxerr.Wrap(ctx, err, "get saved setup experience script result")
				}
				if err == nil && hsr != nil && hsr.ExitCode != nil {
					updated, err := maybeUpdateSetupExperienceStatus(ctx, svc.ds, fleet.SetupExperienceScriptResult{
						HostUUID:    hostUUID,
						ExecutionID: *status.ScriptExecutionID,
						ExitCode:    int(*hsr.ExitCode),
					}, svc.NewActivity)
					if err != nil {
						return false, ctxerr.Wrap(ctx, err, "update saved setup experience script status")
					}
					if updated {
						return false, nil
					}
				}
			}
			return false, nil
		}

		// Pending item. If an execution was already recorded (e.g. a
		// previous attempt persisted it before marking running), just move
		// it to running.
		if status.HostSoftwareInstallsExecutionID != nil || status.NanoCommandUUID != nil || status.ScriptExecutionID != nil {
			status.Status = fleet.SetupExperienceStatusRunning
			if err := svc.ds.UpdateSetupExperienceStatusResult(ctx, status); err != nil {
				return false, ctxerr.Wrap(ctx, err, "mark setup experience step running")
			}
			return false, nil
		}

		started, err := svc.startSetupExperienceStep(ctx, host, teamID, status)
		if err != nil {
			return false, err
		}
		if started {
			return false, nil
		}
		// The step was skipped (e.g. policy gate passed) and marked terminal;
		// stop here so the next poll advances to the following step.
		return false, nil
	}
	return true, nil
}

// startSetupExperienceStep queues one pending setup experience item and
// updates its status row. It returns true when the item was queued (status
// running) or marked failed/skipped, false when it was left pending.
func (svc *Service) startSetupExperienceStep(
	ctx context.Context,
	host *fleet.Host,
	teamID uint,
	status *fleet.SetupExperienceStatusResult,
) (bool, error) {
	switch {
	case status.SoftwareInstallerID != nil:
		if status.PolicyGated && (host.Platform == "windows" || fleet.IsLinux(host.Platform)) {
			policyIDs, err := svc.ds.GetSetupExperiencePolicyIDsForInstaller(ctx, *status.SoftwareInstallerID)
			if err != nil {
				return false, ctxerr.Wrap(ctx, err, "get setup experience gating policies")
			}
			if len(policyIDs) > 0 {
				allPass := true
				anyFail := false
				for _, policyID := range policyIDs {
					res, err := svc.ds.GetSetupExperiencePolicyResult(ctx, host.ID, policyID, host.LastEnrolledAt)
					if err != nil {
						return false, ctxerr.Wrap(ctx, err, "get setup experience policy result")
					}
					if res == nil {
						allPass = false
						continue
					}
					if !*res {
						anyFail = true
						break
					}
				}
				if !anyFail && allPass {
					status.Status = fleet.SetupExperienceStatusSuccess
					if err := svc.ds.UpdateSetupExperienceStatusResult(ctx, status); err != nil {
						return false, ctxerr.Wrap(ctx, err, "mark skipped setup experience step success")
					}
					return true, nil
				}
				if !anyFail {
					// Still waiting for fresh policy results.
					return false, nil
				}
			}
		}
		execID, err := svc.ds.InsertSoftwareInstallRequest(ctx, host.ID, *status.SoftwareInstallerID, fleet.HostSoftwareInstallOptions{
			ForSetupExperience: true,
		})
		if err != nil {
			if err := svc.markSetupExperienceStepFailed(ctx, host, status, err); err != nil {
				return false, err
			}
			return true, nil
		}
		status.HostSoftwareInstallsExecutionID = &execID
		status.Status = fleet.SetupExperienceStatusRunning
		if err := svc.ds.UpdateSetupExperienceStatusResult(ctx, status); err != nil {
			return false, ctxerr.Wrap(ctx, err, "update setup experience software status")
		}
		return true, nil

	case status.VPPAppTeamID != nil:
		if status.SoftwareTitleID == nil {
			if err := svc.markSetupExperienceStepFailed(ctx, host, status, fmt.Errorf("missing software title ID for VPP app")); err != nil {
				return false, err
			}
			return true, nil
		}
		// Windows Microsoft Store apps are delivered by fleetd using a host
		// software install execution ID, not an MDM command.
		if status.VPPAppPlatform != nil && *status.VPPAppPlatform == string(fleet.WindowsPlatform) {
			if err := svc.ds.ResetNonPolicyStoreAppInstallAttempts(ctx, host.ID, *status.VPPAppTeamID); err != nil {
				if markErr := svc.markSetupExperienceStepFailed(ctx, host, status, err); markErr != nil {
					return false, markErr
				}
				return true, nil
			}
			execID, err := svc.ds.InsertMicrosoftStoreAppInstallRequest(ctx, host.ID, *status.VPPAppTeamID, fleet.HostSoftwareInstallOptions{
				ForSetupExperience: true,
			})
			if err != nil {
				if err := svc.markSetupExperienceStepFailed(ctx, host, status, err); err != nil {
					return false, err
				}
				return true, nil
			}
			status.HostSoftwareInstallsExecutionID = &execID
			status.Status = fleet.SetupExperienceStatusRunning
			if err := svc.ds.UpdateSetupExperienceStatusResult(ctx, status); err != nil {
				return false, ctxerr.Wrap(ctx, err, "update setup experience store app status")
			}
			return true, nil
		}
		appID, err := status.VPPAppID()
		if err != nil {
			if err := svc.markSetupExperienceStepFailed(ctx, host, status, err); err != nil {
				return false, err
			}
			return true, nil
		}
		vppApp := &fleet.VPPApp{
			TitleID: *status.SoftwareTitleID,
			VPPAppTeam: fleet.VPPAppTeam{
				VPPAppID:   *appID,
				AppTeamID:  *status.VPPAppTeamID,
				VPPTokenID: status.VPPAppVPPTokenID,
			},
		}
		// Platform is promoted from VPPAppID, but set explicitly for clarity in
		// downstream code that reads VPPApp.Platform.
		vppApp.Platform = appID.Platform
		commandUUID, err := svc.InstallVPPAppPostValidation(ctx, host, vppApp, fleet.HostSoftwareInstallOptions{
			ForSetupExperience: true,
		})
		if err != nil {
			if err := svc.markSetupExperienceStepFailed(ctx, host, status, err); err != nil {
				return false, err
			}
			return true, nil
		}
		status.NanoCommandUUID = &commandUUID
		status.Status = fleet.SetupExperienceStatusRunning
		if err := svc.ds.UpdateSetupExperienceStatusResult(ctx, status); err != nil {
			return false, ctxerr.Wrap(ctx, err, "update setup experience VPP app status")
		}
		return true, nil

	case status.InHouseAppID != nil:
		if status.SoftwareTitleID == nil {
			if err := svc.markSetupExperienceStepFailed(ctx, host, status, fmt.Errorf("missing software title ID for in-house app")); err != nil {
				return false, err
			}
			return true, nil
		}
		commandUUID, err := svc.InstallInHouseAppForSetupExperience(ctx, host, *status.InHouseAppID, *status.SoftwareTitleID)
		if err != nil {
			if err := svc.markSetupExperienceStepFailed(ctx, host, status, err); err != nil {
				return false, err
			}
			return true, nil
		}
		status.NanoCommandUUID = &commandUUID
		status.Status = fleet.SetupExperienceStatusRunning
		if err := svc.ds.UpdateSetupExperienceStatusResult(ctx, status); err != nil {
			return false, ctxerr.Wrap(ctx, err, "update setup experience in-house app status")
		}
		return true, nil

	case status.SetupExperienceScriptID != nil:
		script, err := svc.ds.GetSetupExperienceScriptByID(ctx, *status.SetupExperienceScriptID)
		if err != nil {
			if err := svc.markSetupExperienceStepFailed(ctx, host, status, err); err != nil {
				return false, err
			}
			return true, nil
		}
		scriptID := script.ID
		result, err := svc.ds.NewHostScriptExecutionRequest(ctx, &fleet.HostScriptRequestPayload{
			HostID:                  host.ID,
			TeamID:                  teamID,
			ScriptContentID:         script.ScriptContentID,
			ScriptName:              script.Name,
			SetupExperienceScriptID: &scriptID,
		})
		if err != nil {
			if err := svc.markSetupExperienceStepFailed(ctx, host, status, err); err != nil {
				return false, err
			}
			return true, nil
		}
		execID := result.ExecutionID
		status.ScriptExecutionID = &execID
		status.Status = fleet.SetupExperienceStatusRunning
		if err := svc.ds.UpdateSetupExperienceStatusResult(ctx, status); err != nil {
			return false, ctxerr.Wrap(ctx, err, "update setup experience script status")
		}
		return true, nil
	}
	return false, nil
}

func (svc *Service) markSetupExperienceStepFailed(ctx context.Context, host *fleet.Host, status *fleet.SetupExperienceStatusResult, cause error) error {
	msg := ""
	if cause != nil {
		msg = cause.Error()
	}
	if len(msg) > 255 {
		msg = msg[:255]
	}
	status.Status = fleet.SetupExperienceStatusFailure
	status.Error = &msg
	if err := svc.ds.UpdateSetupExperienceStatusResult(ctx, status); err != nil {
		return ctxerr.Wrap(ctx, err, "mark setup experience step failed")
	}
	if err := maybeCancelPendingSetupExperienceSteps(ctx, svc.ds, host, svc.NewActivity); err != nil {
		return ctxerr.Wrap(ctx, err, "handle required software failure")
	}
	return nil
}

func (svc *Service) IsAllSetupExperienceSoftwareRequired(ctx context.Context, host *fleet.Host) (bool, error) {
	return isAllSetupExperienceSoftwareRequired(ctx, svc.ds, host)
}

func isAllSetupExperienceSoftwareRequired(ctx context.Context, ds fleet.Datastore, host *fleet.Host) (bool, error) {
	// Only macOS and Windows support canceling setup if software fails.
	if host.Platform != "darwin" && host.Platform != "windows" {
		return false, nil
	}

	teamID := host.TeamID
	if teamID == nil || *teamID == 0 {
		ac, err := ds.AppConfig(ctx)
		if err != nil {
			return false, ctxerr.Wrap(ctx, err, "getting app config")
		}
		if host.Platform == "windows" {
			return ac.MDM.MacOSSetup.RequireAllSoftwareWindows, nil
		}
		return ac.MDM.MacOSSetup.RequireAllSoftware, nil
	}

	team, err := ds.TeamLite(ctx, *teamID)
	if err != nil {
		return false, ctxerr.Wrap(ctx, err, "load team")
	}
	if host.Platform == "windows" {
		return team.Config.MDM.MacOSSetup.RequireAllSoftwareWindows, nil
	}
	return team.Config.MDM.MacOSSetup.RequireAllSoftware, nil
}

func (svc *Service) MaybeCancelPendingSetupExperienceSteps(ctx context.Context, host *fleet.Host) error {
	return maybeCancelPendingSetupExperienceSteps(ctx, svc.ds, host, svc.NewActivity)
}

func maybeCancelPendingSetupExperienceSteps(ctx context.Context, ds fleet.Datastore, host *fleet.Host, newActivityFn fleet.NewActivityFunc) error {
	// Only macOS and Windows support canceling setup experience steps.
	if host.Platform != "darwin" && host.Platform != "windows" {
		return nil
	}

	requireAllSoftware, err := isAllSetupExperienceSoftwareRequired(ctx, ds, host)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "checking if all software is required")
	}
	if !requireAllSoftware {
		return nil
	}

	// Gate the cancel cascade on the host being actively in a Fleet-tracked ESP. The authoritative
	// signal is mdm_windows_enrollments.awaiting_configuration: it transitions to Pending only when
	// the device enrolls via WindowsMDMEnrollTypeAutomatic while the device is in OOBE, advances to Active once ESP commands are enqueued, and returns to
	// None on completion/failure/timeout. All non-ESP enrollment paths stay at None, which is
	// exactly the set of cases that must skip the cancellation cascade and activity emission:
	//   - post-OOBE BYOD via work/school account in Settings
	//   - post-OOBE manual orbit install that triggers programmatic Windows MDM enrollment
	//   - post-OOBE manual orbit install with no Windows MDM at all (no enrollment row)
	//   - any host that previously completed/timed-out ESP
	//
	// The primary lookup is keyed on mdm_windows_enrollments.host_uuid, which osquery's
	// directIngestMDMDeviceIDWindows populates lazily on its first poll after enrollment. A
	// fast-failing install can race that ingest, so when the primary lookup misses we fall back
	// to the most-recent unlinked enrollment whose device_name matches host.ComputerName. Without
	// the fallback an OOBE host that fails an install before osquery links the enrollment would
	// be misread as having no MDM enrollment and would skip cancellation when it should fire.
	// Follow-up bug: https://github.com/fleetdm/fleet/issues/45380
	if host.Platform == "windows" {
		var awaiting fleet.WindowsMDMAwaitingConfiguration
		state, err := ds.GetMDMWindowsHostConfigState(ctx, host.UUID)
		if err != nil && !fleet.IsNotFound(err) {
			return ctxerr.Wrap(ctx, err, "load windows host config state for setup-experience cancel gate")
		}
		if state != nil {
			awaiting = state.AwaitingConfiguration
		}
		if fleet.IsNotFound(err) && host.ComputerName != "" {
			device, err := ds.MDMWindowsGetUnlinkedEnrolledDeviceWithDeviceName(ctx, host.ComputerName)
			if err != nil && !fleet.IsNotFound(err) {
				return ctxerr.Wrap(ctx, err, "load windows enrollment by device name for awaiting_configuration fallback")
			}
			if device != nil {
				awaiting = device.AwaitingConfiguration
			}
		}
		if awaiting != fleet.WindowsMDMAwaitingConfigurationPending &&
			awaiting != fleet.WindowsMDMAwaitingConfigurationActive {
			// Windows zero-touch setup follows a programmatic enrollment, which leaves awaiting_configuration at None. A
			// sign-in that just ended the hold may not be on a replica yet.
			zt, err := ds.GetWindowsZeroTouchHost(ctxdb.RequirePrimary(ctx, true), host.ID)
			if err != nil && !fleet.IsNotFound(err) {
				return ctxerr.Wrap(ctx, err, "get windows zero-touch host for setup-experience cancel gate")
			}
			if zt == nil || zt.Status != fleet.WindowsZeroTouchSettingUp {
				return nil
			}
		}
	}
	hostUUID, err := fleet.HostUUIDForSetupExperience(host)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "failed to get host's UUID for the setup experience")
	}
	// The caller just saved the failed result, which a replica may not have yet.
	statuses, err := ds.ListSetupExperienceResultsByHostUUID(ctxdb.RequirePrimary(ctx, true), hostUUID, ptr.ValOrZero(host.TeamID))
	if err != nil {
		return ctxerr.Wrap(ctx, err, "retrieving setup experience status results for next step")
	}

	for _, status := range statuses {
		if err := status.IsValid(); err != nil {
			return ctxerr.Wrap(ctx, err, "invalid row")
		}
		if status.Status != fleet.SetupExperienceStatusPending && status.Status != fleet.SetupExperienceStatusRunning {
			continue
		}
		// Cancel any upcoming software installs, vpp installs or script runs.
		var executionID string
		switch {
		case status.HostSoftwareInstallsExecutionID != nil:
			executionID = *status.HostSoftwareInstallsExecutionID
		case status.NanoCommandUUID != nil:
			executionID = *status.NanoCommandUUID
		case status.ScriptExecutionID != nil:
			executionID = *status.ScriptExecutionID
		default:
			continue
		}
		if _, err := ds.CancelHostUpcomingActivity(ctx, host.ID, executionID); err != nil {
			return ctxerr.Wrap(ctx, err, "cancelling upcoming setup experience activity")
		}
	}
	// Cancel any pending setup experience steps for the host in the database.
	if err := ds.CancelPendingSetupExperienceSteps(ctx, hostUUID); err != nil {
		return ctxerr.Wrap(ctx, err, "cancelling pending setup experience steps")
	}

	// Emit the canceled_setup_experience activity once at cancellation time.
	// Find the software item that failed and triggered this cancellation from the
	// already-loaded statuses (no extra DB call).
	if newActivityFn != nil {
		for _, s := range statuses {
			if s.Status == fleet.SetupExperienceStatusFailure && s.IsForSoftware() {
				var softwareDisplayName *string
				if s.SoftwareTitleID != nil {
					// Best-effort lookup: if the display-name query fails, emit the
					// activity with the raw title. The activity still records
					// correctly; the FE falls back to `software_title`.
					dn, _ := ds.GetSoftwareTitleDisplayName(ctx, host.TeamID, *s.SoftwareTitleID)
					softwareDisplayName = dn
				}
				if err := newActivityFn(ctx, nil, fleet.ActivityTypeCanceledSetupExperience{
					HostID:              host.ID,
					HostDisplayName:     host.DisplayName(),
					SoftwareTitle:       s.Name,
					SoftwareDisplayName: ptr.ValOrZero(softwareDisplayName),
					SoftwareTitleID:     ptr.ValOrZero(s.SoftwareTitleID),
				}); err != nil {
					return ctxerr.Wrap(ctx, err, "creating canceled setup experience activity")
				}
				break
			}
		}
	}

	return nil
}

// maybeUpdateSetupExperienceStatus attempts to update the status of a setup experience result in
// the database. If the given result is of a supported type (namely SetupExperienceScriptResult,
// SetupExperienceSoftwareInstallResult, and SetupExperienceVPPInstallResult), it returns a boolean
// indicating whether the datastore was updated and an error if one occurred. If the result is not of a
// supported type, it returns false and an error indicated that the type is not supported.
// The datastore will only be updated if the given result status is a terminal status.
func maybeUpdateSetupExperienceStatus(ctx context.Context, ds fleet.Datastore, result any, newActivityFn fleet.NewActivityFunc) (bool, error) {
	var updated bool
	var err error
	var status fleet.SetupExperienceStatusResultStatus
	var hostUUID string
	switch v := result.(type) {
	case fleet.SetupExperienceScriptResult:
		status = v.SetupExperienceStatus()
		if !status.IsValid() {
			return false, fmt.Errorf("invalid status: %s", status)
		} else if !status.IsTerminalStatus() {
			return false, nil
		}
		return ds.MaybeUpdateSetupExperienceScriptStatus(ctx, v.HostUUID, v.ExecutionID, status)

	case fleet.SetupExperienceSoftwareInstallResult:
		status = v.SetupExperienceStatus()
		hostUUID = v.HostUUID
		if !status.IsValid() {
			return false, fmt.Errorf("invalid status: %s", status)
		} else if !status.IsTerminalStatus() {
			return false, nil
		}
		updated, err = ds.MaybeUpdateSetupExperienceSoftwareInstallStatus(ctx, v.HostUUID, v.ExecutionID, status)

	case fleet.SetupExperienceVPPInstallResult:
		// NOTE: this case is also implemented in the CommandAndReportResults method of
		// MDMAppleCheckinAndCommandService
		status = v.SetupExperienceStatus()
		hostUUID = v.HostUUID
		if !status.IsValid() {
			return false, fmt.Errorf("invalid status: %s", status)
		} else if !status.IsTerminalStatus() {
			return false, nil
		}
		updated, err = ds.MaybeUpdateSetupExperienceVPPStatus(ctx, v.HostUUID, v.CommandUUID, status)

	default:
		return false, fmt.Errorf("unsupported result type: %T", result)
	}

	// For software / vpp installs, if we updated the status to failure and the host is macOS,
	// we may need to cancel the rest of the setup experience.
	if updated && err == nil && status == fleet.SetupExperienceStatusFailure {
		// Look up the host by UUID to get its platform and team.
		hostID, getHostUUIDErr := ds.HostIDBySetupExperienceUUID(ctx, hostUUID)
		if getHostUUIDErr != nil {
			return updated, fmt.Errorf("getting host by UUID: %w", getHostUUIDErr)
		}
		host, getHostErr := ds.Host(ctx, hostID)
		if getHostErr != nil {
			return updated, fmt.Errorf("getting host: %w", getHostErr)
		}
		cancelErr := maybeCancelPendingSetupExperienceSteps(ctx, ds, host, newActivityFn)
		if cancelErr != nil {
			return updated, fmt.Errorf("cancel setup experience after software install failure: %w", cancelErr)
		}
	}
	return updated, err
}

func validateSetupExperiencePlatform(platforms string) error {
	for platform := range strings.SplitSeq(platforms, ",") {
		if platform != "" && !slices.Contains(fleet.SetupExperienceSupportedPlatforms, platform) {
			quotedPlatforms := strings.Join(fleet.SetupExperienceSupportedPlatforms, "\", \"")
			quotedPlatforms = fmt.Sprintf("\"%s\"", quotedPlatforms)
			return badRequestf("platform %q unsupported, platform must be one of %s", platform, quotedPlatforms)
		}
	}
	return nil
}

func transformPlatformForSetupExperience(platform string) string {
	if platform == "" || platform == "macos" {
		return "darwin"
	}
	return platform
}

func transformPlatformListForSetupExperience(platforms string) string {
	if platforms == "" {
		return "darwin"
	}
	return strings.ReplaceAll(platforms, "macos", "darwin")
}

// setupExperienceAppleProfiles returns the delivery status of the host's Apple
// configuration profiles and declarations for the setup experience payload.
func (svc *Service) setupExperienceAppleProfiles(ctx context.Context, host *fleet.Host) ([]*fleet.SetupExperienceConfigurationProfileResult, error) {
	profiles, err := svc.ds.GetHostMDMAppleProfiles(ctx, host.UUID)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "get host Apple profiles for setup experience")
	}
	results := make([]*fleet.SetupExperienceConfigurationProfileResult, 0, len(profiles))
	for i := range profiles {
		prof := &profiles[i]
		if prof.OperationType == fleet.MDMOperationTypeRemove {
			continue
		}
		status := fleet.MDMDeliveryPending
		if prof.Status != nil {
			status = *prof.Status
		}
		results = append(results, &fleet.SetupExperienceConfigurationProfileResult{
			ProfileUUID: prof.ProfileUUID,
			Name:        prof.Name,
			Status:      status,
		})
	}
	return results, nil
}

// setupExperienceBootstrapPackage returns the status of the team's macOS
// bootstrap package installation for this host, or nil when none is configured.
func (svc *Service) setupExperienceBootstrapPackage(ctx context.Context, host *fleet.Host) (*fleet.SetupExperienceBootstrapPackageResult, error) {
	teamID := ptr.ValOrZero(host.TeamID)
	meta, err := svc.ds.GetMDMAppleBootstrapPackageMeta(ctx, teamID)
	if err != nil {
		if fleet.IsNotFound(err) {
			return nil, nil
		}
		return nil, ctxerr.Wrap(ctx, err, "get bootstrap package metadata for setup experience")
	}
	status := fleet.MDMBootstrapPackagePending
	if cmdUUID, err := svc.ds.GetHostBootstrapPackageCommand(ctx, host.UUID); err == nil && cmdUUID != "" {
		results, err := svc.ds.GetMDMAppleCommandResults(ctx, cmdUUID, host.UUID)
		if err != nil && !fleet.IsNotFound(err) {
			return nil, ctxerr.Wrap(ctx, err, "get bootstrap package command results")
		}
		if len(results) > 0 {
			switch results[0].Status {
			case fleet.MDMAppleStatusAcknowledged:
				status = fleet.MDMBootstrapPackageInstalled
			case fleet.MDMAppleStatusError, fleet.MDMAppleStatusCommandFormatError:
				status = fleet.MDMBootstrapPackageFailed
			}
		}
	} else if err != nil && !fleet.IsNotFound(err) {
		return nil, ctxerr.Wrap(ctx, err, "get bootstrap package command")
	}
	return &fleet.SetupExperienceBootstrapPackageResult{Name: meta.Name, Status: status}, nil
}

// setupExperienceAccountConfiguration returns the status of the optional
// AccountConfiguration (SSO/managed local account) command, or nil if none was
// sent to the host.
func (svc *Service) setupExperienceAccountConfiguration(ctx context.Context, host *fleet.Host) (*fleet.SetupExperienceAccountConfigurationResult, error) {
	adminFilter := fleet.TeamFilter{User: &fleet.User{GlobalRole: ptr.String(fleet.RoleAdmin)}}
	cmds, _, _, err := svc.ds.ListMDMCommands(ctx, adminFilter, &fleet.MDMCommandListOptions{
		ListOptions: fleet.ListOptions{PerPage: 1},
		Filters: fleet.MDMCommandFilters{
			HostIdentifier: host.UUID,
			RequestType:    fleet.AccountConfigurationCmdName,
		},
	})
	if err != nil {
		if fleet.IsNotFound(err) {
			return nil, nil
		}
		return nil, ctxerr.Wrap(ctx, err, "list AccountConfiguration commands for setup experience")
	}
	if len(cmds) == 0 {
		return nil, nil
	}
	cmdUUID := cmds[0].CommandUUID
	status := fleet.MDMDeliveryPending
	results, err := svc.ds.GetMDMAppleCommandResults(ctx, cmdUUID, host.UUID)
	if err != nil && !fleet.IsNotFound(err) {
		return nil, ctxerr.Wrap(ctx, err, "get AccountConfiguration command results")
	}
	if len(results) > 0 {
		switch results[0].Status {
		case fleet.MDMAppleStatusAcknowledged:
			status = fleet.MDMDeliveryVerified
		case fleet.MDMAppleStatusError, fleet.MDMAppleStatusCommandFormatError:
			status = fleet.MDMDeliveryFailed
		}
	}
	return &fleet.SetupExperienceAccountConfigurationResult{
		CommandUUID: cmdUUID,
		Status:      string(status),
	}, nil
}

// setupExperienceManualReleaseEnabled reports whether the host's team (or
// global config) requires manual setup-assistant release.
func (svc *Service) setupExperienceManualReleaseEnabled(ctx context.Context, host *fleet.Host) (bool, error) {
	if host.TeamID == nil || *host.TeamID == 0 {
		cfg, err := svc.ds.AppConfig(ctx)
		if err != nil {
			return false, ctxerr.Wrap(ctx, err, "get app config for setup experience release")
		}
		return cfg.MDM.MacOSSetup.EnableReleaseDeviceManually.Value, nil
	}
	team, err := svc.ds.TeamLite(ctx, *host.TeamID)
	if err != nil {
		return false, ctxerr.Wrap(ctx, err, "get fleet for setup experience release")
	}
	return team.Config.MDM.MacOSSetup.EnableReleaseDeviceManually.Value, nil
}
