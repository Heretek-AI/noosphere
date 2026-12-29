package service

import (
	"context"
	"net/http"
	"strings"

	"github.com/Heretek-AI/noosphere/server/contexts/ctxdb"
	"github.com/Heretek-AI/noosphere/server/contexts/ctxerr"
	hostctx "github.com/Heretek-AI/noosphere/server/contexts/host"
	"github.com/Heretek-AI/noosphere/server/fleet"
	"github.com/Heretek-AI/noosphere/server/mdm"
	microsoft_mdm "github.com/Heretek-AI/noosphere/server/mdm/microsoft"
)

// BitLocker startup PIN handoff lets an end user choose a startup PIN on the My
// device page and have fleetd apply it on the host.

////////////////////////////////////////////////////////////////////////////////
// Submit a BitLocker PIN from the My device page
////////////////////////////////////////////////////////////////////////////////

type submitDiskEncryptionPINRequest struct {
	Token string `url:"token"`
	PIN   string `json:"pin"`
}

func (r *submitDiskEncryptionPINRequest) deviceAuthToken() string {
	return r.Token
}

type submitDiskEncryptionPINResponse struct {
	Err error `json:"error,omitempty"`
}

func (r submitDiskEncryptionPINResponse) Error() error { return r.Err }

func (r submitDiskEncryptionPINResponse) Status() int { return http.StatusNoContent }

func submitDiskEncryptionPINEndpoint(ctx context.Context, request any, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*submitDiskEncryptionPINRequest)
	host, ok := hostctx.FromContext(ctx)
	if !ok {
		err := ctxerr.Wrap(ctx, fleet.NewAuthRequiredError("internal error: missing host from request context"))
		return submitDiskEncryptionPINResponse{Err: err}, nil
	}

	if err := svc.SubmitBitLockerPIN(ctx, host, req.PIN); err != nil {
		return submitDiskEncryptionPINResponse{Err: err}, nil
	}
	return submitDiskEncryptionPINResponse{}, nil
}

func (svc *Service) SubmitBitLockerPIN(ctx context.Context, host *fleet.Host, pin string) error {
	svc.authz.SkipAuthorization(ctx)
	if host == nil || host.FleetPlatform() != "windows" {
		return fleet.NewInvalidArgumentError("host", "BitLocker PIN is only supported for Windows hosts.").WithStatus(http.StatusBadRequest)
	}
	if err := microsoft_mdm.ValidateBitLockerPIN(pin); err != nil {
		return err
	}
	appConfig, err := svc.ds.AppConfig(ctx)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "get app config for bitlocker pin")
	}
	if !appConfig.MDM.DiskEncryptionConfig().WindowsEnabled || !appConfig.MDM.BitLockerPINRequired() {
		return fleet.NewInvalidArgumentError("pin", "BitLocker PIN is not required for this fleet.").WithStatus(http.StatusBadRequest)
	}
	state, err := svc.ds.GetMDMWindowsHostConfigState(ctx, host.UUID)
	if err != nil {
		if fleet.IsNotFound(err) {
			return fleet.NewInvalidArgumentError("host", "This host is not enrolled in Windows MDM.").WithStatus(http.StatusBadRequest)
		}
		return ctxerr.Wrap(ctx, err, "get windows host config state for bitlocker pin")
	}
	if state == nil || !state.FleetdBitLockerPINCapable {
		return fleet.NewInvalidArgumentError("pin", "Fleet's agent on this host is too old to set a BitLocker PIN. Update fleetd and try again.").WithStatus(http.StatusBadRequest)
	}
	status, err := svc.ds.GetMDMWindowsBitLockerStatus(ctx, host)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "get bitlocker status for pin submission")
	}
	if status == nil || !status.NeedsBitLockerPIN() {
		return fleet.NewInvalidArgumentError("pin", "This host does not need a BitLocker PIN.").WithStatus(http.StatusBadRequest)
	}
	encryptedPIN, err := mdm.EncryptAndEncode(pin, svc.config.Server.PrivateKey)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "encrypt bitlocker pin")
	}
	if err := svc.ds.QueueBitLockerPINRequest(ctx, host, encryptedPIN); err != nil {
		return ctxerr.Wrap(ctx, err, "queue bitlocker pin request")
	}
	return nil
}

// BitLockerPINStateForDevice reports whether this host's fleetd can apply an end-user PIN and where any submission stands.
func (svc *Service) BitLockerPINStateForDevice(ctx context.Context, host *fleet.Host) (bool, *fleet.HostBitLockerPINRequest, error) {
	svc.authz.SkipAuthorization(ctx)
	if host == nil || host.FleetPlatform() != "windows" {
		return false, nil, nil
	}
	appConfig, err := svc.ds.AppConfig(ctx)
	if err != nil {
		return false, nil, ctxerr.Wrap(ctx, err, "get app config for bitlocker pin state")
	}
	if !appConfig.MDM.DiskEncryptionConfig().WindowsEnabled || !appConfig.MDM.BitLockerPINRequired() {
		return false, nil, nil
	}
	state, err := svc.ds.GetMDMWindowsHostConfigState(ctx, host.UUID)
	if err != nil {
		if fleet.IsNotFound(err) {
			return false, nil, nil
		}
		return false, nil, ctxerr.Wrap(ctx, err, "get windows host config state for bitlocker pin")
	}
	canSetPIN := state != nil && state.FleetdBitLockerPINCapable
	pinRequest, err := svc.ds.GetBitLockerPINRequest(ctx, host.ID)
	if err != nil {
		if fleet.IsNotFound(err) {
			pinRequest = nil
		} else {
			return false, nil, ctxerr.Wrap(ctx, err, "get bitlocker pin request")
		}
	}
	return canSetPIN, pinRequest, nil
}

////////////////////////////////////////////////////////////////////////////////
// Orbit collects the submitted PIN
////////////////////////////////////////////////////////////////////////////////

func getOrbitDiskEncryptionPINDetailsEndpoint(ctx context.Context, request any, svc fleet.Service) (fleet.Errorer, error) {
	pin, requestUUID, err := svc.GetBitLockerPINForHost(ctx)
	if err != nil {
		return fleet.OrbitGetDiskEncryptionPINDetailsResponse{Err: err}, nil
	}
	return fleet.OrbitGetDiskEncryptionPINDetailsResponse{PIN: pin, RequestUUID: requestUUID}, nil
}

func (svc *Service) GetBitLockerPINForHost(ctx context.Context) (string, string, error) {
	svc.authz.SkipAuthorization(ctx)
	host, ok := hostctx.FromContext(ctx)
	if !ok {
		return "", "", fleet.NewAuthRequiredError("internal error: missing host from request context")
	}
	encryptedPIN, requestUUID, err := svc.ds.TakeBitLockerPINRequest(ctx, host)
	if err != nil {
		return "", "", err
	}
	pin, err := mdm.DecodeAndDecrypt(encryptedPIN, svc.config.Server.PrivateKey)
	if err != nil {
		return "", "", ctxerr.Wrap(ctx, err, "decrypt bitlocker pin")
	}
	return pin, requestUUID, nil
}

////////////////////////////////////////////////////////////////////////////////
// Orbit reports whether it applied the PIN
////////////////////////////////////////////////////////////////////////////////

func postOrbitDiskEncryptionPINResultEndpoint(ctx context.Context, request any, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*fleet.OrbitPostDiskEncryptionPINResultRequest)
	if err := svc.SetBitLockerPINOutcome(ctx, req.RequestUUID, req.Outcome, req.ClientError); err != nil {
		return fleet.OrbitPostDiskEncryptionPINResultResponse{Err: err}, nil
	}
	return fleet.OrbitPostDiskEncryptionPINResultResponse{}, nil
}

func (svc *Service) SetBitLockerPINOutcome(
	ctx context.Context, requestUUID string, outcome fleet.BitLockerPINRequestStatus, clientError string,
) error {
	svc.authz.SkipAuthorization(ctx)
	host, ok := hostctx.FromContext(ctx)
	if !ok {
		return fleet.NewAuthRequiredError("internal error: missing host from request context")
	}
	switch outcome {
	case fleet.BitLockerPINRequestSet:
		clientError = ""
	case fleet.BitLockerPINRequestFailed:
		clientError = strings.TrimSpace(clientError)
		if len(clientError) > fleet.BitLockerPINClientErrorMaxLength {
			clientError = clientError[:fleet.BitLockerPINClientErrorMaxLength]
		}
	default:
		return fleet.NewInvalidArgumentError("outcome", "Unknown BitLocker PIN outcome.").WithStatus(http.StatusUnprocessableEntity)
	}
	if err := svc.ds.SetBitLockerPINRequestOutcome(ctx, host, requestUUID, outcome, clientError); err != nil {
		return err
	}
	if outcome == fleet.BitLockerPINRequestSet {
		if err := svc.ds.UpdateHostRefetchRequested(ctx, host.ID, true); err != nil {
			return ctxerr.Wrap(ctx, err, "request host refetch after bitlocker pin set")
		}
		if svc.activitySvc != nil {
			act := fleet.ActivityTypeCreatedDiskEncryptionPIN{
				HostID:          host.ID,
				HostDisplayName: host.DisplayName(),
			}
			if err := svc.NewActivity(ctx, nil, act); err != nil {
				return err
			}
		}
	}
	return nil
}

// setBitLockerPINNotification tells the agent to collect a PIN the end user has submitted, after confirming the host still
// needs it. The caller only calls it while a PIN is waiting for a capable agent, which is rare and short-lived. Turning
// the requirement off, or another session setting a PIN first, drops the submission rather than applying it late.
func (svc *Service) setBitLockerPINNotification(ctx context.Context, notifs *fleet.OrbitConfigNotifications, host *fleet.Host) error {
	// Primary-routed: a stale replica read here would delete a submission the user just made and is waiting on.
	de, err := svc.ds.GetMDMWindowsBitLockerStatus(ctxdb.RequirePrimary(ctx, true), host)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "get bitlocker status for pin notification")
	}
	if !de.NeedsBitLockerPIN() {
		// The host no longer needs a PIN, so the submission is moot. Drop it rather than leaving it to expire, so the
		// page stops waiting and the secret is not held for the rest of the TTL.
		if err := svc.ds.DeleteBitLockerPINRequest(ctx, host); err != nil {
			return ctxerr.Wrap(ctx, err, "discard stale bitlocker pin request")
		}
		return nil
	}

	notifs.BitLockerPINRequestPending = true
	return nil
}

// applyBitLockerPINDeviceFields populates the My device response with the PIN state. Absent on every other response,
// because the fields are pointers and only this path sets them.
func applyBitLockerPINDeviceFields(resp *fleet.HostDetailResponse, canSetPIN bool, req *fleet.HostBitLockerPINRequest) {
	if resp == nil || resp.MDM.OSSettings == nil {
		return
	}
	resp.MDM.OSSettings.DiskEncryption.FleetdCanSetPIN = new(canSetPIN)
	resp.MDM.OSSettings.DiskEncryption.PINRequest = req
}
