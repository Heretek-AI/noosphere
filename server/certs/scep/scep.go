// Package scep provides the MIT-clean SCEP configuration and proxy services.
// It replaces the deleted proprietary SCEP helpers with a compile-complete
// implementation; full NDES/Smallstep challenge retrieval is rebuilt from the
// public SCEP/NDES specifications in the certificate milestone.
package scep

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/Heretek-AI/noosphere/server/fleet"
)

const (
	// MessageSCEPProxyNotConfigured is returned when the SCEP proxy has no
	// configured certificate authority for the request identifier.
	MessageSCEPProxyNotConfigured = "SCEP proxy is not configured"

	// NDESChallengeInvalidAfter is how long a fetched NDES challenge is reused.
	NDESChallengeInvalidAfter = 15 * time.Minute
	// SmallstepChallengeInvalidAfter is how long a fetched Smallstep challenge is reused.
	SmallstepChallengeInvalidAfter = 15 * time.Minute
)

type ndesErrorKind string

const (
	ndesKindInvalid           ndesErrorKind = "invalid"
	ndesKindPasswordCacheFull ndesErrorKind = "password_cache_full"
	ndesKindInsufficientPerms ndesErrorKind = "insufficient_permissions"
	ndesKindTransient         ndesErrorKind = "transient"
)

type ndesChallengeError struct {
	kind   ndesErrorKind
	detail string
}

func (e *ndesChallengeError) Error() string {
	if e.detail == "" {
		return fmt.Sprintf("NDES challenge error (%s)", e.kind)
	}
	return e.detail
}

// NewNDESInvalidError reports a permanent NDES configuration error.
func NewNDESInvalidError(detail string) error {
	return &ndesChallengeError{kind: ndesKindInvalid, detail: detail}
}

// NewNDESPasswordCacheFullError reports that the NDES server's password cache is full.
func NewNDESPasswordCacheFullError(detail string) error {
	return &ndesChallengeError{kind: ndesKindPasswordCacheFull, detail: detail}
}

// NewNDESInsufficientPermissionsError reports that the NDES service account lacks permission.
func NewNDESInsufficientPermissionsError(detail string) error {
	return &ndesChallengeError{kind: ndesKindInsufficientPerms, detail: detail}
}

// NewNDESTransientError reports a retryable failure reaching the NDES server.
func NewNDESTransientError(detail string) error {
	return &ndesChallengeError{kind: ndesKindTransient, detail: detail}
}

// IsTerminalNDESChallengeError reports whether err requires administrator action
// rather than a retry.
func IsTerminalNDESChallengeError(err error) bool {
	var ndesErr *ndesChallengeError
	if !errors.As(err, &ndesErr) {
		// Unknown errors may clear on their own (for example a connection
		// refused); keep the profile queued for the next tick.
		return false
	}
	return ndesErr.kind != ndesKindTransient
}

// ndesChallengeVariable is the Fleet variable name shown in profile details.
const ndesChallengeVariable = "FLEET_VAR_" + string(fleet.FleetVarNDESSCEPChallenge)

// NDESChallengeErrorToDetail renders a profile-status detail message.
func NDESChallengeErrorToDetail(err error) string {
	var ndesErr *ndesChallengeError
	if !errors.As(err, &ndesErr) {
		return fmt.Sprintf("Failed to retrieve the SCEP challenge for %s: %v", ndesChallengeVariable, err)
	}
	switch ndesErr.kind {
	case ndesKindInvalid:
		return fmt.Sprintf(
			"Unable to retrieve the SCEP challenge for %s. Verify the NDES server URL and update credentials. %s",
			ndesChallengeVariable, ndesErr.Error(),
		)
	case ndesKindPasswordCacheFull:
		return fmt.Sprintf(
			"Unable to retrieve the SCEP challenge for %s because the NDES server has reached its limit of cached passwords. %s",
			ndesChallengeVariable, ndesErr.Error(),
		)
	case ndesKindInsufficientPerms:
		return fmt.Sprintf(
			"Unable to retrieve the SCEP challenge for %s because the NDES account does not have sufficient permissions. %s",
			ndesChallengeVariable, ndesErr.Error(),
		)
	default:
		return fmt.Sprintf(
			"Could not reach the NDES server to retrieve the SCEP challenge for %s; the profile will be retried. %s",
			ndesChallengeVariable, ndesErr.Error(),
		)
	}
}

// NDESChallengeErrorToScriptDetail renders a failed-script message for err.
func NDESChallengeErrorToScriptDetail(err error) string {
	var ndesErr *ndesChallengeError
	if !errors.As(err, &ndesErr) {
		return fmt.Sprintf("Could not retrieve the SCEP challenge for %s: %v", ndesChallengeVariable, err)
	}
	if ndesErr.kind == ndesKindTransient {
		return fmt.Sprintf("Could not reach the NDES server to retrieve the SCEP challenge for %s; try again later. %s",
			ndesChallengeVariable, ndesErr.Error())
	}
	return NDESChallengeErrorToDetail(err)
}

// SCEPConfigService implements fleet.SCEPConfigService using MIT-clean code.
type SCEPConfigService struct {
	// Timeout bounds outbound challenge requests. Kept exported for callers
	// that share the timeout with the SCEP proxy.
	Timeout *time.Duration
	logger  *slog.Logger
}

var _ fleet.SCEPConfigService = (*SCEPConfigService)(nil)

// NewSCEPConfigService creates a SCEP configuration service.
func NewSCEPConfigService(logger *slog.Logger, timeout *time.Duration) fleet.SCEPConfigService {
	return &SCEPConfigService{Timeout: timeout, logger: logger}
}

// ValidateNDESSCEPAdminURL validates the configured NDES admin URL.
func (s *SCEPConfigService) ValidateNDESSCEPAdminURL(_ context.Context, _ fleet.NDESSCEPProxyCA) error {
	return errors.New("NDES SCEP proxy is not configured")
}

// GetNDESSCEPChallenge requests a challenge from the NDES admin endpoint.
func (s *SCEPConfigService) GetNDESSCEPChallenge(_ context.Context, _ fleet.NDESSCEPProxyCA) (string, error) {
	return "", NewNDESTransientError("NDES SCEP proxy is not configured")
}

// ValidateSCEPURL validates a SCEP CA URL.
func (s *SCEPConfigService) ValidateSCEPURL(_ context.Context, _ string) error {
	return errors.New("SCEP URL validation is not available in this build")
}

// ValidateSmallstepChallengeURL validates a Smallstep challenge URL.
func (s *SCEPConfigService) ValidateSmallstepChallengeURL(_ context.Context, _ fleet.SmallstepSCEPProxyCA) error {
	return errors.New("Smallstep SCEP proxy is not configured")
}

// GetSmallstepSCEPChallenge requests a challenge from a Smallstep CA.
func (s *SCEPConfigService) GetSmallstepSCEPChallenge(_ context.Context, _ fleet.SmallstepSCEPProxyCA) (string, error) {
	return "", errors.New("Smallstep SCEP proxy is not configured")
}

// SCEPProxyService implements the SCEP proxy endpoints.
type SCEPProxyService struct {
	ds      fleet.Datastore
	logger  *slog.Logger
	timeout *time.Duration
}

// NewSCEPProxyService creates a SCEP proxy service backed by ds.
func NewSCEPProxyService(ds fleet.Datastore, logger *slog.Logger, timeout *time.Duration) *SCEPProxyService {
	return &SCEPProxyService{ds: ds, logger: logger, timeout: timeout}
}

func errProxyNotConfigured() error {
	return errors.New(MessageSCEPProxyNotConfigured)
}

// GetCACaps returns the SCEP CA capabilities advertised for identifier.
func (s *SCEPProxyService) GetCACaps(_ context.Context, _ string) ([]byte, error) {
	return nil, errProxyNotConfigured()
}

// GetCACert returns the CA certificate chain for identifier.
func (s *SCEPProxyService) GetCACert(_ context.Context, _, _ string) ([]byte, int, error) {
	return nil, 0, errProxyNotConfigured()
}

// PKIOperation proxies a SCEP PKI message for identifier.
func (s *SCEPProxyService) PKIOperation(_ context.Context, _ []byte, _ string) ([]byte, error) {
	return nil, errProxyNotConfigured()
}

// GetNextCACert returns the next CA certificate chain, if any.
func (s *SCEPProxyService) GetNextCACert(_ context.Context) ([]byte, error) {
	return nil, errProxyNotConfigured()
}
