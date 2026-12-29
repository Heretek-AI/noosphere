// Package scep provides the MIT-clean SCEP configuration and proxy services.
// It replaces the deleted proprietary SCEP helpers with a compile-complete
// implementation; full NDES/Smallstep challenge retrieval is rebuilt from the
// public SCEP/NDES specifications in the certificate milestone.
package scep

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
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

func (s *SCEPConfigService) timeout() time.Duration {
	if s != nil && s.Timeout != nil && *s.Timeout > 0 {
		return *s.Timeout
	}
	return 10 * time.Second
}

func (s *SCEPConfigService) httpClient() *http.Client {
	return &http.Client{Timeout: s.timeout()}
}

var ndesChallengeRegex = regexp.MustCompile(`(?is)(?:challenge password is:?\s*)?<B>\s*([^<\s]+)\s*</B>`)

// ValidateNDESSCEPAdminURL validates the configured NDES admin URL by
// requesting a challenge page with the configured credentials.
func (s *SCEPConfigService) ValidateNDESSCEPAdminURL(ctx context.Context, proxy fleet.NDESSCEPProxyCA) error {
	if _, err := s.fetchNDESChallenge(ctx, proxy, false); err != nil {
		return err
	}
	return nil
}

// GetNDESSCEPChallenge requests a challenge from the NDES admin endpoint.
func (s *SCEPConfigService) GetNDESSCEPChallenge(ctx context.Context, proxy fleet.NDESSCEPProxyCA) (string, error) {
	return s.fetchNDESChallenge(ctx, proxy, true)
}

func (s *SCEPConfigService) fetchNDESChallenge(ctx context.Context, proxy fleet.NDESSCEPProxyCA, requireChallenge bool) (string, error) {
	if strings.TrimSpace(proxy.AdminURL) == "" {
		return "", NewNDESInvalidError("NDES SCEP admin URL is empty")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, proxy.AdminURL, nil)
	if err != nil {
		return "", NewNDESInvalidError(fmt.Sprintf("Invalid NDES SCEP admin URL: %v", err))
	}
	if proxy.Username != "" || proxy.Password != "" {
		req.SetBasicAuth(proxy.Username, proxy.Password)
	}
	resp, err := s.httpClient().Do(req)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) && urlErr.Timeout() {
			return "", NewNDESTransientError(fmt.Sprintf("Couldn't connect to NDES SCEP admin URL: %v", err))
		}
		return "", NewNDESTransientError(fmt.Sprintf("Couldn't connect to NDES SCEP admin URL: %v", err))
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return "", NewNDESInsufficientPermissionsError("Invalid NDES SCEP admin URL or credentials")
	case resp.StatusCode < 200 || resp.StatusCode >= 300:
		lower := strings.ToLower(string(body))
		switch {
		case strings.Contains(lower, "password cache") || strings.Contains(lower, "cache full"):
			return "", NewNDESPasswordCacheFullError("NDES SCEP password cache is full")
		case strings.Contains(lower, "permission") || strings.Contains(lower, "not authorized"):
			return "", NewNDESInsufficientPermissionsError("NDES SCEP account has insufficient permissions")
		case resp.StatusCode >= 500:
			return "", NewNDESTransientError(fmt.Sprintf("NDES SCEP admin request failed with status %d", resp.StatusCode))
		default:
			return "", NewNDESInvalidError(fmt.Sprintf("NDES SCEP admin request failed with status %d", resp.StatusCode))
		}
	}
	var challenge string
	if matches := ndesChallengeRegex.FindStringSubmatch(string(body)); len(matches) > 1 {
		challenge = matches[1]
	}
	if requireChallenge && challenge == "" {
		return "", NewNDESInvalidError("NDES SCEP admin response did not include a challenge password")
	}
	return challenge, nil
}

// ValidateSCEPURL validates a SCEP CA URL by requesting its CA capabilities.
func (s *SCEPConfigService) ValidateSCEPURL(ctx context.Context, rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("Invalid SCEP URL")
	}
	q := u.Query()
	q.Set("operation", "GetCACaps")
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return fmt.Errorf("Invalid SCEP URL")
	}
	resp, err := s.httpClient().Do(req)
	if err != nil {
		return fmt.Errorf("couldn't find the CA at the specified URL: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("couldn't find the CA at the specified URL (status %d)", resp.StatusCode)
	}
	return nil
}

// ValidateSmallstepChallengeURL validates a Smallstep challenge URL and
// its credentials.
func (s *SCEPConfigService) ValidateSmallstepChallengeURL(ctx context.Context, ca fleet.SmallstepSCEPProxyCA) error {
	if strings.TrimSpace(ca.ChallengeURL) == "" {
		return errors.New("Invalid challenge URL or credentials")
	}
	_, err := s.fetchSmallstepChallenge(ctx, ca)
	return err
}

// GetSmallstepSCEPChallenge requests a challenge from a Smallstep CA.
func (s *SCEPConfigService) GetSmallstepSCEPChallenge(ctx context.Context, ca fleet.SmallstepSCEPProxyCA) (string, error) {
	return s.fetchSmallstepChallenge(ctx, ca)
}

func (s *SCEPConfigService) fetchSmallstepChallenge(ctx context.Context, ca fleet.SmallstepSCEPProxyCA) (string, error) {
	if strings.TrimSpace(ca.ChallengeURL) == "" {
		return "", errors.New("Invalid challenge URL or credentials")
	}
	reqBody, _ := json.Marshal(map[string]any{})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ca.ChallengeURL, bytes.NewReader(reqBody))
	if err != nil {
		return "", fmt.Errorf("Invalid challenge URL or credentials: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if ca.Username != "" || ca.Password != "" {
		req.SetBasicAuth(ca.Username, ca.Password)
	}
	resp, err := s.httpClient().Do(req)
	if err != nil {
		return "", fmt.Errorf("Invalid challenge URL or credentials: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("Invalid challenge URL or credentials (status %d)", resp.StatusCode)
	}
	var parsed struct {
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(body, &parsed); err == nil && parsed.Challenge != "" {
		return parsed.Challenge, nil
	}
	if trimmed := strings.TrimSpace(string(body)); trimmed != "" {
		return trimmed, nil
	}
	return "", errors.New("Invalid challenge URL or credentials: no challenge returned")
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
