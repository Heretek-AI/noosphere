// Package scep provides the MIT-clean SCEP configuration and proxy services.
// It replaces the deleted proprietary SCEP helpers with a compile-complete
// implementation; full NDES/Smallstep challenge retrieval is rebuilt from the
// public SCEP/NDES specifications in the certificate milestone.
package scep

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Heretek-AI/noosphere/server/fleet"
)

const (
	// MessageSCEPProxyNotConfigured is returned when the SCEP proxy has no
	// configured certificate authority for the request identifier.
	MessageSCEPProxyNotConfigured = "SCEP proxy is not configured"

	// NDESChallengeInvalidAfter is how long a fetched NDES challenge is reused.
	NDESChallengeInvalidAfter = 4 * time.Minute
	// SmallstepChallengeInvalidAfter is how long a fetched Smallstep challenge is reused.
	SmallstepChallengeInvalidAfter = 4 * time.Minute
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

type scepProxyBadRequestError struct {
	message string
}

func (e *scepProxyBadRequestError) Error() string { return e.message }

func (e *scepProxyBadRequestError) StatusCode() int { return http.StatusBadRequest }

func errProxyNotConfigured() error {
	return &scepProxyBadRequestError{message: MessageSCEPProxyNotConfigured}
}

func scepProxyBadRequest(msg string) error {
	return &scepProxyBadRequestError{message: msg}
}

func (s *SCEPProxyService) timeoutDuration() time.Duration {
	if s != nil && s.timeout != nil && *s.timeout > 0 {
		return *s.timeout
	}
	return 10 * time.Second
}

func (s *SCEPProxyService) httpClient() *http.Client {
	return &http.Client{Timeout: s.timeoutDuration()}
}

type scepProxyTarget struct {
	hostUUID    string
	profileUUID string
	caName      string
	challenge   string

	appleProfile   *fleet.HostMDMCertificateProfile
	windowsProfile *fleet.HostMDMCertificateProfile
	androidRecord  *fleet.HostCertificateTemplate

	ca *fleet.CertificateAuthority
}

func splitSCEPProxyIdentifier(identifier string) ([]string, error) {
	parsed, err := url.PathUnescape(identifier)
	if err != nil {
		return nil, err
	}
	return strings.Split(parsed, ","), nil
}

func validSCEPProxyProfileUUID(profileUUID string) bool {
	if len(profileUUID) < 2 {
		return false
	}
	switch profileUUID[0] {
	case fleet.MDMAppleProfileUUIDPrefix[0], fleet.MDMWindowsProfileUUIDPrefix[0]:
		return true
	case fleet.MDMAndroidProfileUUIDPrefix[0]:
		_, err := strconv.ParseUint(profileUUID[1:], 10, 64)
		return err == nil
	default:
		return false
	}
}

func (s *SCEPProxyService) findCA(ctx context.Context, caType fleet.CAType, name string) (*fleet.CertificateAuthority, error) {
	cas, err := s.ds.GetAllCertificateAuthorities(ctx, true)
	if err != nil {
		return nil, fmt.Errorf("list certificate authorities: %w", err)
	}
	for _, ca := range cas {
		if ca.Type != string(caType) {
			continue
		}
		if caType != fleet.CATypeNDESSCEPProxy {
			if ca.Name == nil || *ca.Name != name {
				continue
			}
		}
		if ca.URL == nil || strings.TrimSpace(*ca.URL) == "" {
			continue
		}
		return ca, nil
	}
	return nil, nil
}

func (s *SCEPProxyService) findCAByName(ctx context.Context, name string) (*fleet.CertificateAuthority, error) {
	cas, err := s.ds.GetAllCertificateAuthorities(ctx, true)
	if err != nil {
		return nil, fmt.Errorf("list certificate authorities: %w", err)
	}
	for _, ca := range cas {
		if ca.Name == nil || *ca.Name != name {
			continue
		}
		if ca.Type != string(fleet.CATypeCustomSCEPProxy) && ca.Type != string(fleet.CATypeSmallstep) {
			continue
		}
		if ca.URL == nil || strings.TrimSpace(*ca.URL) == "" {
			continue
		}
		return ca, nil
	}
	return nil, nil
}

func (s *SCEPProxyService) resolveTarget(ctx context.Context, identifier string) (*scepProxyTarget, error) {
	fields, err := splitSCEPProxyIdentifier(identifier)
	if err != nil || len(fields) < 2 || fields[0] == "" || fields[1] == "" {
		return nil, scepProxyBadRequest("invalid identifier in URL path")
	}

	hostUUID, profileUUID := fields[0], fields[1]
	if !validSCEPProxyProfileUUID(profileUUID) {
		return nil, scepProxyBadRequest("invalid profile UUID (only Apple, Windows, and Android profile UUIDs are supported)")
	}
	caName := ""
	if len(fields) >= 3 {
		caName = fields[2]
	}
	challenge := ""
	if len(fields) >= 4 {
		challenge = fields[3]
	}

	target := &scepProxyTarget{
		hostUUID:    hostUUID,
		profileUUID: profileUUID,
		caName:      caName,
		challenge:   challenge,
	}

	switch profileUUID[0] {
	case fleet.MDMAppleProfileUUIDPrefix[0], fleet.MDMWindowsProfileUUIDPrefix[0]:
		lookupCAName := caName
		if lookupCAName == "" {
			lookupCAName = "NDES"
		}
		var profile *fleet.HostMDMCertificateProfile
		if profileUUID[0] == fleet.MDMAppleProfileUUIDPrefix[0] {
			profile, err = s.ds.GetAppleHostMDMCertificateProfile(ctx, hostUUID, profileUUID, lookupCAName)
		} else {
			profile, err = s.ds.GetWindowsHostMDMCertificateProfile(ctx, hostUUID, profileUUID, lookupCAName)
		}
		if err != nil {
			return nil, fmt.Errorf("get host MDM certificate profile: %w", err)
		}
		if profile == nil {
			return nil, scepProxyBadRequest("unknown identifier in URL path")
		}
		if profile.Status != nil && *profile.Status != fleet.MDMDeliveryPending && *profile.Status != fleet.MDMDeliveryVerifying {
			return nil, scepProxyBadRequest("profile status is not pending")
		}
		if profileUUID[0] == fleet.MDMAppleProfileUUIDPrefix[0] {
			target.appleProfile = profile
		} else {
			target.windowsProfile = profile
		}

		var caType fleet.CAType
		switch profile.Type {
		case fleet.CAConfigNDES:
			caType = fleet.CATypeNDESSCEPProxy
		case fleet.CAConfigCustomSCEPProxy:
			caType = fleet.CATypeCustomSCEPProxy
		case fleet.CAConfigSmallstep:
			caType = fleet.CATypeSmallstep
		default:
			return nil, errProxyNotConfigured()
		}
		ca, err := s.findCA(ctx, caType, profile.CAName)
		if err != nil {
			return nil, err
		}
		if ca == nil {
			return nil, errProxyNotConfigured()
		}
		target.ca = ca
		target.caName = profile.CAName
		if profile.Type == fleet.CAConfigNDES {
			target.challenge = ""
		}

	case fleet.MDMAndroidProfileUUIDPrefix[0]:
		if caName == "" {
			return nil, scepProxyBadRequest("invalid identifier in URL path")
		}
		templateID, err := strconv.ParseUint(profileUUID[1:], 10, 64)
		if err != nil {
			return nil, scepProxyBadRequest("invalid profile UUID (only Apple, Windows, and Android profile UUIDs are supported)")
		}
		record, err := s.ds.GetHostCertificateTemplateRecord(ctx, hostUUID, uint(templateID)) //nolint:gosec // checked uint parse above
		if err != nil {
			if fleet.IsNotFound(err) {
				return nil, scepProxyBadRequest("unknown identifier in URL path")
			}
			return nil, fmt.Errorf("get host certificate template: %w", err)
		}
		if record == nil {
			return nil, scepProxyBadRequest("unknown identifier in URL path")
		}
		if record.Status != fleet.CertificateTemplateDelivered {
			return nil, scepProxyBadRequest("profile status is not delivered")
		}
		ca, err := s.findCAByName(ctx, caName)
		if err != nil {
			return nil, err
		}
		if ca == nil {
			return nil, errProxyNotConfigured()
		}
		target.androidRecord = record
		target.ca = ca
	}
	return target, nil
}

func isTimeoutError(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func (s *SCEPProxyService) proxySCEPRequest(ctx context.Context, caURL, operation string, message []byte, messageIsRaw bool, genericErr string) ([]byte, http.Header, error) {
	u, err := url.Parse(caURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, nil, errors.New(genericErr)
	}
	q := u.Query()
	q.Set("operation", operation)
	switch {
	case len(message) == 0:
		q.Del("message")
	case messageIsRaw:
		q.Set("message", string(message))
	default:
		q.Set("message", base64.StdEncoding.EncodeToString(message))
	}
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, nil, errors.New(genericErr)
	}
	resp, err := s.httpClient().Do(req)
	if err != nil {
		if isTimeoutError(err) {
			return nil, nil, context.DeadlineExceeded
		}
		return nil, nil, errors.New(genericErr)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		if isTimeoutError(err) {
			return nil, nil, context.DeadlineExceeded
		}
		return nil, nil, errors.New(genericErr)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, nil, errors.New(genericErr)
	}
	return body, resp.Header, nil
}

// GetCACaps returns the SCEP CA capabilities advertised for identifier.
func (s *SCEPProxyService) GetCACaps(ctx context.Context, identifier string) ([]byte, error) {
	target, err := s.resolveTarget(ctx, identifier)
	if err != nil {
		return nil, err
	}
	body, _, err := s.proxySCEPRequest(ctx, *target.ca.URL, "GetCACaps", nil, false, "Could not GetCACaps from SCEP server")
	if err != nil {
		return nil, err
	}
	return body, nil
}

// GetCACert returns the CA certificate chain for identifier.
func (s *SCEPProxyService) GetCACert(ctx context.Context, message string, identifier string) ([]byte, int, error) {
	target, err := s.resolveTarget(ctx, identifier)
	if err != nil {
		return nil, 0, err
	}
	var msg []byte
	if message != "" {
		msg = []byte(message)
	}
	body, headers, err := s.proxySCEPRequest(ctx, *target.ca.URL, "GetCACert", msg, true, "Could not GetCACert from SCEP server")
	if err != nil {
		return nil, 0, err
	}
	count := 1
	if ct := headers.Get("Content-Type"); strings.Contains(ct, "x-x509-ca-ra-cert") || strings.Contains(ct, "pkcs7") {
		count = 2
	}
	return body, count, nil
}

func profileCanBeResent(profile *fleet.HostMDMCertificateProfile) bool {
	return profile.Status == nil || *profile.Status == fleet.MDMDeliveryPending
}

func (s *SCEPProxyService) resendProfile(ctx context.Context, target *scepProxyTarget) {
	if target.appleProfile != nil {
		if err := s.ds.ResendHostCertificateProfile(ctx, target.hostUUID, target.profileUUID); err != nil && s.logger != nil {
			s.logger.ErrorContext(ctx, "failed to resend Apple certificate profile", "err", err)
		}
	} else if target.windowsProfile != nil {
		if err := s.ds.ResendWindowsHostCertificateProfile(ctx, target.hostUUID, target.profileUUID); err != nil && s.logger != nil {
			s.logger.ErrorContext(ctx, "failed to resend Windows certificate profile", "err", err)
		}
	}
}

func (s *SCEPProxyService) validatePKIChallenge(ctx context.Context, target *scepProxyTarget) error {
	if target.androidRecord != nil {
		if target.challenge == "" {
			return scepProxyBadRequest("challenge password is required")
		}
		scope := fleet.ChallengeScope{
			HostUUID:    target.hostUUID,
			ProfileUUID: target.profileUUID,
		}
		if err := s.ds.ConsumeChallenge(ctx, target.challenge, scope); err != nil {
			return scepProxyBadRequest("challenge password is invalid or has expired")
		}
		return nil
	}

	profile := target.appleProfile
	if profile == nil {
		profile = target.windowsProfile
	}
	if profile == nil {
		return errProxyNotConfigured()
	}

	switch profile.Type {
	case fleet.CAConfigNDES, fleet.CAConfigSmallstep:
		invalidAfter := NDESChallengeInvalidAfter
		if profile.Type == fleet.CAConfigSmallstep {
			invalidAfter = SmallstepChallengeInvalidAfter
		}
		if profile.ChallengeRetrievedAt != nil && time.Since(*profile.ChallengeRetrievedAt) >= invalidAfter {
			if profileCanBeResent(profile) {
				s.resendProfile(ctx, target)
			}
			return scepProxyBadRequest("SCEP challenge password has expired")
		}
		return nil
	case fleet.CAConfigCustomSCEPProxy:
		if target.challenge == "" {
			if profileCanBeResent(profile) {
				s.resendProfile(ctx, target)
			}
			return scepProxyBadRequest("challenge password is required")
		}
		scope := fleet.ChallengeScope{
			HostUUID:    target.hostUUID,
			ProfileUUID: target.profileUUID,
			CAName:      target.caName,
		}
		if err := s.ds.ConsumeChallenge(ctx, target.challenge, scope); err != nil {
			if profileCanBeResent(profile) {
				s.resendProfile(ctx, target)
			}
			return scepProxyBadRequest("challenge password is invalid or has expired")
		}
		return nil
	default:
		return errProxyNotConfigured()
	}
}

// PKIOperation proxies a SCEP PKI message for identifier.
func (s *SCEPProxyService) PKIOperation(ctx context.Context, msg []byte, identifier string) ([]byte, error) {
	target, err := s.resolveTarget(ctx, identifier)
	if err != nil {
		return nil, err
	}
	if err := s.validatePKIChallenge(ctx, target); err != nil {
		return nil, err
	}
	body, _, err := s.proxySCEPRequest(ctx, *target.ca.URL, "PKIOperation", msg, false, "Could not do PKIOperation on SCEP server")
	if err != nil {
		return nil, err
	}
	return body, nil
}

// GetNextCACert returns the next CA certificate chain, if any.
func (s *SCEPProxyService) GetNextCACert(_ context.Context) ([]byte, error) {
	return nil, errors.New("not implemented")
}
