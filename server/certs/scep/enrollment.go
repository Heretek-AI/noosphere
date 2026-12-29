package scep

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Heretek-AI/noosphere/server/fleet"
	scepclient "github.com/Heretek-AI/noosphere/server/mdm/scep/client"
	"github.com/Heretek-AI/noosphere/server/mdm/scep/enrollment"
)

const (
	// enrollmentRetryAfterSeconds is the Retry-After value returned when a SCEP
	// CA cannot be reached or is temporarily failing.
	enrollmentRetryAfterSeconds = 30

	// caCertCacheTTL bounds how long a GetCACert response is reused for a URL.
	caCertCacheTTL = 1 * time.Hour
)

type cachedCACerts struct {
	certs     []*x509.Certificate
	fetchedAt time.Time
}

// EnrollmentClient implements fleet.SCEPEnrollmentClient. It wraps a caller's
// CSR in a SCEP PKCSReq signed with a fresh per-request key, and remembers the
// CA chain per URL so repeated requests don't refetch GetCACert.
type EnrollmentClient struct {
	timeout time.Duration

	mu      sync.Mutex
	caCerts map[string]cachedCACerts
	now     func() time.Time
}

var _ fleet.SCEPEnrollmentClient = (*EnrollmentClient)(nil)

// NewEnrollmentClient creates a SCEP enrollment client. timeout defaults to 30
// seconds when nil or non-positive.
func NewEnrollmentClient(logger *slog.Logger, timeout *time.Duration) *EnrollmentClient {
	d := 30 * time.Second
	if timeout != nil && *timeout > 0 {
		d = *timeout
	}
	return &EnrollmentClient{
		timeout: d,
		caCerts: make(map[string]cachedCACerts),
		now:     time.Now,
	}
}

func (c *EnrollmentClient) getCachedCACerts(rawURL string) ([]*x509.Certificate, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.caCerts[rawURL]
	if !ok {
		return nil, false
	}
	now := c.now
	if now == nil {
		now = time.Now
	}
	if now().Sub(entry.fetchedAt) >= caCertCacheTTL {
		delete(c.caCerts, rawURL)
		return nil, false
	}
	return entry.certs, true
}

func (c *EnrollmentClient) storeCACerts(rawURL string, certs []*x509.Certificate) {
	if len(certs) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now
	if now == nil {
		now = time.Now
	}
	c.caCerts[rawURL] = cachedCACerts{certs: certs, fetchedAt: now()}
}

func enrollmentBadRequest(message string) error {
	return &fleet.BadRequestError{Message: message}
}

func transientEnrollmentError(err error) error {
	return fleet.CertificateAuthorityTransientError{
		Message:           fmt.Sprintf("Could not reach the SCEP certificate authority: %v", err),
		RetryAfterSeconds: enrollmentRetryAfterSeconds,
	}
}

func mapEnrollmentError(err error) error {
	if err == nil {
		return nil
	}
	var rejected enrollment.RejectedError
	if errors.As(err, &rejected) {
		return enrollmentBadRequest(fmt.Sprintf(
			"The SCEP certificate authority rejected the request: %v. Make sure the CSR includes a valid challengePassword attribute when the CA requires one.",
			rejected,
		))
	}
	var requestErr enrollment.RequestError
	if errors.As(err, &requestErr) {
		return transientEnrollmentError(requestErr)
	}
	return err
}

// GetCertificate enrolls csr against the SCEP server at rawURL.
func (c *EnrollmentClient) GetCertificate(ctx context.Context, rawURL string, csr *x509.CertificateRequest) (*x509.Certificate, error) {
	if csr == nil {
		return nil, enrollmentBadRequest("A certificate signing request is required.")
	}
	rawURL = strings.TrimSpace(rawURL)
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, enrollmentBadRequest("Invalid SCEP URL")
	}

	timeout := c.timeout
	client, err := scepclient.New(rawURL, slog.New(slog.DiscardHandler), scepclient.WithTimeout(&timeout))
	if err != nil {
		return nil, enrollmentBadRequest(fmt.Sprintf("Invalid SCEP URL: %v", err))
	}

	caCerts, ok := c.getCachedCACerts(rawURL)
	if !ok {
		caCerts, err = enrollment.FetchCACerts(ctx, client)
		if err != nil {
			return nil, mapEnrollmentError(err)
		}
		if len(caCerts) == 0 {
			return nil, errors.New("the SCEP certificate authority returned no CA certificates")
		}
		c.storeCACerts(rawURL, caCerts)
	}

	signerKey, signerCert, err := enrollment.NewEphemeralSigner(csr.Subject)
	if err != nil {
		return nil, fmt.Errorf("creating SCEP enrollment signer: %w", err)
	}
	cert, err := enrollment.Enroll(ctx, client, caCerts, enrollment.Request{
		CSR:        csr,
		SignerKey:  signerKey,
		SignerCert: signerCert,
		Logger:     slog.New(slog.DiscardHandler),
	})
	if err != nil {
		return nil, mapEnrollmentError(err)
	}
	return cert, nil
}
