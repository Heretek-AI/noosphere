// Package est implements the Enrollment over Secure Transport (RFC 7030)
// certificate authority integration.
package est

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/Heretek-AI/noosphere/server/fleet"
)

// Service provides EST certificate enrollment.
type Service struct {
	logger *slog.Logger
	client *http.Client
}

var _ fleet.ESTService = (*Service)(nil)

// ServiceOption configures a Service.
type ServiceOption func(*Service)

// WithLogger sets the service logger.
func WithLogger(logger *slog.Logger) ServiceOption {
	return func(s *Service) { s.logger = logger }
}

// NewService creates an EST service.
func NewService(opts ...ServiceOption) *Service {
	s := &Service{client: &http.Client{Timeout: 30 * time.Second}}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

func estJoin(base, path string) string {
	return strings.TrimRight(base, "/") + "/" + strings.TrimLeft(path, "/")
}

// ValidateESTURL validates that the provided URL in the ESTProxyCA is reachable
// via the /cacerts endpoint. It does not check credentials.
func (s *Service) ValidateESTURL(ctx context.Context, estProxyCA fleet.ESTProxyCA) error {
	if strings.TrimSpace(estProxyCA.URL) == "" {
		return errors.New("EST URL cannot be empty")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, estJoin(estProxyCA.URL, "cacerts"), nil)
	if err != nil {
		return fmt.Errorf("invalid EST URL: %w", err)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("could not reach EST CA at %s: %w", estProxyCA.URL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("EST CA returned status %d for /cacerts", resp.StatusCode)
	}
	return nil
}

// GetCertificate retrieves a certificate from the EST CA for the base64 CSR.
func (s *Service) GetCertificate(ctx context.Context, estProxyCA fleet.ESTProxyCA, csr string) (*fleet.ESTCertificate, error) {
	if strings.TrimSpace(estProxyCA.URL) == "" {
		return nil, errors.New("EST URL cannot be empty")
	}
	// EST expects the base64-encoded DER CSR, without PEM headers.
	compact := strings.Join(strings.Fields(csr), "")
	der, err := base64.StdEncoding.DecodeString(compact)
	if err != nil {
		return nil, fmt.Errorf("decoding EST CSR: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, estJoin(estProxyCA.URL, "simplereenroll"), bytes.NewReader(der))
	if err != nil {
		return nil, err
	}
	req.SetBasicAuth(estProxyCA.Username, estProxyCA.Password)
	req.Header.Set("Content-Type", "application/pkcs10")
	req.Header.Set("Accept", "application/pkcs7-mime")
	client := *s.client
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	client.Transport = transport
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("requesting certificate from EST CA: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("EST CA returned status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return &fleet.ESTCertificate{Certificate: body}, nil
}
