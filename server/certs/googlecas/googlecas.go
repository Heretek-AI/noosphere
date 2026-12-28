// Package googlecas provides the MIT-clean Google Certificate Authority
// Service integration. External calls are intentionally unimplemented until
// the certificate authority milestone rebuilds them from the public API.
package googlecas

import (
	"context"
	"crypto/x509"
	"errors"
	"log/slog"

	"github.com/Heretek-AI/noosphere/server/fleet"
)

// Service implements fleet.GoogleCASService.
type Service struct {
	logger *slog.Logger
}

var _ fleet.GoogleCASService = (*Service)(nil)

// ServiceOption configures a Service.
type ServiceOption func(*Service)

// WithLogger sets the service logger.
func WithLogger(logger *slog.Logger) ServiceOption {
	return func(s *Service) { s.logger = logger }
}

// NewService creates a Google CAS service.
func NewService(opts ...ServiceOption) *Service {
	s := &Service{}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// VerifyCAPool checks the configured CA pool.
func (s *Service) VerifyCAPool(_ context.Context, _ fleet.GoogleCASCA) error {
	return errors.New("googlecas: certificate authority requests are not available in this build")
}

// IssueCertificate requests a certificate from the CA pool.
func (s *Service) IssueCertificate(_ context.Context, _ fleet.GoogleCASCA, _ *x509.CertificateRequest) (*x509.Certificate, error) {
	return nil, errors.New("googlecas: certificate authority requests are not available in this build")
}
