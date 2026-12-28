// Package digicert provides the MIT-clean DigiCert certificate authority
// service. External calls are intentionally unimplemented until the
// certificate authority milestone rebuilds them from public specifications.
package digicert

import (
	"context"
	"errors"
	"log/slog"

	"github.com/Heretek-AI/noosphere/server/fleet"
)

// Service implements fleet.DigiCertService.
type Service struct {
	logger *slog.Logger
}

var _ fleet.DigiCertService = (*Service)(nil)

// ServiceOption configures a Service.
type ServiceOption func(*Service)

// WithLogger sets the service logger.
func WithLogger(logger *slog.Logger) ServiceOption {
	return func(s *Service) { s.logger = logger }
}

// NewService creates a DigiCert service.
func NewService(opts ...ServiceOption) *Service {
	s := &Service{}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// VerifyProfileID verifies the DigiCert certificate profile.
func (s *Service) VerifyProfileID(_ context.Context, _ fleet.DigiCertCA) error {
	return errors.New("digicert: certificate authority requests are not available in this build")
}

// GetCertificate requests a certificate from DigiCert.
func (s *Service) GetCertificate(_ context.Context, _ fleet.DigiCertCA) (*fleet.DigiCertCertificate, error) {
	return nil, errors.New("digicert: certificate authority requests are not available in this build")
}
