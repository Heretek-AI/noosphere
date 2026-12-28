// Package ejbca provides the MIT-clean EJBCA certificate authority service.
// External calls are intentionally unimplemented until the certificate
// authority milestone rebuilds them from public specifications.
package ejbca

import (
	"context"
	"errors"
	"log/slog"

	"github.com/Heretek-AI/noosphere/server/fleet"
)

// Service implements fleet.EJBCAService.
type Service struct {
	logger *slog.Logger
}

var _ fleet.EJBCAService = (*Service)(nil)

// ServiceOption configures a Service.
type ServiceOption func(*Service)

// WithLogger sets the service logger.
func WithLogger(logger *slog.Logger) ServiceOption {
	return func(s *Service) { s.logger = logger }
}

// NewService creates an EJBCA service.
func NewService(opts ...ServiceOption) *Service {
	s := &Service{}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// VerifyConnection checks the EJBCA connection and profile configuration.
func (s *Service) VerifyConnection(_ context.Context, _ fleet.EJBCA) error {
	return errors.New("ejbca: certificate authority requests are not available in this build")
}

// GetCertificate enrolls a certificate with EJBCA.
func (s *Service) GetCertificate(_ context.Context, _ fleet.EJBCA) (*fleet.EJBCACertificate, error) {
	return nil, errors.New("ejbca: certificate authority requests are not available in this build")
}
