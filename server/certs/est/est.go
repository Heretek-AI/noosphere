// Package est provides the MIT-clean EST (Hydrant) certificate authority
// service. External calls are intentionally unimplemented until the
// certificate authority milestone rebuilds them from RFC 7030.
package est

import (
	"log/slog"
)

// Service provides EST certificate enrollment.
type Service struct {
	logger *slog.Logger
}

// ServiceOption configures a Service.
type ServiceOption func(*Service)

// WithLogger sets the service logger.
func WithLogger(logger *slog.Logger) ServiceOption {
	return func(s *Service) { s.logger = logger }
}

// NewService creates an EST service.
func NewService(opts ...ServiceOption) *Service {
	s := &Service{}
	for _, opt := range opts {
		opt(s)
	}
	return s
}
