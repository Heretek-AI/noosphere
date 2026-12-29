// Package googlecas implements the Google Cloud Certificate Authority Service
// certificate authority integration.
package googlecas

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/Heretek-AI/noosphere/server/fleet"
	"github.com/google/uuid"
	"google.golang.org/api/option"
	privateca "google.golang.org/api/privateca/v1"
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

func (s *Service) client(ctx context.Context, ca fleet.GoogleCASCA) (*privateca.Service, error) {
	key := strings.TrimSpace(string(ca.APIKeyJSON))
	if key == "" {
		return nil, errors.New("Google CAS service account key is required")
	}
	svc, err := privateca.NewService(ctx, option.WithCredentialsJSON([]byte(key)))
	if err != nil {
		return nil, fmt.Errorf("creating Google CAS client: %w", err)
	}
	return svc, nil
}

// VerifyCAPool checks that the service account key can read the CA pool.
func (s *Service) VerifyCAPool(ctx context.Context, ca fleet.GoogleCASCA) error {
	svc, err := s.client(ctx, ca)
	if err != nil {
		return err
	}
	_, err = svc.Projects.Locations.CaPools.Get(ca.CAPoolResourceName()).Context(ctx).Do()
	if err != nil {
		return fmt.Errorf("verifying Google CAS CA pool %q: %w", ca.CAPool, err)
	}
	return nil
}

// IssueCertificate asks the CA pool to sign the CSR's public key and returns
// the issued certificate.
func (s *Service) IssueCertificate(ctx context.Context, ca fleet.GoogleCASCA, csr *x509.CertificateRequest) (*x509.Certificate, error) {
	if csr == nil {
		return nil, errors.New("certificate request is required")
	}
	svc, err := s.client(ctx, ca)
	if err != nil {
		return nil, err
	}
	pub, err := x509.MarshalPKIXPublicKey(csr.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("marshaling public key for Google CAS: %w", err)
	}
	first := func(xs []string) string {
		if len(xs) == 0 {
			return ""
		}
		return xs[0]
	}
	subject := &privateca.Subject{
		CommonName:         csr.Subject.CommonName,
		Organization:       first(csr.Subject.Organization),
		OrganizationalUnit: first(csr.Subject.OrganizationalUnit),
		Locality:           first(csr.Subject.Locality),
		Province:           first(csr.Subject.Province),
		CountryCode:        first(csr.Subject.Country),
	}
	san := &privateca.SubjectAltNames{
		DnsNames:       csr.DNSNames,
		EmailAddresses: csr.EmailAddresses,
	}
	for _, u := range csr.URIs {
		san.Uris = append(san.Uris, u.String())
	}
	for _, ip := range csr.IPAddresses {
		san.IpAddresses = append(san.IpAddresses, ip.String())
	}
	cfg := &privateca.CertificateConfig{
		PublicKey: &privateca.PublicKey{
			Key:    string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub})),
			Format: "PEM",
		},
		SubjectConfig: &privateca.SubjectConfig{
			Subject:        subject,
			SubjectAltName: san,
		},
		X509Config: &privateca.X509Parameters{},
	}
	certReq := &privateca.Certificate{
		Config:   cfg,
		Lifetime: "8760h",
	}
	certID := uuid.NewString()
	resp, err := svc.Projects.Locations.CaPools.Certificates.Create(ca.CAPoolResourceName(), certReq).CertificateId(certID).Context(ctx).Do()
	if err != nil {
		return nil, fmt.Errorf("issuing certificate from Google CAS CA pool %q: %w", ca.CAPool, err)
	}
	block, _ := pem.Decode([]byte(resp.PemCertificate))
	if block == nil {
		return nil, errors.New("Google CAS response did not contain a PEM certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parsing Google CAS certificate: %w", err)
	}
	return cert, nil
}
