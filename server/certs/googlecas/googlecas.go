// Package googlecas implements the Google Cloud Certificate Authority Service
// certificate authority integration.
package googlecas

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Heretek-AI/noosphere/pkg/fleethttp"
	"github.com/Heretek-AI/noosphere/server/certs/certissue"
	"github.com/Heretek-AI/noosphere/server/fleet"
	"github.com/google/uuid"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
	privateca "google.golang.org/api/privateca/v1"
)

const (
	googleTokenEndpoint = "https://oauth2.googleapis.com/token"
	googleHTTPTimeout   = 60 * time.Second
	retryAfterSeconds   = 5
)

// Service implements fleet.GoogleCASService.
type Service struct {
	logger *slog.Logger

	mu      sync.Mutex
	clients map[string]*privateca.Service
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
	s := &Service{clients: make(map[string]*privateca.Service)}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// canonicalKeyJSON validates the service account key and makes sure token
// exchange always goes to Google's token endpoint, not a URL supplied by a
// potentially compromised key file.
func canonicalKeyJSON(raw string) ([]byte, string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, "", errors.New("Google CAS service account key is required")
	}
	var key map[string]any
	if err := json.Unmarshal([]byte(trimmed), &key); err != nil || key == nil {
		return nil, "", errors.New("Google CAS service account key must be a JSON object")
	}
	key["token_uri"] = googleTokenEndpoint
	canonical, err := json.Marshal(key)
	if err != nil {
		return nil, "", fmt.Errorf("encoding Google CAS service account key: %w", err)
	}
	sum := sha256.Sum256(canonical)
	return canonical, fmt.Sprintf("%x", sum), nil
}

func (s *Service) client(ctx context.Context, ca fleet.GoogleCASCA) (*privateca.Service, error) {
	keyJSON, keyHash, err := canonicalKeyJSON(string(ca.APIKeyJSON))
	if err != nil {
		return nil, &fleet.BadRequestError{Message: "Google CAS service account key is invalid."}
	}
	cacheKey := fmt.Sprintf("%d:%s", ca.ID, keyHash)

	s.mu.Lock()
	client := s.clients[cacheKey]
	s.mu.Unlock()
	if client != nil {
		return client, nil
	}

	httpClient := fleethttp.NewClient(fleethttp.WithTimeout(googleHTTPTimeout))
	oauthCtx := context.WithValue(ctx, oauth2.HTTPClient, httpClient)
	creds, err := google.CredentialsFromJSONWithType(oauthCtx, keyJSON, google.ServiceAccount, privateca.CloudPlatformScope)
	if err != nil {
		return nil, &fleet.BadRequestError{Message: "Google CAS service account key is invalid."}
	}
	authedClient := &http.Client{
		Transport: &oauth2.Transport{
			Base:   httpClient.Transport,
			Source: creds.TokenSource,
		},
		Timeout: googleHTTPTimeout,
	}
	svc, err := privateca.NewService(ctx, option.WithHTTPClient(authedClient))
	if err != nil {
		return nil, &fleet.BadRequestError{Message: "Could not create the Google CAS client. Check the service account key."}
	}

	s.mu.Lock()
	if existing := s.clients[cacheKey]; existing != nil {
		s.mu.Unlock()
		return existing, nil
	}
	s.clients[cacheKey] = svc
	s.mu.Unlock()
	return svc, nil
}

func isTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr interface{ Timeout() bool }
	return errors.As(err, &netErr) && netErr.Timeout()
}

func mapIssueError(err error) error {
	var apiErr *googleapi.Error
	if errors.As(err, &apiErr) {
		switch {
		case apiErr.Code == http.StatusTooManyRequests || apiErr.Code >= 500:
			return fleet.CertificateAuthorityTransientError{
				Message:           "Google CAS is temporarily unavailable. Try again later.",
				RetryAfterSeconds: retryAfterSeconds,
			}
		case apiErr.Code == http.StatusUnauthorized || apiErr.Code == http.StatusForbidden:
			return &fleet.BadRequestError{Message: "Google CAS refused the certificate request. Check that the service account can manage certificates in the configured CA pool."}
		case apiErr.Code == http.StatusNotFound:
			return &fleet.BadRequestError{Message: "Google CAS couldn't find the configured CA pool. Check the certificate authority's project, location, and CA pool."}
		default:
			return &fleet.BadRequestError{Message: "Google CAS refused the certificate request. Check the CA pool's issuance policy and that the request matches it."}
		}
	}
	var retrieveErr *oauth2.RetrieveError
	if errors.As(err, &retrieveErr) {
		return fleet.CertificateAuthorityTransientError{
			Message:           "Could not authenticate with Google CAS. Try again later.",
			RetryAfterSeconds: retryAfterSeconds,
		}
	}
	if isTimeout(err) || errors.Is(err, context.DeadlineExceeded) {
		return fleet.CertificateAuthorityTransientError{
			Message:           "Google CAS did not respond in time. Try again later.",
			RetryAfterSeconds: retryAfterSeconds,
		}
	}
	// Connection failures, DNS errors and token endpoint outages are
	// expected to clear on their own.
	return fleet.CertificateAuthorityTransientError{
		Message:           "Could not reach Google CAS. Try again later.",
		RetryAfterSeconds: retryAfterSeconds,
	}
}

// VerifyCAPool checks that the service account key can read the CA pool.
func (s *Service) VerifyCAPool(ctx context.Context, ca fleet.GoogleCASCA) error {
	svc, err := s.client(ctx, ca)
	if err != nil {
		return err
	}
	_, err = svc.Projects.Locations.CaPools.Get(ca.CAPoolResourceName()).Context(ctx).Do()
	if err != nil {
		var apiErr *googleapi.Error
		if errors.As(err, &apiErr) && (apiErr.Code == http.StatusTooManyRequests || apiErr.Code >= 500) {
			return fleet.CertificateAuthorityTransientError{
				Message:           "Google CAS is temporarily unavailable. Try again later.",
				RetryAfterSeconds: retryAfterSeconds,
			}
		}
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
	for _, upn := range certissue.CSRUPNs(csr) {
		encoded, err := asn1.MarshalWithParams(upn, "utf8")
		if err != nil {
			return nil, fmt.Errorf("encoding UPN for Google CAS: %w", err)
		}
		san.CustomSans = append(san.CustomSans, &privateca.X509Extension{
			ObjectId: &privateca.ObjectId{ObjectIdPath: []int64{1, 3, 6, 1, 4, 1, 311, 20, 2, 3}},
			Value:    base64.StdEncoding.EncodeToString(encoded),
		})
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
		return nil, mapIssueError(err)
	}
	block, _ := pem.Decode([]byte(resp.PemCertificate))
	if block == nil {
		return nil, errors.New("Google CAS response did not contain a PEM certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parsing Google CAS certificate: %w", err)
	}
	if s.logger != nil {
		s.logger.InfoContext(ctx, "Google CAS returned a certificate",
			"ca_pool", ca.CAPool, "certificate_name", resp.Name, "serial", cert.SerialNumber.String())
	}
	return cert, nil
}
