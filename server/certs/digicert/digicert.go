// Package digicert implements the DigiCert certificate authority integration.
package digicert

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"encoding/base64"
	"github.com/Heretek-AI/noosphere/server/fleet"
	"software.sslmate.com/src/go-pkcs12"
)

// Service implements fleet.DigiCertService.
type Service struct {
	logger *slog.Logger
	client *http.Client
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
	s := &Service{client: &http.Client{Timeout: 30 * time.Second}}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

func (s *Service) endpoint(config fleet.DigiCertCA, p string) string {
	return strings.TrimRight(config.URL, "/") + p
}

func (s *Service) doJSON(ctx context.Context, req *http.Request, apiToken string, out any) error {
	req.Header.Set("X-DC-API-Key", apiToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("DigiCert request failed with status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if out != nil && len(body) > 0 {
		if err := json.Unmarshal(body, out); err != nil {
			return fmt.Errorf("decoding DigiCert response: %w", err)
		}
	}
	return nil
}

// VerifyProfileID verifies the DigiCert certificate profile exists and is active.
func (s *Service) VerifyProfileID(ctx context.Context, config fleet.DigiCertCA) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.endpoint(config, "/mpki/api/v2/profile/"+config.ProfileID), nil)
	if err != nil {
		return err
	}
	var resp struct {
		ID     string `json:"id"`
		Name   string `json:"name"`
		Status string `json:"status"`
	}
	if err := s.doJSON(ctx, req, config.APIToken, &resp); err != nil {
		return err
	}
	if resp.Status != "" && !strings.EqualFold(resp.Status, "Active") {
		return fmt.Errorf("DigiCert profile %q is not active (status %s)", config.ProfileID, resp.Status)
	}
	return nil
}

type digicertCertificateRequest struct {
	Profile        map[string]string `json:"profile"`
	Seat           map[string]string `json:"seat"`
	CSR            string            `json:"csr"`
	DeliveryFormat string            `json:"delivery_format"`
	Attributes     map[string]any    `json:"attributes"`
}

// GetCertificate requests a certificate from DigiCert for config and returns it
// with a newly generated private key in a PKCS#12 bundle.
func (s *Service) GetCertificate(ctx context.Context, config fleet.DigiCertCA) (*fleet.DigiCertCertificate, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("generating DigiCert private key: %w", err)
	}
	tmpl := &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: config.CertificateCommonName},
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		return nil, fmt.Errorf("creating DigiCert CSR: %w", err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})

	attributes := map[string]any{
		"subject": map[string]any{"common_name": config.CertificateCommonName},
	}
	if len(config.CertificateUserPrincipalNames) > 0 {
		attributes["extensions"] = map[string]any{
			"san": map[string]any{
				"user_principal_names": config.CertificateUserPrincipalNames,
			},
		}
	}
	payload := digicertCertificateRequest{
		Profile:        map[string]string{"id": config.ProfileID},
		Seat:           map[string]string{"seat_id": config.CertificateSeatID},
		CSR:            string(csrPEM),
		DeliveryFormat: "x509",
		Attributes:     attributes,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshaling DigiCert request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpoint(config, "/mpki/api/v1/certificate"), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	var resp struct {
		SerialNumber string `json:"serial_number"`
		Certificate  string `json:"certificate"`
		Errors       []struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := s.doJSON(ctx, req, config.APIToken, &resp); err != nil {
		return nil, err
	}
	if len(resp.Errors) > 0 {
		msgs := make([]string, 0, len(resp.Errors))
		for _, e := range resp.Errors {
			msgs = append(msgs, e.Message)
		}
		return nil, errors.New(strings.Join(msgs, "; "))
	}
	block, _ := pem.Decode([]byte(resp.Certificate))
	if block == nil {
		return nil, errors.New("DigiCert response did not contain a PEM certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parsing DigiCert certificate: %w", err)
	}
	passwordBytes := make([]byte, 24)
	if _, err := rand.Read(passwordBytes); err != nil {
		return nil, fmt.Errorf("generating DigiCert PKCS#12 password: %w", err)
	}
	password := base64.RawURLEncoding.EncodeToString(passwordBytes)
	pfx, err := pkcs12.Modern.Encode(key, cert, nil, password)
	if err != nil {
		return nil, fmt.Errorf("encoding DigiCert PKCS#12: %w", err)
	}
	serial := resp.SerialNumber
	if serial == "" {
		serial = cert.SerialNumber.String()
	}
	return &fleet.DigiCertCertificate{
		PfxData:        pfx,
		Password:       password,
		NotValidBefore: cert.NotBefore,
		NotValidAfter:  cert.NotAfter,
		SerialNumber:   serial,
	}, nil
}
