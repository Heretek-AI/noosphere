// Package ejbca implements the EJBCA certificate authority REST integration
// over mutual TLS.
package ejbca

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Heretek-AI/noosphere/server/fleet"
	"software.sslmate.com/src/go-pkcs12"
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

func (s *Service) httpClient(config fleet.EJBCA) (*http.Client, error) {
	if config.MTLSCertPEM == "" || config.MTLSKeyPEM == "" {
		return nil, errors.New("EJBCA client certificate and key are required")
	}
	cert, err := tls.X509KeyPair([]byte(config.MTLSCertPEM), []byte(config.MTLSKeyPEM))
	if err != nil {
		return nil, fmt.Errorf("parsing EJBCA client certificate: %w", err)
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	if config.TrustCABundlePEM != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(config.TrustCABundlePEM)) {
			return nil, errors.New("parsing EJBCA trust CA bundle")
		}
		tlsCfg.RootCAs = pool
	}
	tr.TLSClientConfig = tlsCfg
	return &http.Client{Transport: tr, Timeout: 30 * time.Second}, nil
}

func (s *Service) do(ctx context.Context, client *http.Client, config fleet.EJBCA, method, path string, body any) ([]byte, int, error) {
	base := strings.TrimRight(config.URL, "/") + "/ejbca/ejbca-rest-api"
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, 0, err
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, reader)
	if err != nil {
		return nil, 0, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		var certErr *tls.CertificateVerificationError
		if errors.As(err, &certErr) || strings.Contains(strings.ToLower(err.Error()), "certificate") ||
			strings.Contains(strings.ToLower(err.Error()), "tls") {
			return nil, 0, fmt.Errorf("EJBCA rejected the TLS client certificate: %w", err)
		}
		return nil, 0, fmt.Errorf("EJBCA request failed: %w", err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	return respBody, resp.StatusCode, nil
}

// VerifyConnection checks that EJBCA accepts the client certificate, that the
// CA exists, and that the certificate profile exists.
func (s *Service) VerifyConnection(ctx context.Context, config fleet.EJBCA) error {
	client, err := s.httpClient(config)
	if err != nil {
		return err
	}
	body, status, err := s.do(ctx, client, config, http.MethodGet, "/v1/ca", nil)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("EJBCA rejected the TLS client certificate or request (status %d)", status)
	}
	var caResp struct {
		CertificateAuthorities []struct {
			Name string `json:"name"`
		} `json:"certificate_authorities"`
		// Some EJBCA versions return a bare array.
	}
	if err := json.Unmarshal(body, &caResp); err != nil {
		var bare []struct {
			Name string `json:"name"`
		}
		if err2 := json.Unmarshal(body, &bare); err2 != nil {
			return fmt.Errorf("parsing EJBCA CAs: %w", err)
		}
		for _, ca := range bare {
			caResp.CertificateAuthorities = append(caResp.CertificateAuthorities, struct {
				Name string `json:"name"`
			}{Name: ca.Name})
		}
	}
	foundCA := false
	for _, ca := range caResp.CertificateAuthorities {
		if ca.Name == config.CertificateAuthorityName {
			foundCA = true
			break
		}
	}
	if !foundCA {
		return fmt.Errorf("EJBCA CA %q was not found", config.CertificateAuthorityName)
	}
	profile := url.PathEscape(config.CertificateProfileName)
	body, status, err = s.do(ctx, client, config, http.MethodGet, "/v2/certificate/profile/"+profile, nil)
	if err != nil {
		return err
	}
	if status == http.StatusNotFound || strings.Contains(string(body), "not found") {
		return fmt.Errorf("certificate profile %q was not found", config.CertificateProfileName)
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("EJBCA certificate profile request failed (status %d): %s", status, strings.TrimSpace(string(body)))
	}
	return nil
}

// GetCertificate enrolls a certificate with EJBCA and returns it with a newly
// generated private key in a PKCS#12 bundle.
func (s *Service) GetCertificate(ctx context.Context, config fleet.EJBCA) (*fleet.EJBCACertificate, error) {
	client, err := s.httpClient(config)
	if err != nil {
		return nil, err
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("generating EJBCA private key: %w", err)
	}
	tmpl := &x509.CertificateRequest{Subject: pkix.Name{CommonName: config.CertificateCommonName}}
	if len(config.CertificateUserPrincipalNames) > 0 {
		san, err := buildUPNSANExtension(config.CertificateUserPrincipalNames)
		if err != nil {
			return nil, fmt.Errorf("building EJBCA subject alternative name: %w", err)
		}
		tmpl.ExtraExtensions = []pkix.Extension{san}
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		return nil, fmt.Errorf("creating EJBCA CSR: %w", err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	req := map[string]any{
		"certificate_request":        string(csrPEM),
		"certificate_profile_name":   config.CertificateProfileName,
		"end_entity_profile_name":    config.EndEntityProfileName,
		"certificate_authority_name": config.CertificateAuthorityName,
		"username":                   config.UsernameTemplate,
	}
	body, status, err := s.do(ctx, client, config, http.MethodPost, "/v1/certificate/pkcs10enroll", req)
	if err != nil {
		if strings.HasPrefix(err.Error(), "EJBCA request failed:") {
			return nil, fleet.CertificateAuthorityTransientError{
				Message:           fmt.Sprintf("EJBCA enrollment failed: %v", err),
				RetryAfterSeconds: 5,
			}
		}
		return nil, err
	}
	if status == http.StatusTooManyRequests || status >= 500 {
		return nil, fleet.CertificateAuthorityTransientError{
			Message:           fmt.Sprintf("EJBCA enrollment failed (status %d): %s", status, strings.TrimSpace(string(body))),
			RetryAfterSeconds: 5,
		}
	}
	if status < 200 || status >= 300 {
		return nil, fmt.Errorf("EJBCA enrollment failed (status %d): %s", status, strings.TrimSpace(string(body)))
	}
	var resp struct {
		Certificate  string `json:"certificate"`
		SerialNumber string `json:"serial_number"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("parsing EJBCA enrollment response: %w", err)
	}
	certPEM := resp.Certificate
	if certPEM == "" {
		return nil, errors.New("EJBCA enrollment response did not include a certificate")
	}
	var cert *x509.Certificate
	if block, _ := pem.Decode([]byte(certPEM)); block != nil {
		cert, err = x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parsing EJBCA certificate: %w", err)
		}
	} else if der, decErr := base64.StdEncoding.DecodeString(strings.TrimSpace(certPEM)); decErr == nil {
		cert, err = x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("parsing EJBCA certificate: %w", err)
		}
	} else {
		return nil, errors.New("EJBCA returned an unparseable certificate")
	}
	passwordBytes := make([]byte, 24)
	if _, err := rand.Read(passwordBytes); err != nil {
		return nil, err
	}
	password := base64.RawURLEncoding.EncodeToString(passwordBytes)
	pfx, err := pkcs12.Modern.Encode(key, cert, nil, password)
	if err != nil {
		return nil, fmt.Errorf("encoding EJBCA PKCS#12: %w", err)
	}
	serial := resp.SerialNumber
	if serial == "" {
		serial = cert.SerialNumber.String()
	}
	return &fleet.EJBCACertificate{
		PfxData:        pfx,
		Password:       password,
		NotValidBefore: cert.NotBefore,
		NotValidAfter:  cert.NotAfter,
		SerialNumber:   serial,
	}, nil
}

var (
	oidSAN = asn1.ObjectIdentifier{2, 5, 29, 17}
	oidUPN = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3}
)

// buildUPNSANExtension creates a SubjectAltName extension containing Microsoft
// user principal name OtherName entries per RFC 5280.
func buildUPNSANExtension(upns []string) (pkix.Extension, error) {
	names := make([]asn1.RawValue, 0, len(upns))
	for _, upn := range upns {
		oidDER, err := asn1.Marshal(oidUPN)
		if err != nil {
			return pkix.Extension{}, err
		}
		valueDER, err := asn1.MarshalWithParams(upn, "utf8")
		if err != nil {
			return pkix.Extension{}, err
		}
		explicit := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: valueDER}
		explicitDER, err := asn1.Marshal(explicit)
		if err != nil {
			return pkix.Extension{}, err
		}
		content := append(append([]byte{}, oidDER...), explicitDER...)
		names = append(names, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: content})
	}
	value, err := asn1.Marshal(names)
	if err != nil {
		return pkix.Extension{}, err
	}
	return pkix.Extension{Id: oidSAN, Value: value}, nil
}
