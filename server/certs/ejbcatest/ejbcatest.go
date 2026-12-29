// Package ejbcatest provides clean-room test helpers for the EJBCA
// certificate authority integration.
package ejbcatest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"software.sslmate.com/src/go-pkcs12"
)

const (
	// CAName is the default EJBCA certificate authority name used by the fake.
	CAName = "ManagementCA"
	// CertProfile is the default EJBCA certificate profile name.
	CertProfile = "FleetCertProfile"
	// EndEntityProfile is the default EJBCA end entity profile name.
	EndEntityProfile = "FleetEndEntityProfile"
	// RESTAPIPrefix is the base path of the EJBCA REST API.
	RESTAPIPrefix = "/ejbca/ejbca-rest-api"
)

// CA describes a test certificate authority used to issue client certificates.
type CA struct {
	Name string
	Cert *x509.Certificate
	Key  *ecdsa.PrivateKey
}

// NewCA creates a test CA with the given name.
func NewCA(t *testing.T, name string) *CA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatalf("generate CA serial: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA certificate: %v", err)
	}
	return &CA{Name: name, Cert: cert, Key: key}
}

// Server is a fake EJBCA server for tests.
type Server struct {
	HTTP         *httptest.Server
	ServerPEM    string
	ClientCA     *CA
	CertProfiles []string
	EnrollStatus int

	mu          sync.Mutex
	requests    []string
	enrollments []map[string]string
}

// New starts a fake EJBCA server, applying configure when it is non-nil.
func New(t *testing.T, configure func(*Server)) *Server {
	t.Helper()
	s := &Server{
		ClientCA:     NewCA(t, CAName),
		CertProfiles: []string{CertProfile},
		EnrollStatus: http.StatusOK,
	}

	// Build a TLS server certificate signed by a test server CA. ServerPEM is
	// the CA certificate PEM the client uses as its trust bundle.
	serverCA := NewCA(t, "EJBCA Test Server CA")
	serverCert, serverKey := newLeafCert(t, serverCA, "127.0.0.1", time.Now().Add(365*24*time.Hour), true)
	tlsCert := tls.Certificate{Certificate: [][]byte{serverCert.Raw}, PrivateKey: serverKey}
	s.ServerPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverCA.Cert.Raw}))

	if configure != nil {
		configure(s)
	}

	s.HTTP = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.requests = append(s.requests, r.Method+" "+r.URL.Path)
		s.mu.Unlock()
		s.handle(t, w, r)
	}))
	clientPool := x509.NewCertPool()
	clientPool.AddCert(s.ClientCA.Cert)
	s.HTTP.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{tlsCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clientPool,
	}
	s.HTTP.StartTLS()
	t.Cleanup(s.HTTP.Close)
	return s
}

func (s *Server) handle(t *testing.T, w http.ResponseWriter, r *http.Request) {
	t.Helper()
	prefix := RESTAPIPrefix
	path := strings.TrimPrefix(r.URL.Path, prefix)
	switch {
	case r.Method == http.MethodGet && path == "/v1/ca":
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"certificate_authorities": []map[string]string{{"name": s.ClientCA.Name}},
		})
	case r.Method == http.MethodGet && strings.HasPrefix(path, "/v2/certificate/profile/"):
		profile := strings.TrimPrefix(path, "/v2/certificate/profile/")
		for _, p := range s.CertProfiles {
			if p == profile {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]string{"name": profile})
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"Certificate Profile of name "` + profile + `" was not found"}`))
	case r.Method == http.MethodPost && path == "/v1/certificate/pkcs10enroll":
		status := s.EnrollStatus
		if status == 0 {
			status = http.StatusOK
		}
		if status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		var req struct {
			CertificateRequest       string `json:"certificate_request"`
			CertificateProfileName   string `json:"certificate_profile_name"`
			EndEntityProfileName     string `json:"end_entity_profile_name"`
			CertificateAuthorityName string `json:"certificate_authority_name"`
			Username                 string `json:"username"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if req.CertificateAuthorityName != s.ClientCA.Name {
			http.Error(w, `Certificate Authority of name "`+req.CertificateAuthorityName+`" was not found`, http.StatusBadRequest)
			return
		}
		profileOK := false
		for _, p := range s.CertProfiles {
			if p == req.CertificateProfileName {
				profileOK = true
				break
			}
		}
		if !profileOK {
			http.Error(w, `Certificate Profile of name "`+req.CertificateProfileName+`" was not found`, http.StatusBadRequest)
			return
		}
		if req.EndEntityProfileName != EndEntityProfile {
			http.Error(w, `End Entity Profile of name "`+req.EndEntityProfileName+`" was not found`, http.StatusBadRequest)
			return
		}
		block, _ := pem.Decode([]byte(req.CertificateRequest))
		if block == nil {
			http.Error(w, "invalid certificate request", http.StatusBadRequest)
			return
		}
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		now := time.Now()
		tmpl := &x509.Certificate{
			SerialNumber:          serial,
			Subject:               csr.Subject,
			NotBefore:             now.Add(-time.Minute),
			NotAfter:              now.Add(365 * 24 * time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			BasicConstraintsValid: true,
			ExtraExtensions:       csr.Extensions,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, s.ClientCA.Cert, csr.PublicKey, s.ClientCA.Key)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
		s.mu.Lock()
		s.enrollments = append(s.enrollments, map[string]string{
			"certificate_request":        req.CertificateRequest,
			"certificate_profile_name":   req.CertificateProfileName,
			"end_entity_profile_name":    req.EndEntityProfileName,
			"certificate_authority_name": req.CertificateAuthorityName,
			"username":                   req.Username,
		})
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"certificate":   certPEM,
			"serial_number": cert.SerialNumber.String(),
		})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func newLeafCert(t *testing.T, ca *CA, dnsOrIP string, expiry time.Time, server bool) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatalf("generate leaf serial: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: dnsOrIP},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     expiry,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if server {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.DNSNames = []string{"localhost"}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &key.PublicKey, ca.Key)
	if err != nil {
		t.Fatalf("create leaf certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse leaf certificate: %v", err)
	}
	return cert, key
}

// Requests returns the recorded HTTP requests as "METHOD /path" strings.
func (s *Server) Requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.requests))
	copy(out, s.requests)
	return out
}

// RequestCount returns the number of recorded HTTP requests.
func (s *Server) RequestCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.requests)
}

// Snapshot returns copies of the issued certificates and enrollments recorded
// by the fake server.
func (s *Server) Snapshot() ([]map[string]string, []map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	certs := make([]map[string]string, 0)
	enrolls := make([]map[string]string, len(s.enrollments))
	for i, e := range s.enrollments {
		copied := make(map[string]string, len(e))
		for k, v := range e {
			copied[k] = v
		}
		enrolls[i] = copied
	}
	return certs, enrolls
}

// ClientP12 returns a base64-encoded PKCS#12 client certificate for the fake
// server's client CA.
func (s *Server) ClientP12(t *testing.T, expiry time.Time, password string) string {
	t.Helper()
	return ClientP12(t, s.ClientCA, expiry, password)
}

// ClientP12 returns a base64-encoded PKCS#12 client certificate for ca.
func ClientP12(t *testing.T, ca *CA, expiry time.Time, password string) string {
	t.Helper()
	return ClientP12Between(t, ca, time.Now().Add(-time.Hour), expiry, password)
}

// ClientP12Between returns a base64-encoded PKCS#12 client certificate for ca
// with the given validity window.
func ClientP12Between(t *testing.T, ca *CA, notBefore, notAfter time.Time, password string) string {
	t.Helper()
	if ca == nil || ca.Cert == nil || ca.Key == nil {
		t.Fatal("invalid client CA")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate client key: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatalf("generate client serial: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "ejbca-client"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &key.PublicKey, ca.Key)
	if err != nil {
		t.Fatalf("create client certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse client certificate: %v", err)
	}
	pfx, err := pkcs12.Modern.Encode(key, cert, nil, password)
	if err != nil {
		t.Fatalf("encode PKCS#12: %v", err)
	}
	return base64.StdEncoding.EncodeToString(pfx)
}
