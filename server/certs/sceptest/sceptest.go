// Package sceptest provides test helpers for SCEP-based certificate authority
// integrations. This build ships clean-room stubs that keep callers compiling.
package sceptest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	smallstepscep "github.com/smallstep/scep"
)

// TestSCEPServer is a test SCEP server.
type TestSCEPServer struct {
	URL string
}

// TestSCEPServerOption configures a test SCEP server.
type TestSCEPServerOption func(*serverConfig)

type serverConfig struct {
	raChain        bool
	issuance       bool
	challenge      string
	caCertResponse func(*CraftedServer) ([]byte, int)
}

// WithRAChain makes the server return an RA certificate chain.
func WithRAChain() TestSCEPServerOption {
	return func(c *serverConfig) { c.raChain = true }
}

// WithIssuance enables certificate issuance on the server.
func WithIssuance() TestSCEPServerOption {
	return func(c *serverConfig) { c.issuance = true }
}

// WithChallenge sets the challenge password accepted by the server.
func WithChallenge(challenge string) TestSCEPServerOption {
	return func(c *serverConfig) { c.challenge = challenge }
}

// WithCACertResponse configures the CA certificate response for a crafted server.
func WithCACertResponse(fn func(*CraftedServer) ([]byte, int)) TestSCEPServerOption {
	return func(c *serverConfig) { c.caCertResponse = fn }
}

// NewTestSCEPServer starts a stub SCEP server for tests.
func NewTestSCEPServer(t *testing.T, opts ...TestSCEPServerOption) *TestSCEPServer {
	t.Helper()
	cfg := new(serverConfig)
	for _, opt := range opts {
		if opt != nil {
			opt(cfg)
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotImplemented)
	}))
	t.Cleanup(srv.Close)
	return &TestSCEPServer{URL: srv.URL}
}

// NewTestNDESAdminServer starts a stub NDES admin server that responds with
// the given status code.
func NewTestNDESAdminServer(t *testing.T, password string, status int) *httptest.Server {
	t.Helper()
	respStatus := status
	if respStatus == 0 {
		respStatus = http.StatusOK
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(respStatus)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// NewTestNDESAdminServerWithAuth starts a stub NDES admin server that
// authenticates requests using auth and counts authenticated requests.
func NewTestNDESAdminServerWithAuth(
	t *testing.T,
	auth func(username, password string) bool,
	requestCounter *atomic.Int64,
) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		username, password, ok := r.BasicAuth()
		if !ok || auth == nil || !auth(username, password) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if requestCounter != nil {
			requestCounter.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// NewTestDynamicChallengeServer starts a stub dynamic challenge server.
func NewTestDynamicChallengeServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotImplemented)
	}))
	t.Cleanup(srv.Close)
	return srv
}

var (
	defaultCAOnce sync.Once
	defaultCACert *x509.Certificate
	defaultCAKey  crypto.Signer
)

func createSelfSignedCert(t *testing.T, name string, usage x509.KeyUsage) (*x509.Certificate, crypto.Signer) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 62)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		t.Fatalf("generate serial: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              usage,
		BasicConstraintsValid: true,
		IsCA:                  usage&x509.KeyUsageCertSign != 0,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return cert, key
}

// NewSelfSignedCert creates a self-signed certificate and its key.
func NewSelfSignedCert(t *testing.T, name string, usage x509.KeyUsage) (*x509.Certificate, crypto.Signer) {
	t.Helper()
	return createSelfSignedCert(t, name, usage)
}

// CACertificate returns the CA certificate used by the test SCEP server.
func CACertificate(t *testing.T) *x509.Certificate {
	t.Helper()
	defaultCAOnce.Do(func() {
		defaultCACert, defaultCAKey = createSelfSignedCert(t, "Test NDES CA", x509.KeyUsageCertSign|x509.KeyUsageDigitalSignature)
	})
	return defaultCACert
}

// CraftedServer is a test SCEP server whose responses are crafted by a
// callback.
type CraftedServer struct {
	URL    string
	CACert *x509.Certificate
	CAKey  crypto.PrivateKey
}

// NewCraftedServer starts a stub SCEP server backed by the given handler.
func NewCraftedServer(
	t *testing.T,
	handler func(s *CraftedServer, req *smallstepscep.PKIMessage) ([]byte, error),
	opts ...TestSCEPServerOption,
) *CraftedServer {
	t.Helper()
	cfg := new(serverConfig)
	for _, opt := range opts {
		if opt != nil {
			opt(cfg)
		}
	}
	caCert, caKey := createSelfSignedCert(t, "Test NDES CA", x509.KeyUsageCertSign|x509.KeyUsageDigitalSignature)
	crafted := &CraftedServer{
		CACert: caCert,
		CAKey:  caKey,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cfg.caCertResponse != nil {
			body, status := cfg.caCertResponse(crafted)
			if status != 0 {
				w.WriteHeader(status)
			}
			_, _ = w.Write(body)
			return
		}
		w.WriteHeader(http.StatusNotImplemented)
	}))
	t.Cleanup(srv.Close)
	crafted.URL = srv.URL
	return crafted
}

// Issue creates a certificate for the CSR in req signed by the crafted server's CA.
func (s *CraftedServer) Issue(t *testing.T, req *smallstepscep.PKIMessage) *x509.Certificate {
	t.Helper()
	if req == nil || req.CSRReqMessage == nil || req.CSRReqMessage.CSR == nil {
		t.Fatal("request has no CSR")
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatalf("generate serial: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      req.CSRReqMessage.CSR.Subject,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	if s.CACert == nil || s.CAKey == nil {
		t.Fatal("crafted server has no CA")
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, s.CACert, req.CSRReqMessage.CSR.PublicKey, s.CAKey)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return cert
}

// CertRep builds a CertRep response for req.
func (s *CraftedServer) CertRep(
	t *testing.T,
	req *smallstepscep.PKIMessage,
	status smallstepscep.PKIStatus,
	certs []*x509.Certificate,
) []byte {
	t.Helper()
	return nil
}

// Fail builds a FAILURE response for req with the given fail info.
func (s *CraftedServer) Fail(req *smallstepscep.PKIMessage, info string) ([]byte, error) {
	if req == nil || s.CACert == nil || s.CAKey == nil {
		return nil, errors.New("cannot build failure response")
	}
	msg, err := req.Fail(s.CACert, s.CAKey, smallstepscep.FailInfo(info))
	if err != nil {
		return nil, err
	}
	return msg.Raw, nil
}

// Succeed builds a SUCCESS response for the parsed request msg.
func (s *CraftedServer) Succeed(t *testing.T, msg *smallstepscep.PKIMessage) ([]byte, error) {
	t.Helper()
	if msg == nil || s.CACert == nil || s.CAKey == nil {
		return nil, errors.New("cannot build success response")
	}
	cert := s.Issue(t, msg)
	rep, err := msg.Success(s.CACert, s.CAKey, cert)
	if err != nil {
		return nil, err
	}
	return rep.Raw, nil
}
