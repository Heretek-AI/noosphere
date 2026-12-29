// Package sceptest provides clean-room test helpers for SCEP/NDES integrations.
package sceptest

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Heretek-AI/noosphere/server/mdm/scep/envelope"
	scepserver "github.com/Heretek-AI/noosphere/server/mdm/scep/server"
	pkcs7 "github.com/smallstep/pkcs7"
	smallstepscep "github.com/smallstep/scep"
)

// SCEP OIDs from RFC 8894 / RFC 6960 public conventions.
var (
	oidSCEPMessageType    = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 2}
	oidSCEPPKIStatus      = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 3}
	oidSCEPFailInfo       = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 4}
	oidSCEPSenderNonce    = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 5}
	oidSCEPRecipientNonce = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 6}
	oidSCEPTransactionID  = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 7}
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

// NewTestSCEPServer starts a test SCEP server.
func NewTestSCEPServer(t *testing.T, opts ...TestSCEPServerOption) *TestSCEPServer {
	t.Helper()
	cfg := new(serverConfig)
	for _, opt := range opts {
		if opt != nil {
			opt(cfg)
		}
	}

	caCert := CACertificate(t)
	caKey, ok := defaultCAKey.(*rsa.PrivateKey)
	if !ok {
		t.Fatal("default test CA key is not RSA")
	}

	serviceCert := caCert
	serviceKey := caKey
	var addlCA *x509.Certificate
	if cfg.raChain {
		raKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("generate RA key: %v", err)
		}
		serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
		if err != nil {
			t.Fatalf("generate RA serial: %v", err)
		}
		now := time.Now()
		raTmpl := &x509.Certificate{
			SerialNumber:          serial,
			Subject:               pkix.Name{CommonName: "Test NDES RA"},
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(24 * time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
			BasicConstraintsValid: true,
		}
		der, err := x509.CreateCertificate(rand.Reader, raTmpl, caCert, &raKey.PublicKey, caKey)
		if err != nil {
			t.Fatalf("create RA certificate: %v", err)
		}
		raCert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("parse RA certificate: %v", err)
		}
		serviceCert = raCert
		serviceKey = raKey
		addlCA = caCert
	}

	var counter atomic.Int64
	signer := scepserver.CSRSignerContextFunc(func(_ context.Context, m *smallstepscep.CSRReqMessage) (*x509.Certificate, error) {
		if !cfg.issuance {
			return nil, errors.New("certificate issuance is not enabled")
		}
		if m == nil || m.CSR == nil {
			return nil, errors.New("missing CSR")
		}
		if cfg.challenge != "" && m.ChallengePassword != cfg.challenge {
			return nil, errors.New("invalid challenge password")
		}
		serial := big.NewInt(time.Now().UnixNano() + counter.Add(1))
		now := time.Now()
		tmpl := &x509.Certificate{
			SerialNumber:          serial,
			Subject:               m.CSR.Subject,
			NotBefore:             now.Add(-time.Minute),
			NotAfter:              now.Add(365 * 24 * time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			BasicConstraintsValid: true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, m.CSR.PublicKey, caKey)
		if err != nil {
			return nil, err
		}
		return x509.ParseCertificate(der)
	})

	var svcOpts []scepserver.ServiceOption
	if addlCA != nil {
		svcOpts = append(svcOpts, scepserver.WithAddlCA(addlCA))
	}
	svc, err := scepserver.NewService(serviceCert, serviceKey, signer, svcOpts...)
	if err != nil {
		t.Fatalf("create SCEP service: %v", err)
	}
	logger := slog.New(slog.DiscardHandler)
	endpoints := scepserver.MakeServerEndpoints(svc)
	scepHandler := scepserver.MakeHTTPHandler(endpoints, svc, logger)
	mux := http.NewServeMux()
	mux.Handle("/scep", scepHandler)
	mux.Handle("/scep/pkiclient.exe", scepHandler)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &TestSCEPServer{URL: srv.URL}
}

// NewTestNDESAdminServer starts a test NDES admin server that responds with
// the given status code and, on success, a challenge page containing password.
func NewTestNDESAdminServer(t *testing.T, password string, status int) *httptest.Server {
	t.Helper()
	respStatus := status
	if respStatus == 0 {
		respStatus = http.StatusOK
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if respStatus == http.StatusOK {
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, `<HTML><BODY>The enrollment challenge password is: <B> `+password+` </B></BODY></HTML>`)
			return
		}
		w.WriteHeader(respStatus)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// NewTestNDESAdminServerWithAuth starts a test NDES admin server that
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
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, `<HTML><BODY>The enrollment challenge password is: <B> `+password+` </B></BODY></HTML>`)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// NewTestDynamicChallengeServer starts a test dynamic challenge server.
func NewTestDynamicChallengeServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"challenge":"test-challenge"}`)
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
	key, err := rsa.GenerateKey(rand.Reader, 2048)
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

// NewCraftedServer starts a test SCEP server backed by the given handler.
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
		operation := r.URL.Query().Get("operation")
		switch operation {
		case "GetCACaps":
			_, _ = w.Write([]byte(scepserver.DefaultCACaps))
		case "GetCACert":
			if cfg.caCertResponse != nil {
				body, status := cfg.caCertResponse(crafted)
				if status >= 100 && status <= 999 {
					w.WriteHeader(status)
				}
				_, _ = w.Write(body)
				return
			}
			w.Header().Set("Content-Type", "application/pkcs7-mime")
			_, _ = w.Write(crafted.CACert.Raw)
		case "PKIOperation":
			var data []byte
			var err error
			if r.Method == http.MethodPost {
				data, err = io.ReadAll(io.LimitReader(r.Body, 4<<20))
			} else {
				data, err = base64.StdEncoding.DecodeString(r.URL.Query().Get("message"))
			}
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			msg, err := smallstepscep.ParsePKIMessage(data)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			rsaKey, ok := crafted.CAKey.(*rsa.PrivateKey)
			if !ok {
				http.Error(w, "test CA key is not RSA", http.StatusInternalServerError)
				return
			}
			if err := envelope.Decrypt(msg, crafted.CACert, rsaKey); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if handler == nil {
				http.Error(w, "no handler configured", http.StatusNotImplemented)
				return
			}
			resp, err := handler(crafted, msg)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/x-pkcs7-mime")
			_, _ = w.Write(resp)
		default:
			http.Error(w, "unsupported operation", http.StatusBadRequest)
		}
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
	if req == nil {
		t.Fatal("nil request")
	}
	switch status {
	case smallstepscep.SUCCESS:
		pick := s.CACert
		for _, cert := range certs {
			if cert == nil || req.CSRReqMessage == nil || req.CSRReqMessage.CSR == nil {
				continue
			}
			a, errA := x509.MarshalPKIXPublicKey(cert.PublicKey)
			b, errB := x509.MarshalPKIXPublicKey(req.CSRReqMessage.CSR.PublicKey)
			if errA == nil && errB == nil && string(a) == string(b) {
				pick = cert
				break
			}
		}
		if pick == s.CACert && len(certs) > 0 && certs[0] != nil {
			// No cert matched the CSR key; return the supplied certificate so
			// the client can reject a cert for the wrong key.
			pick = certs[0]
		}
		rep, err := req.Success(s.CACert, s.CAKey, pick)
		if err != nil {
			t.Fatalf("build CertRep: %v", err)
		}
		return rep.Raw
	case smallstepscep.PENDING:
		attrs := []pkcs7.Attribute{
			{Type: oidSCEPTransactionID, Value: req.TransactionID},
			{Type: oidSCEPPKIStatus, Value: status},
			{Type: oidSCEPMessageType, Value: smallstepscep.CertRep},
			{Type: oidSCEPSenderNonce, Value: req.SenderNonce},
			{Type: oidSCEPRecipientNonce, Value: req.SenderNonce},
		}
		sd, err := pkcs7.NewSignedData(nil)
		if err != nil {
			t.Fatalf("new signed data: %v", err)
		}
		if err := sd.AddSigner(s.CACert, s.CAKey, pkcs7.SignerInfoConfig{ExtraSignedAttributes: attrs}); err != nil {
			t.Fatalf("add signer: %v", err)
		}
		raw, err := sd.Finish()
		if err != nil {
			t.Fatalf("finish CertRep: %v", err)
		}
		return raw
	default:
		panic("unsupported CertRep status in test helper")
	}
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
