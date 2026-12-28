// Package ejbcatest provides test helpers for the EJBCA certificate authority
// integration. This build ships clean-room stubs that keep callers compiling.
package ejbcatest

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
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
}

// NewCA creates a test CA with the given name.
func NewCA(t *testing.T, name string) *CA {
	t.Helper()
	return &CA{Name: name}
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
	if configure != nil {
		configure(s)
	}
	s.HTTP = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.requests = append(s.requests, r.Method+" "+r.URL.Path)
		s.mu.Unlock()
		w.WriteHeader(http.StatusNotImplemented)
	}))
	t.Cleanup(s.HTTP.Close)
	return s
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
	return ""
}
