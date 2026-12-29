package scep

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/Heretek-AI/noosphere/server/certs/sceptest"
	"github.com/Heretek-AI/noosphere/server/fleet"
	"github.com/Heretek-AI/noosphere/server/mdm/scep/x509util"
	"github.com/stretchr/testify/require"
)

func testEnrollmentCSR(t *testing.T, challenge string) (*x509.CertificateRequest, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509util.CreateCertificateRequest(rand.Reader, &x509util.CertificateRequest{
		CertificateRequest: x509.CertificateRequest{Subject: pkix.Name{CommonName: "enroll-host"}},
		ChallengePassword:  challenge,
	}, key)
	require.NoError(t, err)
	csr, err := x509.ParseCertificateRequest(der)
	require.NoError(t, err)
	return csr, key
}

func TestEnrollmentClientGetCertificate(t *testing.T) {
	const challenge = "one-time-challenge"
	srv := sceptest.NewTestSCEPServer(t, sceptest.WithIssuance(), sceptest.WithChallenge(challenge))
	csr, key := testEnrollmentCSR(t, challenge)

	var caCertCalls atomic.Int32
	target, err := url.Parse(srv.URL)
	require.NoError(t, err)
	proxy := httputil.NewSingleHostReverseProxy(target)
	counted := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("operation") == "GetCACert" {
			caCertCalls.Add(1)
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(counted.Close)

	client := NewEnrollmentClient(nil, nil)
	cert, err := client.GetCertificate(context.Background(), counted.URL+"/scep", csr)
	require.NoError(t, err)
	require.Equal(t, "enroll-host", cert.Subject.CommonName)
	require.NoError(t, cert.CheckSignatureFrom(sceptest.CACertificate(t)))
	require.Equal(t, csr.PublicKey, cert.PublicKey)

	// A second enrollment reuses the cached CA chain.
	csr2, _ := testEnrollmentCSR(t, challenge)
	cert2, err := client.GetCertificate(context.Background(), counted.URL+"/scep", csr2)
	require.NoError(t, err)
	require.Equal(t, "enroll-host", cert2.Subject.CommonName)
	require.Equal(t, int32(1), caCertCalls.Load())
	_ = key
}

func TestEnrollmentClientRejection(t *testing.T) {
	srv := sceptest.NewTestSCEPServer(t, sceptest.WithIssuance(), sceptest.WithChallenge("right"))
	csr, _ := testEnrollmentCSR(t, "wrong")
	client := NewEnrollmentClient(nil, nil)
	_, err := client.GetCertificate(context.Background(), srv.URL+"/scep", csr)
	require.Error(t, err)
	var badRequest *fleet.BadRequestError
	require.ErrorAs(t, err, &badRequest)
	require.Contains(t, badRequest.Error(), "status FAILURE")
	require.Contains(t, badRequest.Error(), "challengePassword")
}

func TestEnrollmentClientUnreachable(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	u := srv.URL
	srv.Close()
	csr, _ := testEnrollmentCSR(t, "challenge")
	client := NewEnrollmentClient(nil, nil)
	_, err := client.GetCertificate(context.Background(), u+"/scep", csr)
	var transient fleet.CertificateAuthorityTransientError
	require.ErrorAs(t, err, &transient)
	require.Equal(t, http.StatusServiceUnavailable, transient.StatusCode())
	require.Equal(t, enrollmentRetryAfterSeconds, transient.RetryAfterSeconds)
}

func TestEnrollmentClientInvalidURL(t *testing.T) {
	client := NewEnrollmentClient(nil, nil)
	csr, _ := testEnrollmentCSR(t, "challenge")
	_, err := client.GetCertificate(context.Background(), "ftp://example.com", csr)
	var badRequest *fleet.BadRequestError
	require.ErrorAs(t, err, &badRequest)
	require.Contains(t, err.Error(), "Invalid SCEP URL")
}

func TestEnrollmentClientNilCSR(t *testing.T) {
	client := NewEnrollmentClient(nil, nil)
	_, err := client.GetCertificate(context.Background(), "https://example.com/scep", nil)
	require.Error(t, err)
	var badRequest *fleet.BadRequestError
	require.True(t, errors.As(err, &badRequest))
}
