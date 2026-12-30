package ejbca_test

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Heretek-AI/noosphere/server/certs/certissue"
	"github.com/Heretek-AI/noosphere/server/certs/ejbca"
	"github.com/Heretek-AI/noosphere/server/certs/ejbcatest"
	"github.com/Heretek-AI/noosphere/server/fleet"
	"github.com/stretchr/testify/require"
	"software.sslmate.com/src/go-pkcs12"
)

func p12ToPEM(t *testing.T, b64, password string) (string, string) {
	t.Helper()
	der, err := base64.StdEncoding.DecodeString(b64)
	require.NoError(t, err)
	key, cert, chain, err := pkcs12.DecodeChain(der, password)
	require.NoError(t, err)
	var certs strings.Builder
	for _, c := range append([]*x509.Certificate{cert}, chain...) {
		certs.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	return certs.String(), keyPEM
}

func TestEJBCAServiceWithFake(t *testing.T) {
	const password = "p12-password"
	fake := ejbcatest.New(t, func(s *ejbcatest.Server) {
		s.CertProfiles = []string{ejbcatest.CertProfile, "otherProfile"}
	})
	expiry := time.Now().Add(90 * 24 * time.Hour).Truncate(time.Second)
	certPEM, keyPEM := p12ToPEM(t, fake.ClientP12(t, expiry, password), password)
	cfg := fleet.EJBCA{
		Name:                          "EJBCA_WIFI",
		URL:                           fake.HTTP.URL,
		MTLSCertPEM:                   certPEM,
		MTLSKeyPEM:                    keyPEM,
		TrustCABundlePEM:              fake.ServerPEM,
		CertificateAuthorityName:      ejbcatest.CAName,
		CertificateProfileName:        ejbcatest.CertProfile,
		EndEntityProfileName:          ejbcatest.EndEntityProfile,
		CertificateCommonName:         "host.example.com",
		UsernameTemplate:              "host-user",
		CertificateUserPrincipalNames: []string{"host@example.com"},
	}
	svc := ejbca.NewService()

	require.NoError(t, svc.VerifyConnection(t.Context(), cfg))

	badCA := cfg
	badCA.CertificateAuthorityName = "NoSuchCA"
	require.ErrorContains(t, svc.VerifyConnection(t.Context(), badCA), `EJBCA CA "NoSuchCA" was not found`)

	badProfile := cfg
	badProfile.CertificateProfileName = "noSuchProfile"
	require.ErrorContains(t, svc.VerifyConnection(t.Context(), badProfile), `certificate profile "noSuchProfile" was not found`)

	issued, err := svc.GetCertificate(t.Context(), cfg)
	require.NoError(t, err)
	require.NotEmpty(t, issued.PfxData)
	key, cert, err := pkcs12.Decode(issued.PfxData, issued.Password)
	require.NoError(t, err)
	require.NotNil(t, key)
	require.Equal(t, "host.example.com", cert.Subject.CommonName)
	require.Equal(t, []string{"host@example.com"}, certissue.UPNs(cert))
	require.Equal(t, fmt.Sprintf("%040s", cert.SerialNumber.Text(16)), issued.SerialNumber)
	require.False(t, issued.NotValidAfter.IsZero())
	_, enrolls := fake.Snapshot()
	require.Len(t, enrolls, 1)
	require.Equal(t, "host-user", enrolls[0]["username"])

	// An untrusted client certificate is rejected by the fake server.
	untrusted := ejbcatest.NewCA(t, "Other CA")
	badCertPEM, badKeyPEM := p12ToPEM(t, ejbcatest.ClientP12(t, untrusted, expiry, password), password)
	badTLS := cfg
	badTLS.MTLSCertPEM = badCertPEM
	badTLS.MTLSKeyPEM = badKeyPEM
	require.ErrorContains(t, svc.VerifyConnection(t.Context(), badTLS), "EJBCA rejected the TLS client certificate")

	// Server errors are transient so profiles are retried.
	unavailable := ejbcatest.New(t, func(s *ejbcatest.Server) { s.EnrollStatus = 503 })
	downCfg := cfg
	downCfg.URL = unavailable.HTTP.URL
	downCfg.TrustCABundlePEM = unavailable.ServerPEM
	downCfg.MTLSCertPEM, downCfg.MTLSKeyPEM = p12ToPEM(t, unavailable.ClientP12(t, expiry, password), password)
	_, err = svc.GetCertificate(t.Context(), downCfg)
	var transient fleet.CertificateAuthorityTransientError
	require.ErrorAs(t, err, &transient)
}
