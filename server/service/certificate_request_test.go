package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Heretek-AI/noosphere/pkg/optjson"
	"github.com/Heretek-AI/noosphere/server/config"
	authz_ctx "github.com/Heretek-AI/noosphere/server/contexts/authz"
	"github.com/Heretek-AI/noosphere/server/fleet"
	"github.com/Heretek-AI/noosphere/server/hostidentity/httpsig"
	hostidentity_types "github.com/Heretek-AI/noosphere/server/hostidentity/types"
	fleet_mock "github.com/Heretek-AI/noosphere/server/mock"
	googlecas_mock "github.com/Heretek-AI/noosphere/server/mock/googlecas"
	scep_mock "github.com/Heretek-AI/noosphere/server/mock/scep"
	"github.com/Heretek-AI/noosphere/server/ptr"
	"github.com/smallstep/pkcs7"
	"github.com/stretchr/testify/require"
)

func certRequestErrStatus(err error) int {
	var sc interface{ StatusCode() int }
	if errors.As(err, &sc) {
		return sc.StatusCode()
	}
	var st interface{ Status() int }
	if errors.As(err, &st) {
		return st.Status()
	}
	var pe *fleet.PermissionError
	if errors.As(err, &pe) {
		return http.StatusForbidden
	}
	var iae *fleet.InvalidArgumentError
	if errors.As(err, &iae) {
		return http.StatusUnprocessableEntity
	}
	var badReq *fleet.BadRequestError
	if errors.As(err, &badReq) {
		return http.StatusBadRequest
	}
	return http.StatusInternalServerError
}

func issuedCertForCSR(t *testing.T, csr *x509.CertificateRequest, mutate func(*x509.Certificate)) *x509.Certificate {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               csr.Subject,
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		ExtraExtensions:       csr.Extensions,
	}
	if mutate != nil {
		mutate(tmpl)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, csr.PublicKey, caKey)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

func googleCASCA() *fleet.CertificateAuthority {
	return &fleet.CertificateAuthority{
		ID:                  1,
		Type:                string(fleet.CATypeGoogleCAS),
		Name:                ptr.String("GOOGLE_CA"),
		URL:                 ptr.String("https://ca.example.com"),
		GoogleCASProject:    ptr.String("project"),
		GoogleCASLocation:   ptr.String("us-central1"),
		GoogleCASCAPool:     ptr.String("pool"),
		GoogleCASAPIKeyJSON: ptr.String(`{"type":"service_account"}`),
	}
}

func ndesCA() *fleet.CertificateAuthority {
	return &fleet.CertificateAuthority{
		ID:   2,
		Type: string(fleet.CATypeNDESSCEPProxy),
		Name: ptr.String("NDES"),
		URL:  ptr.String("https://scep.example.com/scep"),
	}
}

func newCertRequestTestService(t *testing.T, ds *fleet_mock.Store, opts *TestServerOpts) (fleet.Service, context.Context) {
	t.Helper()
	if opts == nil {
		opts = &TestServerOpts{}
	}
	if ds.AppConfigFunc == nil {
		ds.AppConfigFunc = func(context.Context) (*fleet.AppConfig, error) {
			return &fleet.AppConfig{}, nil
		}
	}
	svc, baseCtx := newTestService(t, ds, nil, nil, opts)
	return svc, baseCtx
}

func TestRequestCertificateGoogleCAS(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	upn := "alice@example.com"
	der := testCSRDER(t, key, pkix.Name{CommonName: "CustomerUserNetworkAccess:" + upn},
		[]pkix.Extension{testSANExtension(testUPNGeneralName(upn))}, "")
	csrPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	csr, err := parseRequestCertificateCSR(csrPEM)
	require.NoError(t, err)
	issued := issuedCertForCSR(t, csr, nil)

	ds := new(fleet_mock.Store)
	ds.GetCertificateAuthorityByIDFunc = func(context.Context, uint, bool) (*fleet.CertificateAuthority, error) {
		return googleCASCA(), nil
	}
	gcas := &googlecas_mock.Service{
		IssueCertificateFunc: func(_ context.Context, ca fleet.GoogleCASCA, got *x509.CertificateRequest) (*x509.Certificate, error) {
			require.Equal(t, "pool", ca.CAPool)
			require.Equal(t, csr.Raw, got.Raw)
			return issued, nil
		},
	}
	svc, baseCtx := newCertRequestTestService(t, ds, &TestServerOpts{GoogleCASService: gcas})
	ctx := newAdminCtx(baseCtx)

	out, err := svc.RequestCertificate(ctx, fleet.RequestCertificatePayload{ID: 1, CSR: csrPEM, ReturnPEMCertificate: true})
	require.NoError(t, err)
	block, _ := pem.Decode([]byte(*out))
	require.NotNil(t, block)
	require.Equal(t, "CERTIFICATE", block.Type)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	require.Equal(t, issued.Raw, cert.Raw)

	out, err = svc.RequestCertificate(ctx, fleet.RequestCertificatePayload{ID: 1, CSR: csrPEM})
	require.NoError(t, err)
	block, _ = pem.Decode([]byte(*out))
	require.NotNil(t, block)
	require.Equal(t, "PKCS7", block.Type)
	_, err = pkcs7.Parse(block.Bytes)
	require.NoError(t, err)

	t.Run("CSR shape validated", func(t *testing.T) {
		badDER := testCSRDER(t, key, pkix.Name{CommonName: "x"},
			[]pkix.Extension{testSANExtension(testUPNGeneralName(upn), testEmailGeneralName(upn))}, "")
		_, err := svc.RequestCertificate(ctx, fleet.RequestCertificatePayload{
			ID: 1, CSR: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: badDER})),
		})
		require.Error(t, err)
		require.Equal(t, http.StatusBadRequest, certRequestErrStatus(err))
		require.Contains(t, err.Error(), "Invalid CSR")
	})

	for name, mutate := range map[string]func(*x509.Certificate){
		"wrong key": func(c *x509.Certificate) { c.PublicKey = nil },
		"CA cert":   func(c *x509.Certificate) { c.IsCA = true; c.BasicConstraintsValid = true },
		"cert sign": func(c *x509.Certificate) { c.KeyUsage |= x509.KeyUsageCertSign },
		"CRL sign":  func(c *x509.Certificate) { c.KeyUsage |= x509.KeyUsageCRLSign },
		"OCSP sign": func(c *x509.Certificate) { c.ExtKeyUsage = append(c.ExtKeyUsage, x509.ExtKeyUsageOCSPSigning) },
		"extra SAN": func(c *x509.Certificate) {
			c.ExtraExtensions = []pkix.Extension{testSANExtension(testUPNGeneralName(upn), testEmailGeneralName(upn))}
		},
		"wrong UPN": func(c *x509.Certificate) {
			c.ExtraExtensions = []pkix.Extension{testSANExtension(testUPNGeneralName("bob@example.com"))}
		},
	} {
		t.Run("issued "+name+" refused", func(t *testing.T) {
			var bad *x509.Certificate
			if name == "wrong key" {
				otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				require.NoError(t, err)
				der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: csr.Subject, ExtraExtensions: csr.Extensions}, otherKey)
				require.NoError(t, err)
				otherCSR, err := x509.ParseCertificateRequest(der)
				require.NoError(t, err)
				bad = issuedCertForCSR(t, otherCSR, mutate)
			} else {
				bad = issuedCertForCSR(t, csr, mutate)
			}
			gcas.IssueCertificateFunc = func(context.Context, fleet.GoogleCASCA, *x509.CertificateRequest) (*x509.Certificate, error) {
				return bad, nil
			}
			_, err := svc.RequestCertificate(ctx, fleet.RequestCertificatePayload{ID: 1, CSR: csrPEM})
			require.Error(t, err)
			require.Equal(t, http.StatusBadGateway, certRequestErrStatus(err))
		})
	}

	t.Run("transient propagated", func(t *testing.T) {
		gcas.IssueCertificateFunc = func(context.Context, fleet.GoogleCASCA, *x509.CertificateRequest) (*x509.Certificate, error) {
			return nil, fleet.CertificateAuthorityTransientError{Message: "try later", RetryAfterSeconds: 5}
		}
		_, err := svc.RequestCertificate(ctx, fleet.RequestCertificatePayload{ID: 1, CSR: csrPEM})
		require.Equal(t, http.StatusServiceUnavailable, certRequestErrStatus(err))
	})
}

func TestRequestCertificateNDES(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der := testCSRDER(t, key, pkix.Name{CommonName: "host"}, nil, "challenge")
	csrPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	csr, err := parseRequestCertificateCSR(csrPEM)
	require.NoError(t, err)
	issued := issuedCertForCSR(t, csr, nil)
	var called atomic.Bool
	scepClient := &scep_mock.SCEPEnrollmentClient{
		GetCertificateFunc: func(_ context.Context, rawURL string, got *x509.CertificateRequest) (*x509.Certificate, error) {
			called.Store(true)
			require.Equal(t, "https://scep.example.com/scep", rawURL)
			require.Equal(t, csr.Raw, got.Raw)
			return issued, nil
		},
	}
	ds := new(fleet_mock.Store)
	ds.GetCertificateAuthorityByIDFunc = func(context.Context, uint, bool) (*fleet.CertificateAuthority, error) {
		return ndesCA(), nil
	}
	svc, baseCtx := newCertRequestTestService(t, ds, &TestServerOpts{SCEPEnrollmentClient: scepClient})
	ctx := newAdminCtx(baseCtx)

	out, err := svc.RequestCertificate(ctx, fleet.RequestCertificatePayload{ID: 2, CSR: csrPEM, ReturnPEMCertificate: true})
	require.NoError(t, err)
	require.True(t, called.Load())
	require.Contains(t, *out, "BEGIN CERTIFICATE")

	t.Run("rejection propagated", func(t *testing.T) {
		scepClient.GetCertificateFunc = func(context.Context, string, *x509.CertificateRequest) (*x509.Certificate, error) {
			return nil, &fleet.BadRequestError{Message: "rejected"}
		}
		_, err := svc.RequestCertificate(ctx, fleet.RequestCertificatePayload{ID: 2, CSR: csrPEM})
		require.Equal(t, http.StatusBadRequest, certRequestErrStatus(err))
	})

	t.Run("wrong key refused", func(t *testing.T) {
		otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		otherDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: csr.Subject}, otherKey)
		require.NoError(t, err)
		otherCSR, err := x509.ParseCertificateRequest(otherDER)
		require.NoError(t, err)
		bad := issuedCertForCSR(t, otherCSR, nil)
		scepClient.GetCertificateFunc = func(context.Context, string, *x509.CertificateRequest) (*x509.Certificate, error) {
			return bad, nil
		}
		_, err = svc.RequestCertificate(ctx, fleet.RequestCertificatePayload{ID: 2, CSR: csrPEM})
		require.Error(t, err)
	})

	t.Run("unsupported CA type", func(t *testing.T) {
		ds.GetCertificateAuthorityByIDFunc = func(context.Context, uint, bool) (*fleet.CertificateAuthority, error) {
			return &fleet.CertificateAuthority{ID: 3, Type: string(fleet.CATypeDigiCert), Name: ptr.String("DC")}, nil
		}
		_, err := svc.RequestCertificate(ctx, fleet.RequestCertificatePayload{ID: 3, CSR: csrPEM})
		require.ErrorContains(t, err, "not supported")
	})
}

func TestRequestCertificateEST(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	upn := "alice@example.com"
	der := testCSRDER(t, key, pkix.Name{CommonName: "host"},
		[]pkix.Extension{testSANExtension(testUPNGeneralName(upn), testEmailGeneralName(upn))}, "")
	csrPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	csr, err := parseRequestCertificateCSR(csrPEM)
	require.NoError(t, err)
	issued := issuedCertForCSR(t, csr, nil)
	issuedPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issued.Raw})

	var gotBody []byte
	var gotAuth atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/simplereenroll" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		username, password, ok := r.BasicAuth()
		gotAuth.Store(ok && username == "user" && password == "pass")
		gotBody, _ = io.ReadAll(r.Body)
		if r.Header.Get("Content-Type") != "application/pkcs10" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/pkcs7-mime")
		_, _ = w.Write(issuedPEM)
	}))
	t.Cleanup(server.Close)

	ds := new(fleet_mock.Store)
	estCA := &fleet.CertificateAuthority{
		ID:       4,
		Type:     string(fleet.CATypeCustomESTProxy),
		Name:     ptr.String("EST"),
		URL:      ptr.String(server.URL),
		Username: ptr.String("user"),
		Password: ptr.String("pass"),
	}
	ds.GetCertificateAuthorityByIDFunc = func(context.Context, uint, bool) (*fleet.CertificateAuthority, error) {
		return estCA, nil
	}
	svc, baseCtx := newCertRequestTestService(t, ds, nil)
	ctx := newAdminCtx(baseCtx)
	out, err := svc.RequestCertificate(ctx, fleet.RequestCertificatePayload{ID: 4, CSR: csrPEM, ReturnPEMCertificate: true})
	require.NoError(t, err)
	require.True(t, gotAuth.Load())
	require.Equal(t, csr.Raw, gotBody, "EST receives the parsed CSR's DER")
	require.Contains(t, *out, "BEGIN CERTIFICATE")

	t.Run("CA error maps to 400", func(t *testing.T) {
		errServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
		}))
		t.Cleanup(errServer.Close)
		estCA.URL = ptr.String(errServer.URL)
		_, err := svc.RequestCertificate(ctx, fleet.RequestCertificatePayload{ID: 4, CSR: csrPEM})
		require.Error(t, err)
		require.Equal(t, http.StatusBadRequest, certRequestErrStatus(err))
		require.Contains(t, err.Error(), "EST certificate request failed: unexpected EST CA status code: 401")
	})
}

func TestRequestCertificateIdentity(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	upn := "alice@example.com"
	csrDER := testCSRDER(t, key, pkix.Name{CommonName: "host"},
		[]pkix.Extension{testSANExtension(testUPNGeneralName(upn), testEmailGeneralName(upn))}, "")
	csrPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))
	parsed, err := parseRequestCertificateCSR(csrPEM)
	require.NoError(t, err)
	issued := issuedCertForCSR(t, parsed, nil)

	var introspectCalls atomic.Int32
	var formClientID, formToken atomic.Value
	introspection := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		introspectCalls.Add(1)
		require.NoError(t, r.ParseForm())
		formClientID.Store(r.PostForm.Get("client_id"))
		formToken.Store(r.PostForm.Get("token"))
		switch r.PostForm.Get("token") {
		case "good-token":
			_ = json.NewEncoder(w).Encode(map[string]any{"active": true, "username": upn})
		case "other-user":
			_ = json.NewEncoder(w).Encode(map[string]any{"active": true, "username": "bob@example.com"})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"active": false})
		}
	}))
	t.Cleanup(introspection.Close)

	ds := new(fleet_mock.Store)
	ds.GetCertificateAuthorityByIDFunc = func(context.Context, uint, bool) (*fleet.CertificateAuthority, error) {
		return ndesCA(), nil
	}
	appCfg := &fleet.AppConfig{}
	ds.AppConfigFunc = func(context.Context) (*fleet.AppConfig, error) { return appCfg, nil }
	scepClient := &scep_mock.SCEPEnrollmentClient{
		GetCertificateFunc: func(context.Context, string, *x509.CertificateRequest) (*x509.Certificate, error) {
			return issued, nil
		},
	}
	opts := &TestServerOpts{SCEPEnrollmentClient: scepClient}
	svc, baseCtx := newCertRequestTestService(t, ds, opts)
	ctx := newAdminCtx(baseCtx)

	payload := func(token string) fleet.RequestCertificatePayload {
		return fleet.RequestCertificatePayload{
			ID: 2, CSR: csrPEM,
			IDPOauthURL: ptr.String(introspection.URL),
			IDPToken:    ptr.String(token),
			IDPClientID: ptr.String("good-client"),
		}
	}

	t.Run("no allowlist rejects unmatched credentials", func(t *testing.T) {
		_, err := svc.RequestCertificate(ctx, payload("good-token"))
		require.Error(t, err)
		require.Equal(t, http.StatusForbidden, certRequestErrStatus(err))
		require.Zero(t, introspectCalls.Load())
	})

	appCfg.Integrations.CertificatesIdPIntrospectionURLs = optjson.SetSlice([]string{introspection.URL})
	appCfg.Integrations.CertificatesIdPClientIDs = optjson.SetSlice([]string{"good-client"})

	t.Run("missing credentials with allowlist", func(t *testing.T) {
		_, err := svc.RequestCertificate(ctx, fleet.RequestCertificatePayload{ID: 2, CSR: csrPEM})
		require.Error(t, err)
		require.Equal(t, http.StatusBadRequest, certRequestErrStatus(err))
		require.Contains(t, err.Error(), "IdP verification is required")
	})

	t.Run("rogue client before introspection", func(t *testing.T) {
		before := introspectCalls.Load()
		p := payload("good-token")
		p.IDPClientID = ptr.String("other-client")
		_, err := svc.RequestCertificate(ctx, p)
		require.Error(t, err)
		require.Equal(t, http.StatusForbidden, certRequestErrStatus(err))
		require.Equal(t, before, introspectCalls.Load())
	})

	t.Run("valid token", func(t *testing.T) {
		out, err := svc.RequestCertificate(ctx, payload("good-token"))
		require.NoError(t, err)
		require.NotEmpty(t, *out)
		require.Equal(t, "good-client", formClientID.Load())
		require.Equal(t, "good-token", formToken.Load())
	})

	t.Run("username mismatch", func(t *testing.T) {
		_, err := svc.RequestCertificate(ctx, payload("other-user"))
		require.Error(t, err)
		require.Equal(t, http.StatusForbidden, certRequestErrStatus(err))
		require.Contains(t, err.Error(), "Invalid IDP token")
	})

	t.Run("inactive token", func(t *testing.T) {
		_, err := svc.RequestCertificate(ctx, payload("bad-token"))
		require.Error(t, err)
		require.Equal(t, http.StatusForbidden, certRequestErrStatus(err))
		require.Contains(t, err.Error(), "Invalid IDP token")
	})

	t.Run("CSR without email/UPN rejected when verifying", func(t *testing.T) {
		plainDER := testCSRDER(t, key, pkix.Name{CommonName: "host"}, nil, "")
		plainPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: plainDER}))
		p := payload("good-token")
		p.CSR = plainPEM
		_, err := svc.RequestCertificate(ctx, p)
		require.Error(t, err)
		require.Equal(t, http.StatusBadRequest, certRequestErrStatus(err))
	})

	// Host binding runs before introspection and compares the CSR identity to
	// the host's recorded end user.
	appCfg.Integrations.CertificatesIdPIntrospectionURLs = optjson.Slice[string]{}
	appCfg.Integrations.CertificatesIdPClientIDs = optjson.Slice[string]{}
	hostAuthCtx := func() context.Context {
		ac := &authz_ctx.AuthorizationContext{}
		ac.SetAuthnMethod(authz_ctx.AuthnHTTPMessageSignature)
		hctx := authz_ctx.NewContext(baseCtx, ac)
		hostID := uint(7)
		hctx = httpsig.NewContext(hctx, hostidentity_types.HostIdentityCertificate{HostID: &hostID})
		return hctx
	}
	ds.HostLiteByIDFunc = func(context.Context, uint) (*fleet.HostLite, error) {
		return &fleet.HostLite{ID: 7, UUID: "host-uuid"}, nil
	}
	var endUser atomic.Value
	endUser.Store(upn)
	ds.ScimUserByHostIDFunc = func(context.Context, uint) (*fleet.HostScimUser, error) {
		return &fleet.HostScimUser{ScimUser: fleet.ScimUser{UserName: endUser.Load().(string)}}, nil
	}
	ds.ListHostDeviceMappingFunc = func(context.Context, uint) ([]*fleet.HostDeviceMapping, error) {
		return nil, nil
	}

	t.Run("host binding matches", func(t *testing.T) {
		out, err := svc.RequestCertificate(hostAuthCtx(), fleet.RequestCertificatePayload{ID: 2, CSR: csrPEM})
		require.NoError(t, err)
		require.NotEmpty(t, *out)
	})

	t.Run("host binding mismatch", func(t *testing.T) {
		endUser.Store("bob@example.com")
		t.Cleanup(func() { endUser.Store(upn) })
		p := payload("good-token")
		before := introspectCalls.Load()
		_, err := svc.RequestCertificate(hostAuthCtx(), p)
		require.Error(t, err)
		require.Equal(t, http.StatusForbidden, certRequestErrStatus(err))
		require.Equal(t, before, introspectCalls.Load(), "binding must run before introspection")
	})

	t.Run("host binding fails closed without end user", func(t *testing.T) {
		endUser.Store("")
		t.Cleanup(func() { endUser.Store(upn) })
		_, err := svc.RequestCertificate(hostAuthCtx(), fleet.RequestCertificatePayload{ID: 2, CSR: csrPEM})
		require.Error(t, err)
		require.Equal(t, http.StatusForbidden, certRequestErrStatus(err))
	})

	t.Run("host binding disabled", func(t *testing.T) {
		endUser.Store("")
		t.Cleanup(func() { endUser.Store(upn) })
		appCfg.Integrations.CertificatesDisableHostEndUserBinding = optjson.SetBool(true)
		t.Cleanup(func() { appCfg.Integrations.CertificatesDisableHostEndUserBinding = optjson.Bool{} })
		appCfg.Integrations.CertificatesIdPIntrospectionURLs = optjson.Slice[string]{}
		out, err := svc.RequestCertificate(hostAuthCtx(), fleet.RequestCertificatePayload{ID: 2, CSR: csrPEM})
		require.NoError(t, err)
		require.NotEmpty(t, *out)
	})
}

func TestRequestCertificateAllowAnyIdP(t *testing.T) {
	cfg := config.TestConfig()
	cfg.Server.AllowRequestCertificateAnyIdP = true
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der := testCSRDER(t, key, pkix.Name{CommonName: "host"}, nil, "challenge")
	csrPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	csr, err := x509.ParseCertificateRequest(der)
	require.NoError(t, err)
	issued := issuedCertForCSR(t, csr, nil)

	ds := new(fleet_mock.Store)
	ds.GetCertificateAuthorityByIDFunc = func(context.Context, uint, bool) (*fleet.CertificateAuthority, error) {
		return ndesCA(), nil
	}
	ds.AppConfigFunc = func(context.Context) (*fleet.AppConfig, error) {
		app := &fleet.AppConfig{}
		app.Integrations.CertificatesIdPIntrospectionURLs = optjson.SetSlice([]string{"https://idp.example.com/introspect"})
		return app, nil
	}
	ds.HostLiteByIDFunc = func(context.Context, uint) (*fleet.HostLite, error) {
		return &fleet.HostLite{ID: 7}, nil
	}
	ds.ScimUserByHostIDFunc = func(context.Context, uint) (*fleet.HostScimUser, error) {
		return &fleet.HostScimUser{ScimUser: fleet.ScimUser{UserName: "someone@example.com"}}, nil
	}
	ds.ListHostDeviceMappingFunc = func(context.Context, uint) ([]*fleet.HostDeviceMapping, error) { return nil, nil }
	scepClient := &scep_mock.SCEPEnrollmentClient{
		GetCertificateFunc: func(context.Context, string, *x509.CertificateRequest) (*x509.Certificate, error) {
			return issued, nil
		},
	}
	svc, baseCtx := newTestServiceWithConfig(t, ds, cfg, nil, nil, &TestServerOpts{SCEPEnrollmentClient: scepClient})
	ac := &authz_ctx.AuthorizationContext{}
	ac.SetAuthnMethod(authz_ctx.AuthnHTTPMessageSignature)
	hctx := authz_ctx.NewContext(baseCtx, ac)
	hostID := uint(7)
	hctx = httpsig.NewContext(hctx, hostidentity_types.HostIdentityCertificate{HostID: &hostID})

	out, err := svc.RequestCertificate(hctx, fleet.RequestCertificatePayload{ID: 2, CSR: csrPEM})
	require.NoError(t, err)
	require.NotEmpty(t, *out)
}
