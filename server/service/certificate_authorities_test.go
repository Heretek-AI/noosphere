package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/Heretek-AI/noosphere/server"
	activity_api "github.com/Heretek-AI/noosphere/server/activity/api"
	"github.com/Heretek-AI/noosphere/server/contexts/viewer"
	"github.com/Heretek-AI/noosphere/server/fleet"
	fleet_mock "github.com/Heretek-AI/noosphere/server/mock"
	"github.com/Heretek-AI/noosphere/server/ptr"
	"github.com/stretchr/testify/require"
	"software.sslmate.com/src/go-pkcs12"
)

func TestValidateCertificateAuthorityFields(t *testing.T) {
	goodDigiCert := func() fleet.DigiCertCA {
		return fleet.DigiCertCA{
			Name:                          "VALID_DIGICERT",
			URL:                           "https://example.com",
			APIToken:                      "token",
			ProfileID:                     "profile",
			CertificateCommonName:         "common-name",
			CertificateUserPrincipalNames: []string{"user@example.com"},
			CertificateSeatID:             "seat",
		}
	}
	validateDigiCert := func(t *testing.T, mutate func(*fleet.DigiCertCA)) string {
		t.Helper()
		c := goodDigiCert()
		if mutate != nil {
			mutate(&c)
		}
		_, reason := validateCALocal(digiCertCAToCA(c), groupKeyDigiCert)
		return reason
	}

	goodGoogle := fleet.GoogleCASCA{
		Name: "GOOGLE_CA", Project: "project", Location: "us-central1", CAPool: "pool",
		APIKeyJSON: `{"type":"service_account"}`,
	}

	t.Run("digicert local validation", func(t *testing.T) {
		require.Empty(t, validateDigiCert(t, nil))
		require.Contains(t, validateDigiCert(t, func(c *fleet.DigiCertCA) { c.Name = "" }), "name cannot be empty")
		require.Contains(t, validateDigiCert(t, func(c *fleet.DigiCertCA) { c.Name = "NDES" }), "CA name cannot be NDES")
		require.Contains(t, validateDigiCert(t, func(c *fleet.DigiCertCA) { c.Name = strings.Repeat("a", 256) }), "CA name cannot be longer than ")
		require.Contains(t, validateDigiCert(t, func(c *fleet.DigiCertCA) { c.Name = "a/b" }), "Only letters, numbers and underscores allowed")
		require.Contains(t, validateDigiCert(t, func(c *fleet.DigiCertCA) { c.URL = "" }), "Invalid DigiCert URL")
		require.Contains(t, validateDigiCert(t, func(c *fleet.DigiCertCA) { c.URL = "nonhttp://bad.com" }), "URL scheme must be https or http")
		require.Contains(t, validateDigiCert(t, func(c *fleet.DigiCertCA) { c.APIToken = "" }), "Invalid API token. Please correct and try again.")
		require.Contains(t, validateDigiCert(t, func(c *fleet.DigiCertCA) { c.APIToken = fleet.MaskedPassword }), "Invalid API token. Please correct and try again.")
		require.Contains(t, validateDigiCert(t, func(c *fleet.DigiCertCA) { c.CertificateCommonName = "" }), "Common Name (CN) cannot be empty")
		require.Contains(t, validateDigiCert(t, func(c *fleet.DigiCertCA) { c.CertificateSeatID = "" }), "Seat ID cannot be empty")
		require.Contains(t, validateDigiCert(t, func(c *fleet.DigiCertCA) {
			c.CertificateUserPrincipalNames = []string{"a", "b"}
		}), "only one item can be added to certificate_user_principal_names")
		require.Contains(t, validateDigiCert(t, func(c *fleet.DigiCertCA) {
			c.CertificateUserPrincipalNames = []string{" "}
		}), "certificate_user_principal_name cannot be empty if specified")
		require.Contains(t, validateDigiCert(t, func(c *fleet.DigiCertCA) {
			c.CertificateCommonName = "$FLEET_VAR_BOZO"
		}), "FLEET_VAR_BOZO is not allowed")
		require.Contains(t, validateDigiCert(t, func(c *fleet.DigiCertCA) {
			c.CertificateSeatID = "$FLEET_VAR_HOST_END_USER_EMAIL_IDP"
		}), `The "$FLEET_VAR_HOST_END_USER_EMAIL_IDP" variable is not available anymore.`)
		require.Empty(t, validateDigiCert(t, func(c *fleet.DigiCertCA) {
			c.CertificateCommonName = "${FLEET_VAR_HOST_END_USER_IDP_USERNAME}${FLEET_VAR_HOST_HARDWARE_SERIAL}"
			c.CertificateUserPrincipalNames = []string{"$FLEET_VAR_HOST_END_USER_IDP_USERNAME"}
			c.CertificateSeatID = "${FLEET_VAR_HOST_HARDWARE_SERIAL}"
		}))
	})

	t.Run("google cas local validation", func(t *testing.T) {
		c := goodGoogle
		_, reason := validateCALocal(googleCASCAToCA(c), groupKeyGoogleCAS)
		require.Empty(t, reason)

		c = goodGoogle
		c.CAPool = "pool/certificates/other"
		_, reason = validateCALocal(googleCASCAToCA(c), groupKeyGoogleCAS)
		require.Contains(t, reason, "The CA pool can only contain")

		c = goodGoogle
		c.APIKeyJSON = "nope"
		_, reason = validateCALocal(googleCASCAToCA(c), groupKeyGoogleCAS)
		require.Contains(t, reason, "The service account key must be a JSON object.")

		c = goodGoogle
		c.Name = "ndes"
		field, reason := validateCALocal(googleCASCAToCA(c), groupKeyGoogleCAS)
		require.Equal(t, "name", field)
		require.Contains(t, reason, "CA name cannot be NDES")
	})

	t.Run("scep and est validation", func(t *testing.T) {
		smallstep := fleet.SmallstepSCEPProxyCA{Name: "SMALLSTEP", URL: "https://scep.example.com", Username: "user", Password: "pass"}
		_, reason := validateCALocal(smallstepCAToCA(smallstep), groupKeySmallstep)
		require.Empty(t, reason)
		smallstep.URL = ""
		_, reason = validateCALocal(smallstepCAToCA(smallstep), groupKeySmallstep)
		require.Contains(t, reason, "Invalid Smallstep SCEP URL")
		smallstep.URL = "https://scep.example.com"
		smallstep.Username = ""
		_, reason = validateCALocal(smallstepCAToCA(smallstep), groupKeySmallstep)
		require.Contains(t, reason, "Smallstep username cannot be empty")
		smallstep.Username = "user"
		smallstep.Password = fleet.MaskedPassword
		_, reason = validateCALocal(smallstepCAToCA(smallstep), groupKeySmallstep)
		require.Contains(t, reason, "Smallstep password cannot be empty")

		custom := fleet.CustomSCEPProxyCA{Name: "CUSTOM", URL: "https://scep.example.com", Challenge: ""}
		_, reason = validateCALocal(customSCEPCAToCA(custom), groupKeyCustomSCEP)
		require.Contains(t, reason, "Custom SCEP Proxy challenge cannot be empty")
		custom.Challenge = fleet.MaskedPassword
		_, reason = validateCALocal(customSCEPCAToCA(custom), groupKeyCustomSCEP)
		require.Contains(t, reason, "Custom SCEP Proxy challenge cannot be empty")

		ndes := fleet.NDESSCEPProxyCA{URL: "://invalid-url", AdminURL: "https://admin.example.com", Username: "user", Password: "pass"}
		_, reason = validateCALocal(ndesCAToCA(ndes), groupKeyNDES)
		require.Contains(t, reason, "Invalid NDES SCEP URL")
		ndes.URL = "https://scep.example.com"
		ndes.Password = ""
		_, reason = validateCALocal(ndesCAToCA(ndes), groupKeyNDES)
		require.Contains(t, reason, "NDES SCEP password cannot be empty.")

		est := fleet.ESTProxyCA{Name: "EST", URL: "", Username: "user", Password: "pass"}
		_, reason = validateCALocal(estCAToCA(est), groupKeyCustomEST)
		require.Contains(t, reason, "Invalid EST URL")
	})

	t.Run("ejbca p12 validation", func(t *testing.T) {
		_, _, err := parseEJBCAP12("not-base64", "pass")
		require.ErrorContains(t, err, "not valid base64")
		_, _, err = parseEJBCAP12(base64.StdEncoding.EncodeToString([]byte("not-p12")), "pass")
		require.ErrorContains(t, err, "couldn't decode client_p12")

		zk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "expired"},
			NotBefore:    time.Now().Add(-48 * time.Hour),
			NotAfter:     time.Now().Add(-24 * time.Hour),
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &zk.PublicKey, zk)
		require.NoError(t, err)
		cert, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		pfx, err := pkcs12.Modern.Encode(zk, cert, nil, "pass")
		require.NoError(t, err)
		_, _, err = parseEJBCAP12(base64.StdEncoding.EncodeToString(pfx), "pass")
		require.ErrorContains(t, err, "expired")
	})
}

type fakeSCEPConfigService struct {
	validateSCEPURLFn     func(context.Context, string) error
	validateNDESFn        func(context.Context, fleet.NDESSCEPProxyCA) error
	validateSmallstepFn   func(context.Context, fleet.SmallstepSCEPProxyCA) error
	validateNDESCallCount int
	validateSCEPURLCalls  int
}

func (f *fakeSCEPConfigService) ValidateNDESSCEPAdminURL(ctx context.Context, proxy fleet.NDESSCEPProxyCA) error {
	f.validateNDESCallCount++
	if f.validateNDESFn != nil {
		return f.validateNDESFn(ctx, proxy)
	}
	return nil
}
func (f *fakeSCEPConfigService) GetNDESSCEPChallenge(context.Context, fleet.NDESSCEPProxyCA) (string, error) {
	return "challenge", nil
}
func (f *fakeSCEPConfigService) ValidateSCEPURL(ctx context.Context, u string) error {
	f.validateSCEPURLCalls++
	if f.validateSCEPURLFn != nil {
		return f.validateSCEPURLFn(ctx, u)
	}
	return nil
}
func (f *fakeSCEPConfigService) ValidateSmallstepChallengeURL(ctx context.Context, ca fleet.SmallstepSCEPProxyCA) error {
	if f.validateSmallstepFn != nil {
		return f.validateSmallstepFn(ctx, ca)
	}
	return nil
}
func (f *fakeSCEPConfigService) GetSmallstepSCEPChallenge(context.Context, fleet.SmallstepSCEPProxyCA) (string, error) {
	return "challenge", nil
}

type fakeDigiCertService struct {
	verifyFn func(context.Context, fleet.DigiCertCA) error
	calls    []fleet.DigiCertCA
}

func (f *fakeDigiCertService) VerifyProfileID(ctx context.Context, config fleet.DigiCertCA) error {
	f.calls = append(f.calls, config)
	if f.verifyFn != nil {
		return f.verifyFn(ctx, config)
	}
	return nil
}
func (f *fakeDigiCertService) GetCertificate(context.Context, fleet.DigiCertCA) (*fleet.DigiCertCertificate, error) {
	return nil, errors.New("not implemented")
}

type fakeGoogleCASService struct {
	verifyFn func(context.Context, fleet.GoogleCASCA) error
	calls    []fleet.GoogleCASCA
}

func (f *fakeGoogleCASService) VerifyCAPool(ctx context.Context, ca fleet.GoogleCASCA) error {
	f.calls = append(f.calls, ca)
	if f.verifyFn != nil {
		return f.verifyFn(ctx, ca)
	}
	return nil
}
func (f *fakeGoogleCASService) IssueCertificate(context.Context, fleet.GoogleCASCA, *x509.CertificateRequest) (*x509.Certificate, error) {
	return nil, errors.New("not implemented")
}

type testAlreadyExistsError struct{ msg string }

func (e testAlreadyExistsError) Error() string  { return e.msg }
func (e testAlreadyExistsError) IsExists() bool { return true }

func newAdminCtx(ctx context.Context) context.Context {
	return viewer.NewContext(ctx, viewer.Viewer{User: &fleet.User{ID: 1, GlobalRole: new(fleet.RoleAdmin)}})
}

func TestBatchApplyCertificateAuthorities(t *testing.T) {
	ctx := newAdminCtx(context.Background())

	ds := new(fleet_mock.Store)
	var stored []*fleet.CertificateAuthority
	ds.GetAllCertificateAuthoritiesFunc = func(ctx context.Context, includeSecrets bool) ([]*fleet.CertificateAuthority, error) {
		return stored, nil
	}
	ds.BatchApplyCertificateAuthoritiesFunc = func(ctx context.Context, ops fleet.CertificateAuthoritiesBatchOperations) ([]uint, error) {
		upserts := append(append([]*fleet.CertificateAuthority{}, ops.Add...), ops.Update...)
		for _, ca := range upserts {
			replaced := false
			for i, ex := range stored {
				if ex.Type == ca.Type && strings.EqualFold(ptr.ValOrZero(ex.Name), ptr.ValOrZero(ca.Name)) {
					stored[i] = ca
					replaced = true
					break
				}
			}
			if !replaced {
				// Same as the database's unique name constraint: a CA of another type with the same name moves type.
				for i, ex := range stored {
					if strings.EqualFold(ptr.ValOrZero(ex.Name), ptr.ValOrZero(ca.Name)) {
						stored[i] = ca
						replaced = true
						break
					}
				}
			}
			if !replaced {
				stored = append(stored, ca)
			}
		}
		for _, del := range ops.Delete {
			for i, ex := range stored {
				if ex.Type == del.Type && strings.EqualFold(ptr.ValOrZero(ex.Name), ptr.ValOrZero(del.Name)) {
					stored = append(stored[:i], stored[i+1:]...)
					break
				}
			}
		}
		return nil, nil
	}

	scepSvc := &fakeSCEPConfigService{}
	digiSvc := &fakeDigiCertService{}
	opts := &TestServerOpts{SCEPConfigService: scepSvc, DigiCertService: digiSvc}
	svc, baseCtx := newTestService(t, ds, nil, nil, opts)
	ctx = newAdminCtx(baseCtx)
	_ = ctx

	var activities []activity_api.ActivityDetails
	opts.ActivityMock.NewActivityFunc = func(_ context.Context, _ *activity_api.User, a activity_api.ActivityDetails) error {
		activities = append(activities, a)
		return nil
	}

	goodDigiCert := fleet.DigiCertCA{
		Name: "VALID_DIGICERT", URL: "https://digicert.example.com", APIToken: "token", ProfileID: "profile",
		CertificateCommonName: "common-name", CertificateSeatID: "seat",
	}

	t.Run("dry run add", func(t *testing.T) {
		changes, err := svc.BatchApplyCertificateAuthorities(ctx, fleet.GroupedCertificateAuthorities{
			DigiCert: []fleet.DigiCertCA{goodDigiCert},
		}, fleet.BatchApplyCertificateAuthoritiesOpts{DryRun: true})
		require.NoError(t, err)
		require.Equal(t, []fleet.CertificateAuthorityRef{{Type: string(fleet.CATypeDigiCert), Name: "VALID_DIGICERT"}}, changes.Added)
		require.Empty(t, changes.Updated)
		require.Empty(t, changes.Deleted)
		require.Empty(t, stored)
		require.Empty(t, activities)
		require.Len(t, digiSvc.calls, 1)
	})

	t.Run("add update delete", func(t *testing.T) {
		incoming := fleet.GroupedCertificateAuthorities{DigiCert: []fleet.DigiCertCA{goodDigiCert}}
		changes, err := svc.BatchApplyCertificateAuthorities(ctx, incoming, fleet.BatchApplyCertificateAuthoritiesOpts{})
		require.NoError(t, err)
		require.Len(t, changes.Added, 1)
		require.Len(t, stored, 1)
		require.Len(t, activities, 1)
		added, ok := activities[0].(fleet.ActivityAddedDigiCert)
		require.True(t, ok)
		require.Equal(t, "VALID_DIGICERT", added.Name)

		// Applying the same spec is a no-op and does not verify again.
		verifyCalls := len(digiSvc.calls)
		changes, err = svc.BatchApplyCertificateAuthorities(ctx, incoming, fleet.BatchApplyCertificateAuthoritiesOpts{})
		require.NoError(t, err)
		require.Empty(t, changes.Added)
		require.Empty(t, changes.Updated)
		require.Empty(t, changes.Deleted)
		require.Len(t, digiSvc.calls, verifyCalls)
		require.Len(t, activities, 1)

		// Update.
		updated := goodDigiCert
		updated.CertificateCommonName = "new-common-name"
		changes, err = svc.BatchApplyCertificateAuthorities(ctx, fleet.GroupedCertificateAuthorities{
			DigiCert: []fleet.DigiCertCA{updated},
		}, fleet.BatchApplyCertificateAuthoritiesOpts{})
		require.NoError(t, err)
		require.Equal(t, []fleet.CertificateAuthorityRef{{Type: string(fleet.CATypeDigiCert), Name: "VALID_DIGICERT"}}, changes.Updated)
		require.Len(t, digiSvc.calls, verifyCalls+1)
		require.Len(t, activities, 2)
		_, ok = activities[1].(fleet.ActivityEditedDigiCert)
		require.True(t, ok)

		// Delete by sending an empty spec.
		changes, err = svc.BatchApplyCertificateAuthorities(ctx, fleet.GroupedCertificateAuthorities{}, fleet.BatchApplyCertificateAuthoritiesOpts{})
		require.NoError(t, err)
		require.Equal(t, []fleet.CertificateAuthorityRef{{Type: string(fleet.CATypeDigiCert), Name: "VALID_DIGICERT"}}, changes.Deleted)
		require.Empty(t, stored)
		require.Len(t, activities, 3)
		_, ok = activities[2].(fleet.ActivityDeletedDigiCert)
		require.True(t, ok)
	})

	t.Run("duplicate name rejected", func(t *testing.T) {
		dup := goodDigiCert
		dup.Name = "valid_digicert"
		_, err := svc.BatchApplyCertificateAuthorities(ctx, fleet.GroupedCertificateAuthorities{
			DigiCert: []fleet.DigiCertCA{goodDigiCert, dup},
		}, fleet.BatchApplyCertificateAuthoritiesOpts{DryRun: true})
		var invalid *fleet.InvalidArgumentError
		require.ErrorAs(t, err, &invalid)
		require.Contains(t, err.Error(), "certificate_authorities.digicert")
		require.Contains(t, err.Error(), "name is already used by another certificate authority")
	})

	t.Run("reserved NDES name rejected", func(t *testing.T) {
		bad := goodDigiCert
		bad.Name = "ndes"
		_, err := svc.BatchApplyCertificateAuthorities(ctx, fleet.GroupedCertificateAuthorities{
			DigiCert: []fleet.DigiCertCA{bad},
		}, fleet.BatchApplyCertificateAuthoritiesOpts{DryRun: true})
		var invalid *fleet.InvalidArgumentError
		require.ErrorAs(t, err, &invalid)
		require.Contains(t, err.Error(), "certificate_authorities.digicert.name")
		require.Contains(t, err.Error(), "CA name cannot be NDES")
	})

	t.Run("ndes empty struct deletes", func(t *testing.T) {
		stored = []*fleet.CertificateAuthority{ndesCAToCA(fleet.NDESSCEPProxyCA{
			URL: "https://scep.example.com", AdminURL: "https://admin.example.com", Username: "user", Password: "pass",
		})}
		changes, err := svc.BatchApplyCertificateAuthorities(ctx, fleet.GroupedCertificateAuthorities{
			NDESSCEP: &fleet.NDESSCEPProxyCA{},
		}, fleet.BatchApplyCertificateAuthoritiesOpts{})
		require.NoError(t, err)
		require.Equal(t, []fleet.CertificateAuthorityRef{{Type: string(fleet.CATypeNDESSCEPProxy), Name: "NDES"}}, changes.Deleted)
		require.Empty(t, stored)
	})
}

func TestUpdateCertificateAuthorityGoogleCAS(t *testing.T) {
	ctx := newAdminCtx(context.Background())
	ds := new(fleet_mock.Store)
	key := `{"type":"service_account","client_email":"sa@example.com"}`
	stored := googleCASCAToCA(fleet.GoogleCASCA{
		Name: "GOOGLE_WIFI", Project: "my-project", Location: "us-central1", CAPool: "my-ca-pool", APIKeyJSON: fleet.GoogleCASKeyJSON(key),
	})
	stored.ID = 7
	var lastPartial *fleet.CertificateAuthority

	ds.GetCertificateAuthorityByIDFunc = func(ctx context.Context, id uint, includeSecrets bool) (*fleet.CertificateAuthority, error) {
		cp := *stored
		if !includeSecrets && cp.GoogleCASAPIKeyJSON != nil {
			masked := fleet.MaskedPassword
			cp.GoogleCASAPIKeyJSON = &masked
		}
		return &cp, nil
	}
	ds.UpdateCertificateAuthorityByIDFunc = func(ctx context.Context, id uint, ca *fleet.CertificateAuthority) error {
		cp := *ca
		lastPartial = &cp
		if ca.Name != nil {
			stored.Name = ptr.String(*ca.Name)
		}
		if ca.GoogleCASProject != nil {
			stored.GoogleCASProject = ptr.String(*ca.GoogleCASProject)
		}
		if ca.GoogleCASLocation != nil {
			stored.GoogleCASLocation = ptr.String(*ca.GoogleCASLocation)
		}
		if ca.GoogleCASCAPool != nil {
			stored.GoogleCASCAPool = ptr.String(*ca.GoogleCASCAPool)
		}
		if ca.GoogleCASAPIKeyJSON != nil {
			stored.GoogleCASAPIKeyJSON = ptr.String(*ca.GoogleCASAPIKeyJSON)
		}
		return nil
	}

	googleSvc := &fakeGoogleCASService{}
	opts := &TestServerOpts{GoogleCASService: googleSvc}
	svc, baseCtx := newTestService(t, ds, nil, nil, opts)
	ctx = newAdminCtx(baseCtx)
	var activities []activity_api.ActivityDetails
	opts.ActivityMock.NewActivityFunc = func(_ context.Context, _ *activity_api.User, a activity_api.ActivityDetails) error {
		activities = append(activities, a)
		return nil
	}

	t.Run("name only does not verify", func(t *testing.T) {
		err := svc.UpdateCertificateAuthority(ctx, 7, fleet.CertificateAuthorityUpdatePayload{
			GoogleCASCAUpdatePayload: &fleet.GoogleCASCAUpdatePayload{Name: ptr.String("GOOGLE_VPN")},
		})
		require.NoError(t, err)
		require.Empty(t, googleSvc.calls)
		require.NotNil(t, lastPartial.Name)
		require.Equal(t, "GOOGLE_VPN", *lastPartial.Name)
		require.Len(t, activities, 1)
		edited, ok := activities[0].(fleet.ActivityEditedGoogleCAS)
		require.True(t, ok)
		require.Equal(t, "GOOGLE_VPN", edited.Name)
	})

	t.Run("pool change with masked key verifies with stored key", func(t *testing.T) {
		masked := fleet.MaskedPassword
		err := svc.UpdateCertificateAuthority(ctx, 7, fleet.CertificateAuthorityUpdatePayload{
			GoogleCASCAUpdatePayload: &fleet.GoogleCASCAUpdatePayload{
				CAPool:     ptr.String("other-pool"),
				APIKeyJSON: (*fleet.GoogleCASKeyJSON)(&masked),
			},
		})
		require.NoError(t, err)
		require.Len(t, googleSvc.calls, 1)
		require.Equal(t, "other-pool", googleSvc.calls[0].CAPool)
		require.JSONEq(t, key, string(googleSvc.calls[0].APIKeyJSON))
		require.Nil(t, lastPartial.GoogleCASAPIKeyJSON)
		require.Equal(t, key, *stored.GoogleCASAPIKeyJSON)
	})

	t.Run("malformed key rejected before verification", func(t *testing.T) {
		bad := "nope"
		err := svc.UpdateCertificateAuthority(ctx, 7, fleet.CertificateAuthorityUpdatePayload{
			GoogleCASCAUpdatePayload: &fleet.GoogleCASCAUpdatePayload{APIKeyJSON: (*fleet.GoogleCASKeyJSON)(&bad)},
		})
		var invalid *fleet.InvalidArgumentError
		require.ErrorAs(t, err, &invalid)
		require.Len(t, googleSvc.calls, 1)
	})

	t.Run("no changes records no activity", func(t *testing.T) {
		masked := fleet.MaskedPassword
		before := len(activities)
		err := svc.UpdateCertificateAuthority(ctx, 7, fleet.CertificateAuthorityUpdatePayload{
			GoogleCASCAUpdatePayload: &fleet.GoogleCASCAUpdatePayload{
				Name: ptr.String("GOOGLE_VPN"), CAPool: ptr.String("other-pool"),
				APIKeyJSON: (*fleet.GoogleCASKeyJSON)(&masked),
			},
		})
		require.NoError(t, err)
		require.Len(t, activities, before)
		require.Len(t, googleSvc.calls, 1)
	})

	t.Run("verification failure leaves stored ca", func(t *testing.T) {
		googleSvc.verifyFn = func(context.Context, fleet.GoogleCASCA) error { return errors.New("no access") }
		newKey := `{"type":"service_account","client_email":"other@example.com"}`
		err := svc.UpdateCertificateAuthority(ctx, 7, fleet.CertificateAuthorityUpdatePayload{
			GoogleCASCAUpdatePayload: &fleet.GoogleCASCAUpdatePayload{APIKeyJSON: (*fleet.GoogleCASKeyJSON)(&newKey)},
		})
		var badReq *fleet.BadRequestError
		require.ErrorAs(t, err, &badReq)
		require.Contains(t, err.Error(), "certificate_authorities.google_cas: no access")
		require.Equal(t, key, *stored.GoogleCASAPIKeyJSON)
	})

	t.Run("type cannot change", func(t *testing.T) {
		err := svc.UpdateCertificateAuthority(ctx, 7, fleet.CertificateAuthorityUpdatePayload{
			HydrantCAUpdatePayload: &fleet.HydrantCAUpdatePayload{Name: ptr.String("H")},
		})
		var badReq *fleet.BadRequestError
		require.ErrorAs(t, err, &badReq)
	})
}

func TestUpdateNDESMaskedPasswordRejected(t *testing.T) {
	ds := new(fleet_mock.Store)
	existing := ndesCAToCA(fleet.NDESSCEPProxyCA{
		URL: "https://scep.example.com", AdminURL: "https://admin.example.com", Username: "user", Password: "pass",
	})
	existing.ID = 3
	ds.GetCertificateAuthorityByIDFunc = func(context.Context, uint, bool) (*fleet.CertificateAuthority, error) {
		cp := *existing
		return &cp, nil
	}
	updateCalled := false
	ds.UpdateCertificateAuthorityByIDFunc = func(context.Context, uint, *fleet.CertificateAuthority) error {
		updateCalled = true
		return nil
	}
	scepSvc := &fakeSCEPConfigService{}
	svc, baseCtx := newTestService(t, ds, nil, nil, &TestServerOpts{SCEPConfigService: scepSvc})
	ctx := newAdminCtx(baseCtx)

	masked := fleet.MaskedPassword
	err := svc.UpdateCertificateAuthority(ctx, 3, fleet.CertificateAuthorityUpdatePayload{
		NDESSCEPProxyCAUpdatePayload: &fleet.NDESSCEPProxyCAUpdatePayload{
			Username: ptr.String("other-user"),
			Password: &masked,
		},
	})
	var badReq *fleet.BadRequestError
	require.ErrorAs(t, err, &badReq)
	require.Contains(t, err.Error(), "Invalid NDES SCEP password")
	require.False(t, updateCalled)
	require.Zero(t, scepSvc.validateNDESCallCount)
}

func TestNewCertificateAuthorityDuplicateName(t *testing.T) {
	ds := new(fleet_mock.Store)
	ds.NewCertificateAuthorityFunc = func(ctx context.Context, ca *fleet.CertificateAuthority) (*fleet.CertificateAuthority, error) {
		return nil, testAlreadyExistsError{msg: `CertificateAuthority "` + ptr.ValOrZero(ca.Name) + `" already exists`}
	}
	digiSvc := &fakeDigiCertService{}
	svc, baseCtx := newTestService(t, ds, nil, nil, &TestServerOpts{DigiCertService: digiSvc, SCEPConfigService: &fakeSCEPConfigService{}})
	ctx := newAdminCtx(baseCtx)

	digi := fleet.DigiCertCA{
		Name: "DUP", URL: "https://digicert.example.com", APIToken: "token", ProfileID: "profile",
		CertificateCommonName: "cn", CertificateSeatID: "seat",
	}
	_, err := svc.NewCertificateAuthority(ctx, fleet.CertificateAuthorityPayload{DigiCert: &digi})
	var invalid interface{ Invalid() []map[string]string }
	require.ErrorAs(t, err, &invalid)
	require.Contains(t, err.Error(), `"DUP" name is already used by another certificate authority`)
	statusErr, ok := err.(interface{ Status() int })
	require.True(t, ok)
	require.Equal(t, 409, statusErr.Status())

	ndes := fleet.NDESSCEPProxyCA{URL: "https://scep.example.com", AdminURL: "https://admin.example.com", Username: "user", Password: "pass"}
	_, err = svc.NewCertificateAuthority(ctx, fleet.CertificateAuthorityPayload{NDESSCEPProxy: &ndes})
	var conflict *fleet.ConflictError
	require.ErrorAs(t, err, &conflict)
	require.Contains(t, err.Error(), `CertificateAuthority "NDES" already exists`)
}

func newMockDigicertCA(url string, name string) fleet.DigiCertCA {
	digiCertCA := fleet.DigiCertCA{
		Name:                          name,
		URL:                           url,
		APIToken:                      "api_token",
		ProfileID:                     "profile_id",
		CertificateCommonName:         "common_name",
		CertificateUserPrincipalNames: []string{"user_principal_name"},
		CertificateSeatID:             "seat_id",
	}
	return digiCertCA
}

func newMockCustomSCEPProxyCA(url string, name string) fleet.CustomSCEPProxyCA {
	challenge, _ := server.GenerateRandomText(6)
	return fleet.CustomSCEPProxyCA{
		Name:      name,
		URL:       url,
		Challenge: challenge,
	}
}

func newMockSmallstepSCEPProxyCA(url, challengeURL, name string) fleet.SmallstepSCEPProxyCA {
	return fleet.SmallstepSCEPProxyCA{
		Name:         name,
		URL:          url,
		ChallengeURL: challengeURL,
		Username:     "username",
		Password:     "password",
	}
}
