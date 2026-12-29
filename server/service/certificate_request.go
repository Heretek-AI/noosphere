package service

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Heretek-AI/noosphere/pkg/fleethttp"
	authz_ctx "github.com/Heretek-AI/noosphere/server/contexts/authz"
	"github.com/Heretek-AI/noosphere/server/contexts/ctxerr"
	"github.com/Heretek-AI/noosphere/server/contexts/viewer"
	"github.com/Heretek-AI/noosphere/server/fleet"
	"github.com/Heretek-AI/noosphere/server/hostidentity/httpsig"
	"github.com/smallstep/pkcs7"
)

const idpIntrospectionTimeout = 15 * time.Second

func (svc *Service) isHostIdentityAuth(ctx context.Context) bool {
	if svc.authz.IsAuthenticatedWith(ctx, authz_ctx.AuthnHTTPMessageSignature) {
		return true
	}
	if _, ok := viewer.FromContext(ctx); ok {
		return false
	}
	_, sig := httpsig.FromContext(ctx)
	return sig
}

func invalidCSRError(err error) error {
	return fleet.NewInvalidArgumentError("csr", "Invalid CSR: "+err.Error()).WithStatus(http.StatusBadRequest)
}

func forbiddenRequestError(name, reason string) error {
	return fleet.NewInvalidArgumentError(name, reason).WithStatus(http.StatusForbidden)
}

func validateCSRIdentityShape(parsed *parsedCertificateRequest) error {
	if len(parsed.Emails) != 1 {
		return errors.New("the certificate signing request must contain exactly one email subject alternative name")
	}
	if len(parsed.UPNs) != 1 {
		return errors.New("the certificate signing request must contain exactly one user principal name (UPN)")
	}
	if !UPNMatches(parsed.UPNs[0], parsed.Emails[0]) {
		return errors.New("the certificate signing request UPN must equal the email address or its complete local part")
	}
	return nil
}

func (svc *Service) introspectIdPToken(ctx context.Context, p fleet.RequestCertificatePayload) (string, error) {
	if p.IDPOauthURL == nil || p.IDPToken == nil || p.IDPClientID == nil ||
		strings.TrimSpace(*p.IDPOauthURL) == "" || strings.TrimSpace(*p.IDPToken) == "" || strings.TrimSpace(*p.IDPClientID) == "" {
		return "", forbiddenRequestError("idp_token", "Invalid IDP token")
	}
	form := url.Values{}
	form.Set("client_id", *p.IDPClientID)
	form.Set("token", *p.IDPToken)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, *p.IDPOauthURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", forbiddenRequestError("idp_token", "Invalid IDP token")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := fleethttp.NewClient(fleethttp.WithTimeout(idpIntrospectionTimeout)).Do(req)
	if err != nil {
		return "", fleet.NewBadGatewayError("Could not verify the IdP token.", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", fleet.NewBadGatewayError("Could not verify the IdP token.", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", forbiddenRequestError("idp_token", "Invalid IDP token")
	}
	var introspection struct {
		Active   bool   `json:"active"`
		Username string `json:"username"`
	}
	if err := json.Unmarshal(body, &introspection); err != nil || !introspection.Active || introspection.Username == "" {
		return "", forbiddenRequestError("idp_token", "Invalid IDP token")
	}
	return introspection.Username, nil
}

func (svc *Service) hostEndUserUsername(ctx context.Context, hostID uint) (string, error) {
	endUsers, deviceReported, err := fleet.GetEndUsersForIdentity(ctx, svc.ds, hostID)
	if err != nil {
		return "", ctxerr.Wrap(ctx, err, "get host end user")
	}
	if deviceReported {
		return "", nil
	}
	var username string
	for _, endUser := range endUsers {
		if endUser.IdpUserName == "" {
			continue
		}
		if username == "" {
			username = endUser.IdpUserName
		} else if !strings.EqualFold(username, endUser.IdpUserName) {
			// Multiple distinct recorded identities are ambiguous; fail closed.
			return "", nil
		}
	}
	return username, nil
}

func (svc *Service) RequestCertificate(ctx context.Context, p fleet.RequestCertificatePayload) (*string, error) {
	hostAuth := svc.isHostIdentityAuth(ctx)
	if hostAuth {
		svc.authz.SkipAuthorization(ctx)
	} else if err := svc.authz.Authorize(ctx, &p, fleet.ActionWrite); err != nil {
		return nil, err
	}

	idpProvided, err := p.IdPCredentialsProvided()
	if err != nil {
		return nil, err
	}

	parsed, err := parseRequestCertificate(p.CSR)
	if err != nil {
		return nil, invalidCSRError(err)
	}

	ca, err := svc.ds.GetCertificateAuthorityByID(ctx, p.ID, true)
	if err != nil {
		return nil, err
	}
	caType := fleet.CAType(ca.Type)

	if caType == fleet.CATypeGoogleCAS {
		if err := validateGoogleCASCSR(parsed); err != nil {
			return nil, invalidCSRError(err)
		}
	}

	appCfg, err := svc.ds.AppConfig(ctx)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "get app config for certificate request")
	}
	if appCfg == nil {
		appCfg = &fleet.AppConfig{}
	}
	allowAnyIDP := svc.config.Server.AllowRequestCertificateAnyIdP

	var hostID *uint
	if hostAuth {
		identityCert, ok := httpsig.FromContext(ctx)
		if !ok || identityCert.HostID == nil {
			return nil, fleet.NewAuthFailedError("host identity certificate is not linked to a host")
		}
		host, err := svc.ds.HostLiteByID(ctx, *identityCert.HostID)
		if err != nil {
			if fleet.IsNotFound(err) {
				return nil, fleet.NewAuthFailedError("host identity certificate is not linked to an enrolled host")
			}
			return nil, ctxerr.Wrap(ctx, err, "get host for certificate request")
		}
		if host == nil {
			return nil, fleet.NewAuthFailedError("host identity certificate is not linked to an enrolled host")
		}
		hostID = &host.ID
	}

	bindingNeeded := hostID != nil &&
		!allowAnyIDP &&
		!appCfg.Integrations.CertificatesDisableHostEndUserBinding.Value

	if caType != fleet.CATypeGoogleCAS && (bindingNeeded || idpProvided) {
		if err := validateCSRIdentityShape(parsed); err != nil {
			return nil, invalidCSRError(err)
		}
	}

	// The binding check runs before introspection, so a request that cannot
	// pass it never reaches the network.
	if bindingNeeded {
		username, err := svc.hostEndUserUsername(ctx, *hostID)
		if err != nil {
			return nil, err
		}
		if username == "" {
			return nil, forbiddenRequestError("csr", "The host has no recorded end user for this certificate request.")
		}
		matches := false
		if caType == fleet.CATypeGoogleCAS {
			matches = len(parsed.UPNs) == 1 && UPNMatches(parsed.UPNs[0], username)
		} else {
			matches = len(parsed.Emails) == 1 &&
				strings.EqualFold(parsed.Emails[0], username) &&
				UPNMatches(parsed.UPNs[0], parsed.Emails[0])
		}
		if !matches {
			return nil, forbiddenRequestError("csr", "The certificate signing request does not match the host's end user.")
		}
	}

	if idpProvided {
		if !allowAnyIDP {
			if err := appCfg.Integrations.CheckCertIdPIntrospection(p.IDPOauthURL, p.IDPClientID); err != nil {
				return nil, err
			}
		}
		username, err := svc.introspectIdPToken(ctx, p)
		if err != nil {
			return nil, err
		}
		matches := false
		if caType == fleet.CATypeGoogleCAS {
			matches = len(parsed.UPNs) == 1 && UPNMatches(parsed.UPNs[0], username)
		} else {
			matches = len(parsed.Emails) == 1 &&
				strings.EqualFold(parsed.Emails[0], username) &&
				UPNMatches(parsed.UPNs[0], parsed.Emails[0])
		}
		if !matches {
			return nil, forbiddenRequestError("idp_token", "Invalid IDP token")
		}
	} else if !allowAnyIDP {
		if err := appCfg.Integrations.CheckCertIdPIntrospection(nil, nil); err != nil {
			return nil, err
		}
	}

	var cert *x509.Certificate
	switch caType {
	case fleet.CATypeGoogleCAS:
		if svc.googleCASService == nil {
			return nil, &fleet.BadRequestError{Message: "Google CAS certificate authority is not configured."}
		}
		cfg, err := ca.GoogleCASCA()
		if err != nil {
			return nil, err
		}
		cert, err = svc.googleCASService.IssueCertificate(ctx, cfg, parsed.Request)
		if err != nil {
			return nil, err
		}
		if err := svc.validateGoogleCASIssuedCertificate(ctx, cfg, parsed, cert); err != nil {
			return nil, err
		}

	case fleet.CATypeCustomESTProxy, fleet.CATypeHydrant:
		if svc.estCAService == nil {
			return nil, &fleet.BadRequestError{Message: "EST certificate authority is not configured."}
		}
		cfg, err := ca.ESTProxyCA()
		if err != nil {
			return nil, err
		}
		encoded := base64.StdEncoding.EncodeToString(parsed.Request.Raw)
		estCert, err := svc.estCAService.GetCertificate(ctx, cfg, encoded)
		if err != nil {
			return nil, &fleet.BadRequestError{Message: fmt.Sprintf("EST certificate request failed: %v", err)}
		}
		cert, err = parseESTCertificate(estCert.Certificate, parsed.Request)
		if err != nil {
			return nil, err
		}

	case fleet.CATypeNDESSCEPProxy:
		if svc.scepEnrollmentClient == nil {
			return nil, &fleet.BadRequestError{Message: "SCEP certificate enrollment is not configured."}
		}
		if ca.URL == nil || strings.TrimSpace(*ca.URL) == "" {
			return nil, &fleet.BadRequestError{Message: "Certificate authority does not have a SCEP URL configured."}
		}
		cert, err = svc.scepEnrollmentClient.GetCertificate(ctx, *ca.URL, parsed.Request)
		if err != nil {
			return nil, err
		}
		if err := verifyIssuedForCSR(cert, parsed.Request); err != nil {
			return nil, err
		}

	default:
		return nil, &fleet.BadRequestError{
			Message: fmt.Sprintf("Requesting certificates from %s certificate authorities is not supported.", ca.Type),
		}
	}

	if cert == nil {
		return nil, errors.New("certificate authority returned no certificate")
	}
	var out string
	if p.ReturnPEMCertificate {
		out = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
	} else {
		der, err := pkcs7.DegenerateCertificate(cert.Raw)
		if err != nil {
			return nil, fmt.Errorf("encoding certificate as PKCS#7: %w", err)
		}
		out = string(pem.EncodeToMemory(&pem.Block{Type: "PKCS7", Bytes: der}))
	}
	return &out, nil
}

func (svc *Service) validateGoogleCASIssuedCertificate(
	ctx context.Context,
	cfg fleet.GoogleCASCA,
	parsed *parsedCertificateRequest,
	cert *x509.Certificate,
) error {
	serial := ""
	if cert != nil && cert.SerialNumber != nil {
		serial = cert.SerialNumber.String()
	}
	refuse := func(reason string) error {
		svc.logger.WarnContext(ctx, "Refusing certificate issued by Google CAS",
			"ca_pool", cfg.CAPool, "serial", serial, "reason", reason)
		return fleet.NewBadGatewayError("Google CAS issued a certificate that does not match the certificate request.", nil)
	}
	if cert == nil {
		return refuse("no certificate returned")
	}
	if !publicKeysEqual(cert.PublicKey, parsed.Request.PublicKey) {
		return refuse("certificate public key does not match the CSR")
	}
	if cert.IsCA || cert.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0 {
		return refuse("certificate can sign certificates or CRLs")
	}
	for _, usage := range cert.ExtKeyUsage {
		if usage == x509.ExtKeyUsageOCSPSigning {
			return refuse("certificate can sign OCSP responses")
		}
	}
	upns, count, err := certificateSANUPNs(cert)
	if err != nil || count != 1 || len(upns) != 1 || !strings.EqualFold(upns[0], parsed.UPNs[0]) {
		return refuse("certificate subject alternative name does not match the requested UPN")
	}
	svc.logger.InfoContext(ctx, "Issued certificate from Google CAS", "ca_pool", cfg.CAPool, "serial", serial)
	return nil
}

func publicKeysEqual(a, b any) bool {
	aDER, err := x509.MarshalPKIXPublicKey(a)
	if err != nil {
		return false
	}
	bDER, err := x509.MarshalPKIXPublicKey(b)
	if err != nil {
		return false
	}
	return string(aDER) == string(bDER)
}

func verifyIssuedForCSR(cert *x509.Certificate, csr *x509.CertificateRequest) error {
	if cert == nil || csr == nil {
		return errors.New("certificate authority returned no certificate")
	}
	if !publicKeysEqual(cert.PublicKey, csr.PublicKey) {
		return errors.New("certificate authority returned a certificate for a different public key")
	}
	return nil
}

func certificateSANUPNs(cert *x509.Certificate) (upns []string, count int, err error) {
	if cert == nil {
		return nil, 0, errors.New("nil certificate")
	}
	seenSAN := false
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(oidSubjectAltName) {
			continue
		}
		if seenSAN {
			return nil, 0, errors.New("certificate has more than one subject alternative name extension")
		}
		seenSAN = true
		_, eUPNs, n, err := parseCSRSANExtension(ext.Value)
		if err != nil {
			return nil, 0, err
		}
		upns = append(upns, eUPNs...)
		count += n
	}
	return upns, count, nil
}

func parseESTCertificate(data []byte, csr *x509.CertificateRequest) (*x509.Certificate, error) {
	tryDER := func(der []byte) (*x509.Certificate, bool) {
		if len(der) == 0 {
			return nil, false
		}
		if cert, err := x509.ParseCertificate(der); err == nil {
			return cert, true
		}
		if p7, err := pkcs7.Parse(der); err == nil {
			if cert := pickCertificateForCSR(p7.Certificates, csr); cert != nil {
				return cert, true
			}
		}
		return nil, false
	}

	rest := data
	for len(rest) > 0 {
		block, r := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = r
		if cert, ok := tryDER(block.Bytes); ok {
			return cert, nil
		}
	}

	compact := strings.Join(strings.Fields(string(data)), "")
	if compact != "" {
		if decoded, err := base64.StdEncoding.DecodeString(compact); err == nil {
			if cert, ok := tryDER(decoded); ok {
				return cert, nil
			}
		}
		if decoded, err := base64.RawStdEncoding.DecodeString(compact); err == nil {
			if cert, ok := tryDER(decoded); ok {
				return cert, nil
			}
		}
	}
	if cert, ok := tryDER(data); ok {
		return cert, nil
	}

	return nil, errors.New("EST certificate authority returned an invalid certificate")
}

func pickCertificateForCSR(certs []*x509.Certificate, csr *x509.CertificateRequest) *x509.Certificate {
	for _, cert := range certs {
		if csr == nil || publicKeysEqual(cert.PublicKey, csr.PublicKey) {
			return cert
		}
	}
	if len(certs) > 0 && csr == nil {
		return certs[0]
	}
	return nil
}
