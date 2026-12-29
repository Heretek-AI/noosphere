package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	jwt "github.com/golang-jwt/jwt/v4"

	"github.com/Heretek-AI/noosphere/server/contexts/ctxerr"
	"github.com/Heretek-AI/noosphere/server/fleet"
	"github.com/Heretek-AI/noosphere/server/mdm/apple/psso/pssocrypto"
	"github.com/Heretek-AI/noosphere/server/mdm/apple/psso/regtoken"
	"github.com/Heretek-AI/noosphere/server/mdm/psso"
)

const (
	pssoNonceTTL            = 5 * time.Minute
	pssoLoginAssertionTTL   = 10 * time.Minute
	pssoDefaultTokenExpires = 3600
	pssoAASAExtensionAppID  = "8VBZ3948LU.com.fleetdm.fleet-desktop.pssoextension"
)

func pssoNotConfiguredError() error {
	return fleet.NewInvalidArgumentError("psso", "Apple Platform SSO is not configured.").WithStatus(http.StatusNotFound)
}

func pssoBadRequest(msg string) error {
	return fleet.NewInvalidArgumentError("psso", msg).WithStatus(http.StatusBadRequest)
}

func pssoUnauthorized(msg string) error {
	return fleet.NewInvalidArgumentError("psso", msg).WithStatus(http.StatusUnauthorized)
}

// loadPSSOSettings assembles the per-request PSSO settings from AppConfig and
// the stored client secret. It returns a 404 when the feature is not configured.
func (svc *Service) loadPSSOSettings(ctx context.Context) (*fleet.PSSOSettings, error) {
	appCfg, err := svc.ds.AppConfig(ctx)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "get app config for psso")
	}
	aap := appCfg.MDM.AppleAccountProvisioning
	if !aap.Configured() {
		return nil, pssoNotConfiguredError()
	}
	secret, err := svc.appleAccountProvisioningSecret(ctx)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "get psso idp client secret")
	}
	return &fleet.PSSOSettings{
		IssuerURL:       strings.TrimRight(appCfg.ServerSettings.ServerURL, "/"),
		IdPTokenURL:     aap.OAuthIdPTokenURL.Value,
		IdPClientID:     aap.OAuthIdPClientID.Value,
		IdPClientSecret: secret,
		IdPScopes:       "openid profile email",
	}, nil
}

// loadPSSOAssets loads and parses Fleet's PSSO signing key, CA certificate and
// password-encryption key.
func (svc *Service) loadPSSOAssets(ctx context.Context) (*ecdsa.PrivateKey, *x509.Certificate, *ecdsa.PrivateKey, error) {
	assets, err := svc.ds.GetAllMDMConfigAssetsByName(ctx, []fleet.MDMAssetName{
		fleet.MDMAssetPSSOSigningKey,
		fleet.MDMAssetPSSOCACert,
		fleet.MDMAssetPSSOEncryptionKey,
	}, nil)
	if err != nil && len(assets) == 0 {
		return nil, nil, nil, ctxerr.Wrap(ctx, err, "load psso assets")
	}
	signingAsset, ok := assets[fleet.MDMAssetPSSOSigningKey]
	if !ok || len(signingAsset.Value) == 0 {
		return nil, nil, nil, ctxerr.New(ctx, "psso signing key asset is missing")
	}
	caAsset, ok := assets[fleet.MDMAssetPSSOCACert]
	if !ok || len(caAsset.Value) == 0 {
		return nil, nil, nil, ctxerr.New(ctx, "psso ca certificate asset is missing")
	}
	encAsset, ok := assets[fleet.MDMAssetPSSOEncryptionKey]
	if !ok || len(encAsset.Value) == 0 {
		return nil, nil, nil, ctxerr.New(ctx, "psso encryption key asset is missing")
	}
	signingKey, err := parsePSSOECPrivateKeyPEM(signingAsset.Value)
	if err != nil {
		return nil, nil, nil, ctxerr.Wrap(ctx, err, "parse psso signing key")
	}
	caBlock, _ := pem.Decode(caAsset.Value)
	if caBlock == nil {
		return nil, nil, nil, ctxerr.New(ctx, "parse psso ca certificate: pem decode returned nil block")
	}
	caCert, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		return nil, nil, nil, ctxerr.Wrap(ctx, err, "parse psso ca certificate")
	}
	encKey, err := parsePSSOECPrivateKeyPEM(encAsset.Value)
	if err != nil {
		return nil, nil, nil, ctxerr.Wrap(ctx, err, "parse psso encryption key")
	}
	return signingKey, caCert, encKey, nil
}

func parsePSSOECPrivateKeyPEM(pemBytes []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("pem decode returned nil block")
	}
	return x509.ParseECPrivateKey(block.Bytes)
}

func pssoPublicKeyID(pub *ecdsa.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

func pssoIssuerHost(settings *fleet.PSSOSettings) string {
	if u, err := url.Parse(settings.IssuerURL); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	return settings.IssuerURL
}

//////////////////////////////////////////////////////////////////////////////////
// PSSO service methods
//////////////////////////////////////////////////////////////////////////////////

func (svc *Service) PSSONonce(ctx context.Context) (string, error) {
	// skipauth: Public extension endpoint; protocol-level auth applies to the token flow.
	svc.authz.SkipAuthorization(ctx)
	if _, err := svc.loadPSSOSettings(ctx); err != nil {
		return "", err
	}
	if svc.pssoNonceStore == nil {
		return "", ctxerr.New(ctx, "psso nonce store is not configured")
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", ctxerr.Wrap(ctx, err, "generate psso nonce")
	}
	nonce := base64.RawURLEncoding.EncodeToString(buf)
	if err := svc.pssoNonceStore.Store(ctx, nonce, pssoNonceTTL); err != nil {
		return "", ctxerr.Wrap(ctx, err, "store psso nonce")
	}
	return nonce, nil
}

func (svc *Service) PSSORegisterDevice(ctx context.Context, req fleet.PSSODeviceRegistrationRequest) error {
	// skipauth: Public extension endpoint; authenticated by the registration token.
	svc.authz.SkipAuthorization(ctx)
	if _, err := svc.loadPSSOSettings(ctx); err != nil {
		return err
	}
	signingKey, _, _, err := svc.loadPSSOAssets(ctx)
	if err != nil {
		return err
	}
	hostUUID, err := regtoken.Validate(req.RegistrationToken, &signingKey.PublicKey, time.Now())
	if err != nil {
		return pssoUnauthorized("invalid psso registration token")
	}
	if req.DeviceUUID != "" && req.DeviceUUID != hostUUID {
		return pssoBadRequest("device_uuid does not match registration token")
	}
	if req.DeviceSigningKey == "" || req.DeviceEncryptionKey == "" {
		return pssoBadRequest("device signing and encryption keys are required")
	}
	signPub, err := pssocrypto.ParseECPublicKeyPEM([]byte(req.DeviceSigningKey))
	if err != nil {
		return pssoBadRequest("invalid device signing key")
	}
	encPub, err := pssocrypto.ParseECPublicKeyPEM([]byte(req.DeviceEncryptionKey))
	if err != nil {
		return pssoBadRequest("invalid device encryption key")
	}
	signKID, err := pssocrypto.KIDFromRawECPoint(signPub)
	if err != nil {
		return pssoBadRequest("invalid device signing key")
	}
	encKID, err := pssocrypto.KIDFromRawECPoint(encPub)
	if err != nil {
		return pssoBadRequest("invalid device encryption key")
	}
	if req.SigningKeyID == "" || pssocrypto.CanonicalizeKID(req.SigningKeyID) != signKID {
		return pssoBadRequest("signing_key_id does not match device signing key")
	}
	if req.EncryptionKeyID == "" || pssocrypto.CanonicalizeKID(req.EncryptionKeyID) != encKID {
		return pssoBadRequest("encryption_key_id does not match device encryption key")
	}
	keys := []fleet.PSSOKey{
		{KID: signKID, KeyType: fleet.PSSOKeyTypeSigning, PEM: req.DeviceSigningKey},
		{KID: encKID, KeyType: fleet.PSSOKeyTypeEncryption, PEM: req.DeviceEncryptionKey},
	}
	if err := svc.ds.SetOrUpdatePSSODevice(ctx, hostUUID, keys); err != nil {
		return ctxerr.Wrap(ctx, err, "save psso device registration")
	}
	return nil
}

func (svc *Service) PSSOJWKS(ctx context.Context) ([]byte, error) {
	// skipauth: Public extension endpoint; the keys are public.
	svc.authz.SkipAuthorization(ctx)
	if _, err := svc.loadPSSOSettings(ctx); err != nil {
		return nil, err
	}
	signingKey, _, encKey, err := svc.loadPSSOAssets(ctx)
	if err != nil {
		return nil, err
	}
	signKID, err := pssoPublicKeyID(&signingKey.PublicKey)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "compute psso signing kid")
	}
	encKID, err := pssoPublicKeyID(&encKey.PublicKey)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "compute psso encryption kid")
	}
	set := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: &signingKey.PublicKey, KeyID: signKID, Use: "sig", Algorithm: pssocrypto.SigningAlg},
		{Key: &encKey.PublicKey, KeyID: encKID, Use: "enc", Algorithm: pssocrypto.EncryptionAlg},
	}}
	body, err := json.Marshal(set)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "marshal psso jwks")
	}
	return body, nil
}

func (svc *Service) PSSOAASA(ctx context.Context) ([]byte, error) {
	// skipauth: Public Apple AASA document.
	svc.authz.SkipAuthorization(ctx)
	if _, err := svc.loadPSSOSettings(ctx); err != nil {
		return nil, err
	}
	doc := map[string]any{
		"authsrv":        map[string]any{"apps": []string{pssoAASAExtensionAppID}},
		"webcredentials": map[string]any{"apps": []string{pssoAASAExtensionAppID}},
	}
	body, err := json.Marshal(doc)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "marshal psso aasa")
	}
	return body, nil
}

type verifiedPSSOAssertion struct {
	claims       *pssocrypto.TokenClaims
	deviceKey    *fleet.PSSOKey
	deviceEncPub *ecdsa.PublicKey
}

func (svc *Service) verifyPSSOAssertion(ctx context.Context, raw string, settings *fleet.PSSOSettings) (*verifiedPSSOAssertion, error) {
	if svc.pssoNonceStore == nil {
		return nil, ctxerr.New(ctx, "psso nonce store is not configured")
	}
	claims := &pssocrypto.TokenClaims{}
	var deviceKey *fleet.PSSOKey
	parser := jwt.NewParser(jwt.WithValidMethods([]string{pssocrypto.SigningAlg}))
	_, err := parser.ParseWithClaims(raw, claims, func(t *jwt.Token) (any, error) {
		kid, ok := t.Header["kid"].(string)
		if !ok || kid == "" {
			return nil, errors.New("missing kid")
		}
		key, err := svc.ds.GetPSSOKey(ctx, pssocrypto.CanonicalizeKID(kid))
		if err != nil {
			return nil, fmt.Errorf("lookup device key: %w", err)
		}
		if key.KeyType != fleet.PSSOKeyTypeSigning {
			return nil, errors.New("key is not a signing key")
		}
		pub, err := pssocrypto.ParseECPublicKeyPEM([]byte(key.PEM))
		if err != nil {
			return nil, fmt.Errorf("parse device signing key: %w", err)
		}
		deviceKey = key
		return pub, nil
	})
	if err != nil {
		return nil, pssoUnauthorized("invalid psso assertion")
	}
	if claims.Issuer == "" || claims.Issuer != settings.IdPClientID {
		return nil, pssoUnauthorized("invalid psso assertion issuer")
	}
	if claims.Version != "" && claims.Version != pssocrypto.ProtocolVersion {
		return nil, pssoBadRequest("unsupported psso protocol version")
	}
	if claims.RequestNonce == "" {
		return nil, pssoBadRequest("missing request_nonce")
	}
	ok, err := svc.pssoNonceStore.Consume(ctx, claims.RequestNonce)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "consume psso nonce")
	}
	if !ok {
		return nil, pssoUnauthorized("invalid or already used request_nonce")
	}
	if claims.JWECrypto == nil || claims.JWECrypto.Alg != pssocrypto.EncryptionAlg ||
		claims.JWECrypto.Enc != pssocrypto.ContentEncryptionAlg || claims.JWECrypto.APV == "" {
		return nil, pssoBadRequest("invalid jwe_crypto")
	}
	apvRaw, err := pssocrypto.DecodeJOSEB64(claims.JWECrypto.APV)
	if err != nil {
		return nil, pssoBadRequest("invalid jwe_crypto apv")
	}
	fields, err := pssocrypto.ParseApplePartyInfo(apvRaw)
	if err != nil || len(fields) != 3 || len(fields[2]) == 0 {
		return nil, pssoBadRequest("invalid jwe_crypto apv")
	}
	if string(fields[2]) != claims.Nonce {
		return nil, pssoBadRequest("jwe_crypto apv nonce does not match")
	}
	deviceEncPub, err := pssocrypto.ParseRawECPoint(fields[1])
	if err != nil {
		return nil, pssoBadRequest("invalid device encryption key in jwe_crypto")
	}
	return &verifiedPSSOAssertion{claims: claims, deviceKey: deviceKey, deviceEncPub: deviceEncPub}, nil
}

func (svc *Service) PSSOToken(ctx context.Context, jwtBytes []byte) ([]byte, error) {
	// skipauth: Public extension endpoint; authenticated by the signed device assertion.
	svc.authz.SkipAuthorization(ctx)
	settings, err := svc.loadPSSOSettings(ctx)
	if err != nil {
		return nil, err
	}
	signingKey, caCert, encKey, err := svc.loadPSSOAssets(ctx)
	if err != nil {
		return nil, err
	}
	verified, err := svc.verifyPSSOAssertion(ctx, string(jwtBytes), settings)
	if err != nil {
		return nil, err
	}
	claims := verified.claims

	var payload []byte
	var typ string
	switch {
	case claims.RequestType == pssocrypto.RequestKey:
		payload, err = svc.handlePSSOKeyRequest(ctx, claims, verified, signingKey, caCert, encKey)
		typ = pssocrypto.TypKeyResponse
	case claims.RequestType == pssocrypto.RequestExchange:
		payload, err = svc.handlePSSOKeyExchange(ctx, claims, verified, encKey)
		typ = pssocrypto.TypKeyResponse
	case claims.GrantType == pssocrypto.GrantTypePassword || claims.GrantType == pssocrypto.GrantTypeJWTBearer:
		payload, err = svc.handlePSSOLogin(ctx, claims, settings, signingKey, encKey)
		typ = pssocrypto.TypLoginResponse
	default:
		err = pssoBadRequest("unsupported psso request")
	}
	if err != nil {
		return nil, err
	}
	out, err := pssocrypto.BuildPartyInfoJWE(payload, verified.deviceEncPub, claims.JWECrypto.APV, typ)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "encrypt psso response")
	}
	return out, nil
}

func (svc *Service) handlePSSOLogin(
	ctx context.Context,
	claims *pssocrypto.TokenClaims,
	settings *fleet.PSSOSettings,
	signingKey *ecdsa.PrivateKey,
	encKey *ecdsa.PrivateKey,
) ([]byte, error) {
	var password string
	switch claims.GrantType {
	case pssocrypto.GrantTypePassword:
		password = claims.Password
	case pssocrypto.GrantTypeJWTBearer:
		if claims.Assertion == "" {
			return nil, pssoBadRequest("missing login assertion")
		}
		assertionNonce, err := pssocrypto.LoginAssertionNonce([]byte(claims.Assertion), &encKey.PublicKey)
		if err != nil {
			return nil, pssoBadRequest("invalid login assertion")
		}
		if assertionNonce != claims.Nonce && assertionNonce != claims.RequestNonce {
			return nil, pssoBadRequest("login assertion nonce does not match")
		}
		fingerprintBytes := sha256.Sum256([]byte(claims.Assertion))
		firstUse, err := svc.pssoNonceStore.MarkLoginAssertionUsed(ctx, hex.EncodeToString(fingerprintBytes[:]), pssoLoginAssertionTTL)
		if err != nil {
			return nil, ctxerr.Wrap(ctx, err, "record psso login assertion")
		}
		if !firstUse {
			return nil, pssoUnauthorized("login assertion was already used")
		}
		plaintext, err := pssocrypto.DecryptPartyInfoJWE([]byte(claims.Assertion), encKey, pssocrypto.TypEncryptedLoginAssertion)
		if err != nil {
			return nil, pssoBadRequest("could not decrypt login assertion")
		}
		password, err = pssocrypto.ParseEmbeddedAssertionPassword(plaintext)
		if err != nil {
			return nil, pssoBadRequest("invalid login assertion")
		}
	default:
		return nil, pssoBadRequest("unsupported psso grant type")
	}
	if password == "" {
		return nil, pssoBadRequest("password is required")
	}
	username := claims.Username
	if username == "" {
		username = claims.Subject
	}
	if username == "" {
		return nil, pssoBadRequest("username is required")
	}

	idpClaims, err := psso.NewOIDCIdPClient(*settings).ValidatePasswordAndGetClaims(ctx, username, password)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	expiresIn := idpClaims.ExpiresIn
	if expiresIn <= 0 {
		expiresIn = pssoDefaultTokenExpires
	}
	idTokenClaims := jwt.MapClaims{
		"iss":   pssoIssuerHost(settings),
		"aud":   settings.IdPClientID,
		"nonce": claims.Nonce,
		"sub":   idpClaims.Subject,
		"iat":   now.Unix(),
		"exp":   now.Add(time.Duration(expiresIn) * time.Second).Unix(),
	}
	if idpClaims.Email != "" {
		idTokenClaims["email"] = idpClaims.Email
	}
	if idpClaims.Name != "" {
		idTokenClaims["name"] = idpClaims.Name
	}
	if idpClaims.PreferredUsername != "" {
		idTokenClaims["preferred_username"] = idpClaims.PreferredUsername
	}
	for k, v := range idpClaims.Extra {
		switch k {
		case "iss", "aud", "nonce", "sub", "iat", "exp":
			continue
		}
		idTokenClaims[k] = v
	}
	idToken := jwt.NewWithClaims(jwt.SigningMethodES256, idTokenClaims)
	kid, err := pssoPublicKeyID(&signingKey.PublicKey)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "compute psso signing kid")
	}
	idToken.Header["kid"] = kid
	signedIDToken, err := idToken.SignedString(signingKey)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "sign psso id_token")
	}
	refreshToken := idpClaims.RefreshToken
	if refreshToken == "" {
		refreshToken = claims.RefreshToken
	}
	resp := map[string]any{
		"id_token":      signedIDToken,
		"refresh_token": refreshToken,
		"token_type":    "Bearer",
		"expires_in":    expiresIn,
	}
	body, err := json.Marshal(resp)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "marshal psso login response")
	}
	return body, nil
}

func (svc *Service) handlePSSOKeyRequest(
	ctx context.Context,
	claims *pssocrypto.TokenClaims,
	verified *verifiedPSSOAssertion,
	signingKey *ecdsa.PrivateKey,
	caCert *x509.Certificate,
	encKey *ecdsa.PrivateKey,
) ([]byte, error) {
	if claims.KeyPurpose != pssocrypto.KeyPurposeUserUnlock {
		return nil, pssoBadRequest("unsupported key purpose")
	}
	provisionedKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "generate psso unlock key")
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "generate psso certificate serial")
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Fleet PSSO User Unlock " + verified.deviceKey.HostUUID},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyAgreement,
		BasicConstraintsValid: true,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &provisionedKey.PublicKey, signingKey)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "create psso unlock certificate")
	}
	privDER, err := x509.MarshalECPrivateKey(provisionedKey)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "marshal psso unlock key")
	}
	keyContextPayload, err := json.Marshal(struct {
		HostUUID   string `json:"host_uuid"`
		PrivateKey []byte `json:"private_key"`
	}{HostUUID: verified.deviceKey.HostUUID, PrivateKey: privDER})
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "marshal psso key context")
	}
	encKID, err := pssoPublicKeyID(&encKey.PublicKey)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "compute psso encryption kid")
	}
	sealedContext, err := pssocrypto.BuildAsymmetricJWE(keyContextPayload, &encKey.PublicKey, encKID)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "seal psso key context")
	}
	resp := map[string]any{
		"certificate": base64.RawURLEncoding.EncodeToString(certDER),
		"key_context": string(sealedContext),
	}
	body, err := json.Marshal(resp)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "marshal psso key response")
	}
	return body, nil
}

func (svc *Service) handlePSSOKeyExchange(
	ctx context.Context,
	claims *pssocrypto.TokenClaims,
	verified *verifiedPSSOAssertion,
	encKey *ecdsa.PrivateKey,
) ([]byte, error) {
	if claims.KeyContext == "" {
		return nil, pssoBadRequest("missing key_context")
	}
	if claims.OtherPublicKey == "" {
		return nil, pssoBadRequest("missing other_publickey")
	}
	plaintext, err := pssocrypto.DecryptPartyInfoJWE([]byte(claims.KeyContext), encKey, "")
	if err != nil {
		return nil, pssoBadRequest("invalid key_context")
	}
	var sealed struct {
		HostUUID   string `json:"host_uuid"`
		PrivateKey []byte `json:"private_key"`
	}
	if err := json.Unmarshal(plaintext, &sealed); err != nil {
		return nil, pssoBadRequest("invalid key_context")
	}
	if sealed.HostUUID != verified.deviceKey.HostUUID {
		return nil, pssoBadRequest("key_context does not belong to this host")
	}
	provisionedKey, err := x509.ParseECPrivateKey(sealed.PrivateKey)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "parse psso unlock key")
	}
	peerRaw, err := pssocrypto.DecodeBase64Flexible(claims.OtherPublicKey)
	if err != nil {
		return nil, pssoBadRequest("invalid other_publickey")
	}
	shared, err := pssocrypto.ComputeECDHShared(provisionedKey, peerRaw)
	if err != nil {
		return nil, pssoBadRequest("invalid other_publickey")
	}
	body, err := json.Marshal(map[string]string{"key": base64.StdEncoding.EncodeToString(shared)})
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "marshal psso key exchange response")
	}
	return body, nil
}
