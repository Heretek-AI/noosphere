package psso

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Heretek-AI/noosphere/server/fleet"
)

// OIDCIdPClient validates PSSO user credentials against an upstream OIDC
// provider using the Resource Owner Password Grant (RFC 6749 section 4.3).
// PSSO login happens over a direct TLS connection to the configured token
// endpoint, so the id_token claims are decoded after a successful response
// rather than signature-verified here.
type OIDCIdPClient struct {
	settings fleet.PSSOSettings
	client   *http.Client
}

var _ fleet.PSSOIdPClient = (*OIDCIdPClient)(nil)

// NewOIDCIdPClient returns a client for the given PSSO settings. The HTTP
// client is bounded by a finite timeout; tests can replace it via
// WithHTTPClient.
func NewOIDCIdPClient(settings fleet.PSSOSettings, opts ...func(*OIDCIdPClient)) *OIDCIdPClient {
	c := &OIDCIdPClient{
		settings: settings,
		client:   &http.Client{Timeout: 30 * time.Second},
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

// WithHTTPClient overrides the HTTP client used for token requests.
func WithHTTPClient(h *http.Client) func(*OIDCIdPClient) {
	return func(c *OIDCIdPClient) {
		if h != nil {
			c.client = h
		}
	}
}

func (c *OIDCIdPClient) scopes() string {
	if strings.TrimSpace(c.settings.IdPScopes) != "" {
		return c.settings.IdPScopes
	}
	return "openid profile email"
}

func (c *OIDCIdPClient) postForm(ctx context.Context, grantType string, values url.Values) ([]byte, error) {
	values.Set("grant_type", grantType)
	values.Set("client_id", c.settings.IdPClientID)
	values.Set("client_secret", c.settings.IdPClientSecret)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.settings.IdPTokenURL, strings.NewReader(values.Encode()))
	if err != nil {
		return nil, fmt.Errorf("psso idp: build token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("psso idp: token request failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("psso idp: read token response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var oauthErr struct {
			Error            string `json:"error"`
			ErrorDescription string `json:"error_description"`
		}
		_ = json.Unmarshal(body, &oauthErr)
		reason := oauthErr.Error
		if reason == "" {
			reason = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusBadRequest ||
			oauthErr.Error == "invalid_grant" || oauthErr.Error == "invalid_client" {
			return nil, &idpRejectedError{StatusCode: resp.StatusCode, OAuthError: reason}
		}
		return nil, fmt.Errorf("psso idp: token endpoint returned %s", reason)
	}
	return body, nil
}

type idpRejectedError struct {
	StatusCode int
	OAuthError string
}

func (e *idpRejectedError) Error() string {
	return "psso idp rejected request: " + e.OAuthError
}

// ValidatePasswordAndGetClaims exchanges the username and password for an
// id_token and returns its OIDC-shaped claims plus the token response fields
// the Mac extension needs.
func (c *OIDCIdPClient) ValidatePasswordAndGetClaims(ctx context.Context, username, password string) (*fleet.PSSOClaims, error) {
	form := url.Values{}
	form.Set("username", username)
	form.Set("password", password)
	form.Set("scope", c.scopes())

	body, err := c.postForm(ctx, "password", form)
	if err != nil {
		var rejected *idpRejectedError
		if errors.As(err, &rejected) {
			return nil, fleet.NewInvalidArgumentError("password", "Invalid username or password.").
				WithStatus(http.StatusUnauthorized)
		}
		return nil, err
	}
	var tokenResp struct {
		IDToken      string `json:"id_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int    `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return nil, fmt.Errorf("psso idp: decode token response: %w", err)
	}
	if tokenResp.IDToken == "" {
		return nil, fmt.Errorf("psso idp: token response has no id_token")
	}
	rawClaims, err := decodeJWTClaims(tokenResp.IDToken)
	if err != nil {
		return nil, fmt.Errorf("psso idp: decode id_token claims: %w", err)
	}

	claims := &fleet.PSSOClaims{
		RefreshToken: tokenResp.RefreshToken,
		ExpiresIn:    tokenResp.ExpiresIn,
	}
	if v, ok := rawClaims["sub"].(string); ok {
		claims.Subject = v
	}
	if v, ok := rawClaims["email"].(string); ok {
		claims.Email = v
	}
	if v, ok := rawClaims["name"].(string); ok {
		claims.Name = v
	}
	if v, ok := rawClaims["preferred_username"].(string); ok {
		claims.PreferredUsername = v
	}
	if claims.Subject == "" {
		return nil, fmt.Errorf("psso idp: id_token has no sub claim")
	}
	reserved := map[string]struct{}{
		"iss": {}, "sub": {}, "aud": {}, "exp": {}, "iat": {}, "nbf": {}, "jti": {},
		"nonce": {}, "at_hash": {}, "c_hash": {}, "azp": {}, "auth_time": {}, "sid": {},
		"email": {}, "email_verified": {}, "name": {}, "preferred_username": {},
	}
	for k, v := range rawClaims {
		if _, ok := reserved[k]; ok {
			continue
		}
		if claims.Extra == nil {
			claims.Extra = make(map[string]any)
		}
		claims.Extra[k] = v
	}
	return claims, nil
}

// VerifyConfig checks that the IdP accepts the configured client credentials
// using the client_credentials grant.
func (c *OIDCIdPClient) VerifyConfig(ctx context.Context) error {
	form := url.Values{}
	form.Set("scope", c.scopes())
	_, err := c.postForm(ctx, "client_credentials", form)
	if err != nil {
		var rejected *idpRejectedError
		if errors.As(err, &rejected) {
			return fleet.NewInvalidArgumentError("mdm.apple_account_provisioning",
				"Your IdP rejected the client ID or client secret.")
		}
		return fleet.NewInvalidArgumentError("mdm.apple_account_provisioning.oauth_idp_token_url",
			"Fleet couldn't get an OAuth response from the token URL.")
	}
	return nil
}

func decodeJWTClaims(token string) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return nil, fmt.Errorf("not a JWT")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return nil, err
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		return nil, err
	}
	return claims, nil
}
