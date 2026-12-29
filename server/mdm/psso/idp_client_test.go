package psso

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Heretek-AI/noosphere/server/fleet"
	"github.com/stretchr/testify/require"
)

func fakeIDToken(t *testing.T, claims map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(claims)
	require.NoError(t, err)
	return "eyJhbGciOiJub25lIn0." + base64.RawURLEncoding.EncodeToString(raw) + "."
}

func TestOIDCIdPClientValidatePasswordAndGetClaims(t *testing.T) {
	var gotForm map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, r.ParseForm())
		gotForm = map[string]string{
			"grant_type": r.Form.Get("grant_type"),
			"username":   r.Form.Get("username"),
			"password":   r.Form.Get("password"),
			"client_id":  r.Form.Get("client_id"),
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id_token":` + mustJSON(fakeIDToken(t, map[string]any{
			"sub":                "00ufleet",
			"email":              "fleetie@example.com",
			"name":               "Fleetie Example",
			"preferred_username": "fleetie",
			"accountName":        "fleetie",
		})) + `,"refresh_token":"refresh-1","expires_in":1200}`))
	}))
	defer srv.Close()

	client := NewOIDCIdPClient(fleet.PSSOSettings{
		IdPTokenURL:     srv.URL,
		IdPClientID:     "client-id",
		IdPClientSecret: "client-secret",
	})
	claims, err := client.ValidatePasswordAndGetClaims(context.Background(), "fleetie@example.com", "secret")
	require.NoError(t, err)
	require.Equal(t, "00ufleet", claims.Subject)
	require.Equal(t, "fleetie@example.com", claims.Email)
	require.Equal(t, "Fleetie Example", claims.Name)
	require.Equal(t, "fleetie", claims.PreferredUsername)
	require.Equal(t, "fleetie", claims.Extra["accountName"])
	require.Equal(t, "refresh-1", claims.RefreshToken)
	require.Equal(t, 1200, claims.ExpiresIn)
	require.Equal(t, "password", gotForm["grant_type"])
	require.Equal(t, "fleetie@example.com", gotForm["username"])
	require.Equal(t, "secret", gotForm["password"])
	require.Equal(t, "client-id", gotForm["client_id"])
}

func TestOIDCIdPClientRejectsInvalidCredentials(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"bad credentials"}`))
	}))
	defer srv.Close()
	client := NewOIDCIdPClient(fleet.PSSOSettings{IdPTokenURL: srv.URL, IdPClientID: "client-id"})
	_, err := client.ValidatePasswordAndGetClaims(context.Background(), "user", "wrong")
	require.Error(t, err)
	require.Contains(t, err.Error(), "Invalid username or password")
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
