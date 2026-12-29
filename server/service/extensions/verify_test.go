package extensions

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/Heretek-AI/noosphere/pkg/optjson"
	"github.com/Heretek-AI/noosphere/server/fleet"
	"github.com/stretchr/testify/require"
)

func TestVerifyAppleAccountProvisioning(t *testing.T) {
	var gotForm url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, r.ParseForm())
		gotForm = r.PostForm
		if r.PostForm.Get("client_secret") == "good" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"access_token":"token"}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid_client"}`))
	}))
	t.Cleanup(srv.Close)

	settings := fleet.AppleAccountProvisioning{
		OAuthIdPTokenURL: optjson.SetString(srv.URL),
		OAuthIdPClientID: optjson.SetString("client-id"),
	}
	require.NoError(t, verifyAppleAccountProvisioning(t.Context(), settings, "good"))
	require.Equal(t, "client_credentials", gotForm.Get("grant_type"))
	require.Equal(t, "client-id", gotForm.Get("client_id"))

	err := verifyAppleAccountProvisioning(t.Context(), settings, "bad")
	require.ErrorContains(t, err, "invalid_client")
	require.ErrorContains(t, err, "mdm.apple_account_provisioning")
}
