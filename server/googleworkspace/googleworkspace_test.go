package googleworkspace

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	admin "google.golang.org/api/admin/directory/v1"
	"google.golang.org/api/option"

	"github.com/Heretek-AI/noosphere/server/fleet"
)

func newFakeAdminService(t *testing.T, mux *http.ServeMux) *admin.Service {
	t.Helper()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	svc, err := admin.NewService(context.Background(),
		option.WithEndpoint(srv.URL+"/"),
		option.WithoutAuthentication(),
	)
	require.NoError(t, err)
	return svc
}

func TestDirectoryListUsers(t *testing.T) {
	var seenPageTokens []string
	mux := http.NewServeMux()
	mux.HandleFunc("/admin/directory/v1/users", func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, http.MethodGet, r.Method)
		require.Equal(t, "example.com", r.URL.Query().Get("domain"))
		seenPageTokens = append(seenPageTokens, r.URL.Query().Get("pageToken"))
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Query().Get("pageToken") {
		case "":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"users": []any{
					map[string]any{
						"id":           "u1",
						"primaryEmail": "alice@example.com",
						"name":         map[string]any{"givenName": "Alice", "familyName": "Smith"},
						"suspended":    false,
						"organizations": []any{
							map[string]any{"department": "Support", "primary": false},
							map[string]any{"department": "Engineering", "primary": true},
						},
						"emails": []any{
							map[string]any{"address": "alice@example.com", "primary": true, "type": "work"},
							map[string]any{"address": "alice.alt@example.com", "primary": false, "type": "home"},
						},
					},
				},
				"nextPageToken": "next-1",
			})
		case "next-1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"users": []any{
					map[string]any{
						"id":           "u2",
						"primaryEmail": "bob@example.com",
						"name":         map[string]any{"givenName": "Bob", "familyName": "Jones"},
						"suspended":    true,
					},
				},
			})
		default:
			t.Fatalf("unexpected page token %q", r.URL.Query().Get("pageToken"))
		}
	})

	dir := newDirectory(newFakeAdminService(t, mux), "example.com", Limits{}, nil)
	users, err := dir.ListUsers(context.Background())
	require.NoError(t, err)
	require.Len(t, users, 2)
	assert.Equal(t, []string{"", "next-1"}, seenPageTokens)

	assert.Equal(t, "u1", *users[0].ExternalID)
	assert.Equal(t, "alice@example.com", users[0].UserName)
	assert.Equal(t, "Alice", *users[0].GivenName)
	assert.Equal(t, "Smith", *users[0].FamilyName)
	assert.True(t, *users[0].Active)
	assert.Equal(t, "Engineering", *users[0].Department)
	require.Len(t, users[0].Emails, 2)
	assert.Equal(t, "alice@example.com", users[0].Emails[0].Email)
	assert.True(t, *users[0].Emails[0].Primary)
	assert.Equal(t, "alice.alt@example.com", users[0].Emails[1].Email)
	assert.False(t, *users[0].Emails[1].Primary)
	assert.Equal(t, "home", *users[0].Emails[1].Type)

	assert.Equal(t, "u2", *users[1].ExternalID)
	assert.Equal(t, "bob@example.com", users[1].UserName)
	assert.False(t, *users[1].Active)
	assert.Nil(t, users[1].Department)
}

func TestDirectoryListUsersLimit(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/admin/directory/v1/users", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"users": []any{
				map[string]any{"id": "u1", "primaryEmail": "a@example.com"},
				map[string]any{"id": "u2", "primaryEmail": "b@example.com"},
			},
		})
	})
	svc := newFakeAdminService(t, mux)

	dir := newDirectory(svc, "example.com", Limits{MaxUsers: 1}, nil)
	_, err := dir.ListUsers(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "exceeded the limit of 1 users; raise google_workspace.max_users to sync this domain")

	// A zero limit disables the limit.
	dir = newDirectory(svc, "example.com", Limits{MaxUsers: 0}, nil)
	users, err := dir.ListUsers(context.Background())
	require.NoError(t, err)
	assert.Len(t, users, 2)
}

func TestDirectoryListGroups(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/admin/directory/v1/groups", func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "example.com", r.URL.Query().Get("domain"))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"groups": []any{
				map[string]any{"id": "g1", "name": "Engineering", "email": "eng@example.com"},
				map[string]any{"id": "g2", "email": "sales@example.com"},
			},
		})
	})
	membersByGroup := map[string][][]any{
		"g1": {
			{
				map[string]any{"id": "u1", "type": "USER", "email": "a@example.com"},
				map[string]any{"id": "nested", "type": "GROUP", "email": "nested@example.com"},
			},
			{
				map[string]any{"id": "u2", "type": "USER", "email": "b@example.com"},
			},
		},
		"g2": {
			{map[string]any{"id": "u3", "type": "USER"}},
		},
	}
	mux.HandleFunc("/admin/directory/v1/groups/", func(w http.ResponseWriter, r *http.Request) {
		// /admin/directory/v1/groups/{groupKey}/members
		rest := strings.TrimPrefix(r.URL.Path, "/admin/directory/v1/groups/")
		parts := strings.Split(rest, "/")
		if len(parts) != 2 || parts[1] != "members" {
			http.NotFound(w, r)
			return
		}
		groupID := parts[0]
		pages := membersByGroup[groupID]
		idx := 0
		if r.URL.Query().Get("pageToken") == "p2" {
			idx = 1
		}
		w.Header().Set("Content-Type", "application/json")
		resp := map[string]any{"members": pages[idx]}
		if idx+1 < len(pages) {
			resp["nextPageToken"] = "p2"
		}
		_ = json.NewEncoder(w).Encode(resp)
	})

	dir := newDirectory(newFakeAdminService(t, mux), "example.com", Limits{}, nil)
	groups, err := dir.ListGroups(context.Background())
	require.NoError(t, err)
	require.Len(t, groups, 2)

	assert.Equal(t, "g1", groups[0].ExternalID)
	assert.Equal(t, "Engineering", groups[0].DisplayName)
	assert.Equal(t, []string{"u1", "u2"}, groups[0].MemberExternalIDs)
	assert.Equal(t, "g2", groups[1].ExternalID)
	assert.Equal(t, "sales@example.com", groups[1].DisplayName)
	assert.Equal(t, []string{"u3"}, groups[1].MemberExternalIDs)
}

func TestDirectoryListGroupsLimits(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/admin/directory/v1/groups", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"groups": []any{
				map[string]any{"id": "g1", "name": "G1"},
				map[string]any{"id": "g2", "name": "G2"},
			},
		})
	})
	mux.HandleFunc("/admin/directory/v1/groups/", func(w http.ResponseWriter, r *http.Request) {
		groupID := strings.TrimPrefix(r.URL.Path, "/admin/directory/v1/groups/")
		groupID = strings.TrimSuffix(groupID, "/members")
		w.Header().Set("Content-Type", "application/json")
		if groupID == "g1" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"members": []any{
					map[string]any{"id": "u1", "type": "USER"},
					map[string]any{"id": "u2", "type": "USER"},
				},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"members": []any{map[string]any{"id": "u3", "type": "USER"}},
		})
	})
	svc := newFakeAdminService(t, mux)

	dir := newDirectory(svc, "example.com", Limits{MaxGroups: 1}, nil)
	_, err := dir.ListGroups(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "exceeded the limit of 1 groups; raise google_workspace.max_groups to sync this domain")

	dir = newDirectory(svc, "example.com", Limits{MaxGroupMembers: 1}, nil)
	_, err = dir.ListGroups(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "google_workspace.max_group_members")

	dir = newDirectory(svc, "example.com", Limits{MaxGroupMemberships: 2}, nil)
	_, err = dir.ListGroups(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "exceeded the limit of 2 group memberships; raise google_workspace.max_group_memberships to sync this domain")
}

func TestDirectoryListUsersRetriesTransientErrors(t *testing.T) {
	calls := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/admin/directory/v1/users", func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		if calls == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":{"code":429,"message":"rate limited"}}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"users": []any{map[string]any{"id": "u1", "primaryEmail": "alice@example.com"}},
		})
	})
	dir := newDirectory(newFakeAdminService(t, mux), "example.com", Limits{}, nil)
	users, err := dir.ListUsers(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 2, calls)
	require.Len(t, users, 1)
}

func TestNewDirectoryFactoryValidation(t *testing.T) {
	validKey := func() fleet.GoogleCalendarApiKey {
		return fleet.GoogleCalendarApiKey{Values: map[string]string{
			fleet.GoogleCalendarEmail:      "svc@example.iam.gserviceaccount.com",
			fleet.GoogleCalendarPrivateKey: testPrivateKeyPEM(t),
		}}
	}

	valid := func() *fleet.GoogleWorkspaceIntegration {
		return &fleet.GoogleWorkspaceIntegration{
			Domain:                "example.com",
			ImpersonatedUserEmail: "admin@example.com",
			ApiKey:                validKey(),
		}
	}

	factory := NewDirectoryFactory(Limits{})
	_, err := factory(context.Background(), nil, nil)
	require.Error(t, err)

	intg := valid()
	intg.Domain = " "
	_, err = factory(context.Background(), intg, nil)
	require.Error(t, err)

	intg = valid()
	intg.ImpersonatedUserEmail = ""
	_, err = factory(context.Background(), intg, nil)
	require.Error(t, err)

	intg = valid()
	delete(intg.ApiKey.Values, fleet.GoogleCalendarEmail)
	_, err = factory(context.Background(), intg, nil)
	require.Error(t, err)

	intg = valid()
	delete(intg.ApiKey.Values, fleet.GoogleCalendarPrivateKey)
	_, err = factory(context.Background(), intg, nil)
	require.Error(t, err)

	// A workable service account JSON produces a directory client.
	dir, err := factory(context.Background(), valid(), nil)
	require.NoError(t, err)
	require.NotNil(t, dir)
}

func TestNewDirectoryFactoryTestEndpointSeam(t *testing.T) {
	var gotAuth string
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "fake-access-token",
			"token_type":   "Bearer",
			"expires_in":   3600,
		})
	})
	mux.HandleFunc("/admin/directory/v1/users", func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"users": []any{
				map[string]any{"id": "u1", "primaryEmail": "alice@example.com"},
			},
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	t.Setenv("FLEET_TEST_GOOGLE_WORKSPACE_ENDPOINT", srv.URL)

	key := fleet.GoogleCalendarApiKey{Values: map[string]string{
		"type":                         "service_account",
		"client_email":                 "svc@example.iam.gserviceaccount.com",
		fleet.GoogleCalendarPrivateKey: testPrivateKeyPEM(t),
		"token_uri":                    srv.URL + "/token",
	}}
	intg := &fleet.GoogleWorkspaceIntegration{
		Domain:                "example.com",
		ImpersonatedUserEmail: "admin@example.com",
		ApiKey:                key,
	}
	dir, err := NewDirectoryFactory(Limits{})(context.Background(), intg, nil)
	require.NoError(t, err)
	users, err := dir.ListUsers(context.Background())
	require.NoError(t, err)
	require.Len(t, users, 1)
	assert.Equal(t, "alice@example.com", users[0].UserName)
	assert.Equal(t, "Bearer fake-access-token", gotAuth)
}

func testPrivateKeyPEM(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}
