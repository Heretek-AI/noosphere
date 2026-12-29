package scim

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Heretek-AI/noosphere/server/config"
	"github.com/Heretek-AI/noosphere/server/fleet"
	"github.com/Heretek-AI/noosphere/server/mock"
	svcmock "github.com/Heretek-AI/noosphere/server/mock/service"
	"github.com/Heretek-AI/noosphere/server/ptr"
	scimfilter "github.com/scim2/filter-parser/v2"
)

type testNotFoundError struct{ msg string }

func (e testNotFoundError) Error() string    { return e.msg }
func (e testNotFoundError) IsNotFound() bool { return true }

type testExistsError struct{ msg string }

func (e testExistsError) Error() string  { return e.msg }
func (e testExistsError) IsExists() bool { return true }

type testSCIM struct {
	t   *testing.T
	ds  *mock.Store
	svc *svcmock.Service

	users    map[uint]*fleet.ScimUser
	groups   map[uint]*fleet.ScimGroup
	nextUser uint
	nextGrp  uint

	fleetUsers     map[uint]*fleet.User
	deletedFleet   []uint
	activities     []fleet.ActivityDetails
	lastReq        *fleet.ScimLastRequest
	lastReqUpdates int
	appConfig      *fleet.AppConfig
	server         *httptest.Server
	mux            *http.ServeMux
	adminToken     string
	observerToken  string
}

func newTestSCIM(t *testing.T) *testSCIM {
	t.Helper()
	s := &testSCIM{
		t:             t,
		ds:            new(mock.Store),
		svc:           new(svcmock.Service),
		users:         make(map[uint]*fleet.ScimUser),
		groups:        make(map[uint]*fleet.ScimGroup),
		fleetUsers:    make(map[uint]*fleet.User),
		appConfig:     &fleet.AppConfig{},
		adminToken:    "admin-token",
		observerToken: "observer-token",
	}
	adminRole := fleet.RoleAdmin
	observerRole := fleet.RoleObserver
	s.fleetUsers[1] = &fleet.User{ID: 1, Name: "Admin", Email: "admin@example.com", GlobalRole: &adminRole}
	s.fleetUsers[2] = &fleet.User{ID: 2, Name: "Observer", Email: "observer@example.com", GlobalRole: &observerRole}

	s.svc.GetSessionByKeyFunc = func(_ context.Context, key string) (*fleet.Session, error) {
		switch key {
		case s.adminToken:
			return &fleet.Session{ID: 1, UserID: 1, Key: key}, nil
		case s.observerToken:
			return &fleet.Session{ID: 2, UserID: 2, Key: key}, nil
		default:
			return nil, fleet.NewAuthRequiredError("invalid session")
		}
	}
	s.svc.UserUnauthorizedFunc = func(_ context.Context, id uint) (*fleet.User, error) {
		if u, ok := s.fleetUsers[id]; ok {
			return u, nil
		}
		return nil, fleet.NewAuthRequiredError("user not found")
	}
	s.svc.NewActivityFunc = func(_ context.Context, _ *fleet.User, activity fleet.ActivityDetails) error {
		s.activities = append(s.activities, activity)
		return nil
	}

	s.ds.AppConfigFunc = func(context.Context) (*fleet.AppConfig, error) {
		return s.appConfig, nil
	}
	s.ds.UpdateScimLastRequestFunc = func(_ context.Context, lr *fleet.ScimLastRequest) error {
		cp := *lr
		s.lastReq = &cp
		s.lastReqUpdates++
		return nil
	}
	s.ds.ScimLastRequestFunc = func(context.Context) (*fleet.ScimLastRequest, error) {
		return s.lastReq, nil
	}

	s.ds.CreateScimUserFunc = func(_ context.Context, user *fleet.ScimUser) (uint, error) {
		for _, existing := range s.users {
			if strings.EqualFold(existing.UserName, user.UserName) {
				return 0, testExistsError{msg: "ScimUser already exists"}
			}
		}
		s.nextUser++
		if s.nextUser == 0 {
			s.nextUser = 1
		}
		user.ID = s.nextUser
		cp := cloneScimUser(user)
		cp.UpdatedAt = time.Now()
		s.users[user.ID] = cp
		return user.ID, nil
	}
	s.ds.ScimUserByIDFunc = func(_ context.Context, id uint) (*fleet.ScimUser, error) {
		u, ok := s.users[id]
		if !ok {
			return nil, testNotFoundError{msg: "scim user not found"}
		}
		return cloneScimUser(u), nil
	}
	s.ds.ListScimUsersFunc = func(_ context.Context, opts fleet.ScimUsersListOptions) ([]fleet.ScimUser, uint, error) {
		var all []fleet.ScimUser
		for _, u := range s.users {
			if opts.UserNameFilter != nil && !strings.EqualFold(u.UserName, *opts.UserNameFilter) {
				continue
			}
			if opts.EmailTypeFilter != nil && opts.EmailValueFilter != nil {
				found := false
				for _, e := range u.Emails {
					if e.Type != nil && strings.EqualFold(*e.Type, *opts.EmailTypeFilter) && strings.EqualFold(e.Email, *opts.EmailValueFilter) {
						found = true
						break
					}
				}
				if !found {
					continue
				}
			}
			all = append(all, *cloneScimUser(u))
		}
		total := uint(len(all))
		start := int(opts.StartIndex) - 1
		if start < 0 {
			start = 0
		}
		if start > len(all) {
			start = len(all)
		}
		end := start + int(opts.PerPage)
		if end > len(all) {
			end = len(all)
		}
		page := all[start:end]
		// keep a stable order for tests
		for i := 0; i < len(page); i++ {
			for j := i + 1; j < len(page); j++ {
				if page[j].ID < page[i].ID {
					page[i], page[j] = page[j], page[i]
				}
			}
		}
		return page, total, nil
	}
	s.ds.ReplaceScimUserFunc = func(_ context.Context, user *fleet.ScimUser) ([]fleet.ActivityTypeResentCertificate, error) {
		existing, ok := s.users[user.ID]
		if !ok {
			return nil, testNotFoundError{msg: "scim user not found"}
		}
		for id, other := range s.users {
			if id != user.ID && strings.EqualFold(other.UserName, user.UserName) {
				return nil, testExistsError{msg: "ScimUser already exists"}
			}
		}
		cp := cloneScimUser(user)
		cp.FleetUserID = existing.FleetUserID
		cp.Groups = existing.Groups
		cp.UpdatedAt = time.Now()
		s.users[user.ID] = cp
		user.Groups = existing.Groups
		return nil, nil
	}
	s.ds.DeleteScimUserFunc = func(_ context.Context, id uint) ([]fleet.ActivityTypeResentCertificate, error) {
		if _, ok := s.users[id]; !ok {
			return nil, testNotFoundError{msg: "scim user not found"}
		}
		delete(s.users, id)
		return nil, nil
	}
	s.ds.SetScimUserFleetUserIDFunc = func(_ context.Context, scimUserID uint, fleetUserID uint) error {
		if u, ok := s.users[scimUserID]; ok && u.FleetUserID == nil {
			id := fleetUserID
			u.FleetUserID = &id
		}
		return nil
	}

	s.ds.ExistingScimUserIDsFunc = func(_ context.Context, ids []uint) (map[uint]struct{}, error) {
		out := make(map[uint]struct{})
		for _, id := range ids {
			if _, ok := s.users[id]; ok {
				out[id] = struct{}{}
			}
		}
		return out, nil
	}
	s.ds.ExistingScimGroupIDsFunc = func(_ context.Context, ids []uint) (map[uint]struct{}, error) {
		out := make(map[uint]struct{})
		for _, id := range ids {
			if _, ok := s.groups[id]; ok {
				out[id] = struct{}{}
			}
		}
		return out, nil
	}
	s.ds.CreateScimGroupFunc = func(_ context.Context, group *fleet.ScimGroup) (uint, error) {
		for _, existing := range s.groups {
			if strings.EqualFold(existing.DisplayName, group.DisplayName) {
				return 0, testExistsError{msg: "ScimGroup already exists"}
			}
		}
		s.nextGrp++
		if s.nextGrp == 0 {
			s.nextGrp = 1
		}
		group.ID = s.nextGrp
		s.groups[group.ID] = cloneScimGroup(group)
		return group.ID, nil
	}
	s.ds.ScimGroupByIDFunc = func(_ context.Context, id uint, excludeUsers bool) (*fleet.ScimGroup, error) {
		g, ok := s.groups[id]
		if !ok {
			return nil, testNotFoundError{msg: "scim group not found"}
		}
		cp := cloneScimGroup(g)
		if excludeUsers {
			cp.ScimUsers = nil
			cp.ChildGroups = nil
		}
		return cp, nil
	}
	s.ds.ScimGroupByDisplayNameFunc = func(_ context.Context, displayName string) (*fleet.ScimGroup, error) {
		for _, g := range s.groups {
			if strings.EqualFold(g.DisplayName, displayName) {
				return cloneScimGroup(g), nil
			}
		}
		return nil, testNotFoundError{msg: "scim group not found"}
	}
	s.ds.ListScimGroupsFunc = func(_ context.Context, opts fleet.ScimGroupsListOptions) ([]fleet.ScimGroup, uint, error) {
		var all []fleet.ScimGroup
		for _, g := range s.groups {
			if opts.DisplayNameFilter != nil && !strings.EqualFold(g.DisplayName, *opts.DisplayNameFilter) {
				continue
			}
			cp := cloneScimGroup(g)
			if opts.ExcludeUsers {
				cp.ScimUsers = nil
				cp.ChildGroups = nil
			} else {
				cp.ChildGroups = nil
			}
			all = append(all, *cp)
		}
		total := uint(len(all))
		start := int(opts.StartIndex) - 1
		if start < 0 {
			start = 0
		}
		if start > len(all) {
			start = len(all)
		}
		end := start + int(opts.PerPage)
		if end > len(all) {
			end = len(all)
		}
		return all[start:end], total, nil
	}
	s.ds.ReplaceScimGroupFunc = func(_ context.Context, group *fleet.ScimGroup) error {
		if _, ok := s.groups[group.ID]; !ok {
			return testNotFoundError{msg: "scim group not found"}
		}
		for id, other := range s.groups {
			if id != group.ID && strings.EqualFold(other.DisplayName, group.DisplayName) {
				return testExistsError{msg: "ScimGroup already exists"}
			}
		}
		s.groups[group.ID] = cloneScimGroup(group)
		return nil
	}
	s.ds.ApplyScimGroupPatchFunc = func(_ context.Context, group *fleet.ScimGroup, deltas fleet.ScimGroupMemberDeltas) error {
		existing, ok := s.groups[group.ID]
		if !ok {
			return testNotFoundError{msg: "scim group not found"}
		}
		for id, other := range s.groups {
			if id != group.ID && strings.EqualFold(other.DisplayName, group.DisplayName) {
				return testExistsError{msg: "ScimGroup already exists"}
			}
		}
		users := make(map[uint]struct{}, len(existing.ScimUsers))
		for _, id := range existing.ScimUsers {
			users[id] = struct{}{}
		}
		for _, id := range deltas.AddUsers {
			users[id] = struct{}{}
		}
		for _, id := range deltas.RemoveUsers {
			delete(users, id)
		}
		children := make(map[uint]struct{}, len(existing.ChildGroups))
		for _, id := range existing.ChildGroups {
			children[id] = struct{}{}
		}
		for _, id := range deltas.AddChildGroups {
			children[id] = struct{}{}
		}
		for _, id := range deltas.RemoveChildGroups {
			delete(children, id)
		}
		updated := &fleet.ScimGroup{
			ID:          group.ID,
			DisplayName: group.DisplayName,
			ExternalID:  group.ExternalID,
			ScimUsers:   sortedSetValues(users),
			ChildGroups: sortedSetValues(children),
		}
		s.groups[group.ID] = updated
		return nil
	}
	s.ds.DeleteScimGroupFunc = func(_ context.Context, id uint) error {
		if _, ok := s.groups[id]; !ok {
			return testNotFoundError{msg: "scim group not found"}
		}
		delete(s.groups, id)
		return nil
	}

	s.ds.UserByIDFunc = func(_ context.Context, id uint) (*fleet.User, error) {
		u, ok := s.fleetUsers[id]
		if !ok {
			return nil, testNotFoundError{msg: "user not found"}
		}
		return u, nil
	}
	s.ds.UserByEmailFunc = func(_ context.Context, email string) (*fleet.User, error) {
		for _, u := range s.fleetUsers {
			if strings.EqualFold(u.Email, email) {
				return u, nil
			}
		}
		return nil, testNotFoundError{msg: "user not found"}
	}
	s.ds.DeleteUserFunc = func(_ context.Context, id uint) error {
		if _, ok := s.fleetUsers[id]; !ok {
			return testNotFoundError{msg: "user not found"}
		}
		delete(s.fleetUsers, id)
		s.deletedFleet = append(s.deletedFleet, id)
		return nil
	}
	s.ds.DeleteUserIfNotLastAdminFunc = func(ctx context.Context, id uint) error {
		return s.ds.DeleteUserFunc(ctx, id)
	}

	s.mux = http.NewServeMux()
	require.NoError(t, RegisterSCIM(s.mux, s.ds, s.svc, slog.New(slog.DiscardHandler), &config.FleetConfig{}))
	s.server = httptest.NewServer(s.mux)
	t.Cleanup(s.server.Close)
	return s
}

func cloneScimUser(u *fleet.ScimUser) *fleet.ScimUser {
	cp := *u
	cp.ExternalID = cloneStrPtr(u.ExternalID)
	cp.GivenName = cloneStrPtr(u.GivenName)
	cp.FamilyName = cloneStrPtr(u.FamilyName)
	cp.Department = cloneStrPtr(u.Department)
	cp.Active = cloneBoolPtr(u.Active)
	cp.Emails = append([]fleet.ScimUserEmail(nil), u.Emails...)
	cp.Groups = append([]fleet.ScimUserGroup(nil), u.Groups...)
	return &cp
}

func cloneStrPtr(p *string) *string {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneBoolPtr(p *bool) *bool {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneScimGroup(g *fleet.ScimGroup) *fleet.ScimGroup {
	cp := *g
	cp.ExternalID = cloneStrPtr(g.ExternalID)
	cp.ScimUsers = append([]uint(nil), g.ScimUsers...)
	cp.ChildGroups = append([]uint(nil), g.ChildGroups...)
	return &cp
}

func (s *testSCIM) doRaw(method, path, token string, body []byte) *http.Response {
	s.t.Helper()
	req, err := http.NewRequest(method, s.server.URL+path, bytes.NewReader(body))
	require.NoError(s.t, err)
	if body != nil {
		req.Header.Set("Content-Type", "application/scim+json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(s.t, err)
	s.t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func (s *testSCIM) do(method, path string, body any) (*http.Response, map[string]any) {
	s.t.Helper()
	var raw []byte
	if body != nil {
		var err error
		raw, err = json.Marshal(body)
		require.NoError(s.t, err)
	}
	resp := s.doRaw(method, path, s.adminToken, raw)
	data, err := io.ReadAll(resp.Body)
	require.NoError(s.t, err)
	var decoded map[string]any
	if len(data) > 0 {
		require.NoError(s.t, json.Unmarshal(data, &decoded), "body: %s", string(data))
	}
	return resp, decoded
}

func userBody(userName, given, family string, extra map[string]any) map[string]any {
	m := map[string]any{
		"schemas":  []string{"urn:ietf:params:scim:schemas:core:2.0:User"},
		"userName": userName,
		"name":     map[string]any{"givenName": given, "familyName": family},
	}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

func TestSCIMAuthAndTelemetry(t *testing.T) {
	s := newTestSCIM(t)

	resp := s.doRaw(http.MethodGet, "/api/v1/fleet/scim/Users", "", nil)
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	resp = s.doRaw(http.MethodGet, "/api/v1/fleet/scim/Users", "bad-token", nil)
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	resp = s.doRaw(http.MethodGet, "/api/v1/fleet/scim/Users", s.observerToken, nil)
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	assert.Zero(t, s.lastReqUpdates, "authorization failures must not overwrite SCIM status")

	resp, _ = s.do(http.MethodGet, "/api/v1/fleet/scim/Users", nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	require.NotNil(t, s.lastReq)
	assert.Equal(t, "success", s.lastReq.Status)
	assert.Empty(t, s.lastReq.Details)

	// Database errors during authentication yield 500, not 401.
	origGetSession := s.svc.GetSessionByKeyFunc
	s.svc.GetSessionByKeyFunc = func(context.Context, string) (*fleet.Session, error) {
		return nil, fmt.Errorf("database unavailable")
	}
	resp = s.doRaw(http.MethodGet, "/api/v1/fleet/scim/Users", "admin-token", nil)
	assert.Equal(t, http.StatusInternalServerError, resp.StatusCode)
	s.svc.GetSessionByKeyFunc = origGetSession

	// Errors are recorded with their SCIM detail.
	s.ds.ListScimUsersFunc = func(context.Context, fleet.ScimUsersListOptions) ([]fleet.ScimUser, uint, error) {
		return nil, 0, testNotFoundError{msg: "missing"}
	}
	resp, body := s.do(http.MethodGet, "/api/v1/fleet/scim/Users", nil)
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	require.NotNil(t, s.lastReq)
	assert.Equal(t, "error", s.lastReq.Status)
	assert.NotEmpty(t, s.lastReq.Details)
	assert.Contains(t, body["detail"], "missing")
}

func TestSCIMAPIOnlyEndpointRestrictions(t *testing.T) {
	s := newTestSCIM(t)
	adminRole := fleet.RoleAdmin
	s.fleetUsers[3] = &fleet.User{
		ID:         3,
		Name:       "API-only Admin",
		Email:      "api-only@example.com",
		GlobalRole: &adminRole,
		APIOnly:    true,
		APIEndpoints: []fleet.APIEndpointRef{
			{Method: http.MethodGet, Path: "/api/v1/fleet/scim/Users"},
			{Method: http.MethodPost, Path: "/api/v1/fleet/scim/Users"},
		},
	}
	origGetSession := s.svc.GetSessionByKeyFunc
	s.svc.GetSessionByKeyFunc = func(ctx context.Context, key string) (*fleet.Session, error) {
		if key == "api-only-token" {
			return &fleet.Session{ID: 3, UserID: 3, Key: key}, nil
		}
		return origGetSession(ctx, key)
	}

	resp := s.doRaw(http.MethodGet, "/api/latest/fleet/scim/Users", "api-only-token", nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	// POST collection is allowed.
	raw, err := json.Marshal(userBody("apionly@example.com", "API", "Only", nil))
	require.NoError(t, err)
	resp = s.doRaw(http.MethodPost, "/api/v1/fleet/scim/Users", "api-only-token", raw)
	assert.Equal(t, http.StatusCreated, resp.StatusCode)

	// Groups are not in the endpoint allowlist.
	resp = s.doRaw(http.MethodGet, "/api/v1/fleet/scim/Groups", "api-only-token", nil)
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
}

func TestSCIMDiscoveryEndpoints(t *testing.T) {
	s := newTestSCIM(t)

	resp, body := s.do(http.MethodGet, "/api/v1/fleet/scim/ServiceProviderConfig", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Contains(t, body["schemas"], "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig")
	patch := body["patch"].(map[string]any)
	assert.Equal(t, true, patch["supported"])
	filter := body["filter"].(map[string]any)
	assert.Equal(t, true, filter["supported"])
	assert.EqualValues(t, 100, filter["maxResults"])

	resp, body = s.do(http.MethodGet, "/api/v1/fleet/scim/ResourceTypes", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.EqualValues(t, 2, body["totalResults"])

	resp, body = s.do(http.MethodGet, "/api/v1/fleet/scim/Schemas", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.GreaterOrEqual(t, int(body["totalResults"].(float64)), 2)

	// Details endpoint is mounted separately; not part of the prefix handler.
	resp = s.doRaw(http.MethodGet, "/api/v1/fleet/scim/details", s.adminToken, nil)
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}

func TestSCIMUsersCRUDAndFilters(t *testing.T) {
	s := newTestSCIM(t)
	extKey := enterpriseUserSchemaID

	body := userBody("alice@example.com", "Alice", "Smith", map[string]any{
		"externalId": "ext-1",
		"emails": []map[string]any{
			{"value": "alice@example.com", "type": "work", "primary": true},
			{"value": "alice.alt@example.com", "type": "home"},
		},
		"active": true,
		extKey: map[string]any{
			"department": "Engineering",
		},
	})
	resp, created := s.do(http.MethodPost, "/api/v1/fleet/scim/Users", body)
	require.Equal(t, http.StatusCreated, resp.StatusCode, "%v", created)
	assert.Equal(t, "1", created["id"])
	assert.Equal(t, "alice@example.com", created["userName"])
	assert.Equal(t, "ext-1", created["externalId"])
	name := created["name"].(map[string]any)
	assert.Equal(t, "Alice", name["givenName"])
	assert.Equal(t, "Smith", name["familyName"])
	assert.Equal(t, true, created["active"])
	assert.Equal(t, []any{}, created["groups"])
	ext := created[extKey].(map[string]any)
	assert.Equal(t, "Engineering", ext["department"])
	// Confirm stored model.
	require.Len(t, s.users, 1)
	assert.Equal(t, "Engineering", *s.users[1].Department)
	require.Len(t, s.users[1].Emails, 2)

	// Required fields.
	resp, _ = s.do(http.MethodPost, "/api/v1/fleet/scim/Users", map[string]any{
		"schemas":  []string{"urn:ietf:params:scim:schemas:core:2.0:User"},
		"userName": "missing-name@example.com",
	})
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	resp, _ = s.do(http.MethodPost, "/api/v1/fleet/scim/Users", userBody("alice@example.com", "Dup", "User", nil))
	assert.Equal(t, http.StatusConflict, resp.StatusCode)

	// Empty email value accepted (Okta clearing a mapped email attribute).
	resp, createdEmptyEmail := s.do(http.MethodPost, "/api/v1/fleet/scim/Users", userBody("bob@example.com", "Bob", "Jones", map[string]any{
		"emails": []map[string]any{{"value": "", "type": "work", "primary": true}},
	}))
	require.Equal(t, http.StatusCreated, resp.StatusCode, "%v", createdEmptyEmail)
	emails := createdEmptyEmail["emails"].([]any)
	require.Len(t, emails, 1)
	assert.Equal(t, "", emails[0].(map[string]any)["value"])

	// List + pagination.
	resp, listed := s.do(http.MethodGet, "/api/v1/fleet/scim/Users?startIndex=1&count=1", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.EqualValues(t, 2, listed["totalResults"])
	assert.EqualValues(t, 1, listed["itemsPerPage"])
	assert.EqualValues(t, 1, listed["startIndex"])
	assert.Len(t, listed["Resources"], 1)

	// count=0 returns no resources.
	resp, listed = s.do(http.MethodGet, "/api/v1/fleet/scim/Users?count=0", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.EqualValues(t, 2, listed["totalResults"])
	assert.Nil(t, listed["Resources"])

	// userName filter.
	resp, listed = s.do(http.MethodGet, "/api/v1/fleet/scim/Users?filter="+url.QueryEscape(`userName eq "alice@example.com"`), nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.EqualValues(t, 1, listed["totalResults"])
	assert.Equal(t, "alice@example.com", listed["Resources"].([]any)[0].(map[string]any)["userName"])

	// Entra email value-path filter syntax.
	resp, listed = s.do(http.MethodGet, "/api/v1/fleet/scim/Users?filter="+url.QueryEscape(`emails[type eq "work"].value eq "alice@example.com"`), nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", listed)
	assert.EqualValues(t, 1, listed["totalResults"])

	// Unsupported filter rejected.
	resp, _ = s.do(http.MethodGet, "/api/v1/fleet/scim/Users?filter="+url.QueryEscape(`userName co "alice"`), nil)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)

	// Get one.
	resp, got := s.do(http.MethodGet, "/api/v1/fleet/scim/Users/1", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "alice@example.com", got["userName"])

	// Replace (PUT) clears omitted attributes.
	resp, replaced := s.do(http.MethodPut, "/api/v1/fleet/scim/Users/1", userBody("alice.new@example.com", "Alice", "New", nil))
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", replaced)
	assert.Equal(t, "alice.new@example.com", replaced["userName"])
	_, hasExt := replaced[extKey]
	assert.False(t, hasExt)
	stored := s.users[1]
	assert.Nil(t, stored.Department)
	assert.Empty(t, stored.Emails)

	// PATCH supported attributes: individual paths, path-less active, and
	// the enterprise extension department path.
	patchBody := map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []map[string]any{
			{"op": "replace", "path": "name.givenName", "value": "Alicia"},
			{"op": "add", "path": "emails", "value": []map[string]any{{"value": "alice@work.com", "type": "work", "primary": true}}},
			{"op": "replace", "path": extKey + ":department", "value": "Security"},
			{"op": "replace", "path": extKey + ":employeeNumber", "value": "12345"},
			{"op": "replace", "path": extKey + ":manager", "value": map[string]any{"value": "1"}},
			{"op": "replace", "value": map[string]any{"active": false}},
			{"op": "replace", "path": `emails[type eq "work"].value`, "value": "alicia@work.com"},
		},
	}
	resp, patched := s.do(http.MethodPatch, "/api/v1/fleet/scim/Users/1", patchBody)
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", patched)
	assert.Equal(t, "Alicia", patched["name"].(map[string]any)["givenName"])
	assert.Equal(t, false, patched["active"])
	assert.Equal(t, "Security", patched[extKey].(map[string]any)["department"])
	assert.Equal(t, "alicia@work.com", patched["emails"].([]any)[0].(map[string]any)["value"])

	// DELETE returns 204 and 404 for unknown.
	resp, _ = s.do(http.MethodDelete, "/api/v1/fleet/scim/Users/1", nil)
	assert.Equal(t, http.StatusNoContent, resp.StatusCode)
	resp, _ = s.do(http.MethodGet, "/api/v1/fleet/scim/Users/1", nil)
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	resp, _ = s.do(http.MethodDelete, "/api/v1/fleet/scim/Users/999", nil)
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}

func TestSCIMUserValidationAndDeprovisioning(t *testing.T) {
	s := newTestSCIM(t)
	role := fleet.RoleObserver
	fleetAdmin := &fleet.User{ID: 10, Name: "End User", Email: "enduser@example.com", GlobalRole: &role}
	s.fleetUsers[fleetAdmin.ID] = fleetAdmin

	// Create a SCIM user matching an existing Fleet user; the durable link is
	// recorded on create.
	resp, created := s.do(http.MethodPost, "/api/v1/fleet/scim/Users", userBody("enduser@example.com", "End", "User", map[string]any{
		"emails": []map[string]any{{"value": "enduser@example.com", "primary": true}},
		"active": true,
	}))
	require.Equal(t, http.StatusCreated, resp.StatusCode, "%v", created)
	id := created["id"].(string)
	require.NotNil(t, s.users[1].FleetUserID)
	assert.Equal(t, fleetAdmin.ID, *s.users[1].FleetUserID)

	// Validation errors from the datastore are surfaced as 400.
	origReplace := s.ds.ReplaceScimUserFunc
	s.ds.ReplaceScimUserFunc = func(context.Context, *fleet.ScimUser) ([]fleet.ActivityTypeResentCertificate, error) {
		return nil, &fleet.SCIMValidationError{Field: "user_name", Message: "exceeds maximum length of 255 characters"}
	}
	resp, _ = s.do(http.MethodPut, "/api/v1/fleet/scim/Users/"+id, userBody("enduser@example.com", "End", "User", nil))
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)

	// Restore replace behavior and deactivate through PATCH: matching Fleet
	// user is deleted and an automated deleted_user activity is recorded.
	s.ds.ReplaceScimUserFunc = func(_ context.Context, user *fleet.ScimUser) ([]fleet.ActivityTypeResentCertificate, error) {
		cp := cloneScimUser(user)
		cp.FleetUserID = s.users[user.ID].FleetUserID
		s.users[user.ID] = cp
		return nil, nil
	}
	resp, _ = s.do(http.MethodPatch, "/api/v1/fleet/scim/Users/"+id, map[string]any{
		"schemas":    []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []map[string]any{{"op": "replace", "path": "active", "value": false}},
	})
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Contains(t, s.deletedFleet, fleetAdmin.ID)
	require.NotEmpty(t, s.activities)
	deleted, ok := s.activities[len(s.activities)-1].(fleet.ActivityTypeDeletedUser)
	require.True(t, ok)
	assert.Equal(t, fleetAdmin.ID, deleted.UserID)
	assert.True(t, deleted.FromScimUserDeletion)

	// A user with no email identifiers records scim_user_deprovision_skipped
	// when deactivated or deleted.
	s.ds.ReplaceScimUserFunc = origReplace
	resp, created2 := s.do(http.MethodPost, "/api/v1/fleet/scim/Users", userBody("no-email-user", "No", "Email", map[string]any{"active": true}))
	require.Equal(t, http.StatusCreated, resp.StatusCode, "%v", created2)
	id2 := created2["id"].(string)
	resp, _ = s.do(http.MethodPatch, "/api/v1/fleet/scim/Users/"+id2, map[string]any{
		"schemas":    []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []map[string]any{{"op": "replace", "path": "active", "value": false}},
	})
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var skipped *fleet.ActivityTypeScimUserDeprovisionSkipped
	for _, a := range s.activities {
		if sk, ok := a.(fleet.ActivityTypeScimUserDeprovisionSkipped); ok {
			skipped = &sk
		}
	}
	require.NotNil(t, skipped)
	assert.Equal(t, "no-email-user", skipped.ScimUserName)

	// Deletion deprovisions a linked Fleet user too.
	role2 := fleet.RoleObserver
	observer := &fleet.User{ID: 11, Name: "Other User", Email: "other@example.com", GlobalRole: &role2}
	s.fleetUsers[observer.ID] = observer
	s.users[7] = &fleet.ScimUser{ID: 7, UserName: "other@example.com", FleetUserID: &observer.ID}
	s.ds.ScimUserByIDFunc = func(_ context.Context, id uint) (*fleet.ScimUser, error) {
		u, ok := s.users[id]
		if !ok {
			return nil, testNotFoundError{msg: "not found"}
		}
		return cloneScimUser(u), nil
	}
	resp, _ = s.do(http.MethodDelete, "/api/v1/fleet/scim/Users/7", nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode)
	assert.Contains(t, s.deletedFleet, observer.ID)
}

func TestSCIMLinksFromPreMutationIdentifiers(t *testing.T) {
	s := newTestSCIM(t)
	role := fleet.RoleObserver
	existingFleetUser := &fleet.User{ID: 20, Name: "Old Name", Email: "old@example.com", GlobalRole: &role}

	// Create the SCIM user before the matching Fleet account exists.
	resp, created := s.do(http.MethodPost, "/api/v1/fleet/scim/Users", userBody("old@example.com", "Old", "Name", map[string]any{
		"emails": []map[string]any{{"value": "old@example.com", "primary": true}},
		"active": true,
	}))
	require.Equal(t, http.StatusCreated, resp.StatusCode, "%v", created)
	id := created["id"].(string)
	require.Nil(t, s.users[1].FleetUserID)

	// The Fleet account appears later.
	s.fleetUsers[existingFleetUser.ID] = existingFleetUser

	// Changing identifiers links using the pre-mutation (persisted) identifiers.
	resp, replaced := s.do(http.MethodPut, "/api/v1/fleet/scim/Users/"+id, userBody("new@example.com", "New", "Name", map[string]any{
		"emails": []map[string]any{{"value": "new@example.com", "primary": true}},
		"active": true,
	}))
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", replaced)
	require.NotNil(t, s.users[1].FleetUserID)
	assert.Equal(t, existingFleetUser.ID, *s.users[1].FleetUserID)

	// Deactivation in the same request that changes identifiers still
	// deprovisions the Fleet user resolved from the persisted SCIM record.
	role2 := fleet.RoleObserver
	fleetUser2 := &fleet.User{ID: 21, Name: "Before", Email: "before@example.com", GlobalRole: &role2}
	s.fleetUsers[fleetUser2.ID] = fleetUser2
	resp, created2 := s.do(http.MethodPost, "/api/v1/fleet/scim/Users", userBody("before@example.com", "Before", "User", map[string]any{
		"emails": []map[string]any{{"value": "before@example.com", "primary": true}},
		"active": true,
	}))
	require.Equal(t, http.StatusCreated, resp.StatusCode, "%v", created2)
	id2 := created2["id"].(string)
	// Remove the link established on create to exercise the email fallback
	// from the persisted record.
	s.users[2].FleetUserID = nil
	s.ds.ReplaceScimUserFunc = func(_ context.Context, user *fleet.ScimUser) ([]fleet.ActivityTypeResentCertificate, error) {
		cp := cloneScimUser(user)
		s.users[user.ID] = cp
		return nil, nil
	}
	resp, _ = s.do(http.MethodPatch, "/api/v1/fleet/scim/Users/"+id2, map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []map[string]any{
			{"op": "replace", "path": "userName", "value": "after@example.com"},
			{"op": "replace", "path": `emails[type eq "work"].value`, "value": "after@example.com"},
			{"op": "replace", "path": "active", "value": false},
		},
	})
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Contains(t, s.deletedFleet, fleetUser2.ID)
}

func TestSCIMGroupsCRUDAndPatch(t *testing.T) {
	s := newTestSCIM(t)
	// Seed two users.
	for i, name := range []string{"u1@example.com", "u2@example.com"} {
		resp, created := s.do(http.MethodPost, "/api/v1/fleet/scim/Users", userBody(name, "User", fmt.Sprintf("Number%d", i+1), nil))
		require.Equal(t, http.StatusCreated, resp.StatusCode, "%v", created)
	}
	// Seed a child group for nested membership.
	resp, child := s.do(http.MethodPost, "/api/v1/fleet/scim/Groups", map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"displayName": "Child",
		"members":     []map[string]any{{"value": "1"}},
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, "%v", child)
	assert.Equal(t, "group-1", child["id"])

	// Create a group with a user, nested group, and unknown member.
	resp, created := s.do(http.MethodPost, "/api/v1/fleet/scim/Groups", map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"externalId":  "ext-group",
		"displayName": "Engineering",
		"members": []map[string]any{
			{"value": "2"},
			{"value": "group-1", "type": "Group"},
			{"value": "999"},
		},
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, "%v", created)
	assert.Equal(t, "group-2", created["id"])
	assert.Equal(t, "ext-group", created["externalId"])
	members := created["members"].([]any)
	require.Len(t, members, 2)
	require.Equal(t, uint(2), s.groups[2].ScimUsers[0])
	require.Equal(t, uint(1), s.groups[2].ChildGroups[0])

	// All unknown members -> 400.
	resp, _ = s.do(http.MethodPost, "/api/v1/fleet/scim/Groups", map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"displayName": "Bad",
		"members":     []map[string]any{{"value": "999"}},
	})
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)

	// Duplicate display name -> 409.
	resp, _ = s.do(http.MethodPost, "/api/v1/fleet/scim/Groups", map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"displayName": "engineering",
	})
	assert.Equal(t, http.StatusConflict, resp.StatusCode)

	// Get + excludedAttributes=members.
	resp, got := s.do(http.MethodGet, "/api/v1/fleet/scim/Groups/group-2", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "Engineering", got["displayName"])
	require.Len(t, got["members"], 2)
	resp, got = s.do(http.MethodGet, "/api/v1/fleet/scim/Groups/group-2?excludedAttributes=members", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_, hasMembers := got["members"]
	assert.False(t, hasMembers)

	// List with filter and excludedAttributes.
	resp, listed := s.do(http.MethodGet, "/api/v1/fleet/scim/Groups?filter="+url.QueryEscape(`displayName eq "Engineering"`)+"&excludedAttributes=members", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.EqualValues(t, 1, listed["totalResults"])
	_, hasMembers = listed["Resources"].([]any)[0].(map[string]any)["members"]
	assert.False(t, hasMembers)
	resp, _ = s.do(http.MethodGet, "/api/v1/fleet/scim/Groups?filter="+url.QueryEscape(`displayName co "Eng"`), nil)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)

	// PATCH: rename, add existing user, remove existing user, add unknown +
	// remove allowed together.
	resp, patched := s.do(http.MethodPatch, "/api/v1/fleet/scim/Groups/group-2", map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []map[string]any{
			{"op": "replace", "path": "displayName", "value": "Platform"},
			{"op": "add", "path": "members", "value": []map[string]any{{"value": "1"}, {"value": "999"}}},
			{"op": "remove", "path": `members[value eq "2"]`},
			{"op": "remove", "path": "members", "value": []map[string]any{{"value": "group-1"}}},
		},
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", patched)
	assert.Equal(t, "Platform", patched["displayName"])
	require.Equal(t, []uint{1}, s.groups[2].ScimUsers)
	assert.Empty(t, s.groups[2].ChildGroups)

	// PATCH with only unknown added members and no member removal -> 400.
	resp, _ = s.do(http.MethodPatch, "/api/v1/fleet/scim/Groups/group-2", map[string]any{
		"schemas":    []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []map[string]any{{"op": "add", "path": "members", "value": []map[string]any{{"value": "999"}}}},
	})
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)

	// PATCH unknown add together with a member remove succeeds.
	resp, _ = s.do(http.MethodPatch, "/api/v1/fleet/scim/Groups/group-2", map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []map[string]any{
			{"op": "add", "path": "members", "value": []map[string]any{{"value": "999"}}},
			{"op": "remove", "path": `members[value eq "1"]`},
		},
	})
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Empty(t, s.groups[2].ScimUsers)

	// PUT replaces all attributes (members omitted clears membership).
	resp, replaced := s.do(http.MethodPut, "/api/v1/fleet/scim/Groups/group-2", map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"displayName": "Replaced",
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", replaced)
	assert.Empty(t, replaced["members"])
	assert.Empty(t, s.groups[2].ScimUsers)
	assert.Nil(t, s.groups[2].ExternalID)

	// Delete by display name fallback and 404 afterwards.
	resp, _ = s.do(http.MethodDelete, "/api/v1/fleet/scim/Groups/Replaced", nil)
	assert.Equal(t, http.StatusNoContent, resp.StatusCode)
	resp, _ = s.do(http.MethodGet, "/api/v1/fleet/scim/Groups/group-2", nil)
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}

func TestSCIMGoogleWorkspaceTakesPrecedence(t *testing.T) {
	s := newTestSCIM(t)
	s.appConfig = &fleet.AppConfig{}
	s.appConfig.Integrations.GoogleWorkspace = []*fleet.GoogleWorkspaceIntegration{{
		Domain:                "example.com",
		ImpersonatedUserEmail: "admin@example.com",
		ApiKey: fleet.GoogleCalendarApiKey{Values: map[string]string{
			fleet.GoogleCalendarEmail:      "svc@example.com",
			fleet.GoogleCalendarPrivateKey: "key",
		}},
	}}
	before := s.lastReqUpdates
	resp, _ := s.do(http.MethodGet, "/api/v1/fleet/scim/Users", nil)
	assert.Equal(t, http.StatusConflict, resp.StatusCode)
	assert.Equal(t, before, s.lastReqUpdates)
}

func TestSCIMUserFilterHelpers(t *testing.T) {
	// A few direct assertions on PATCH/filter helpers that are easiest to pin
	// without HTTP.
	user := &fleet.ScimUser{UserName: "u", Emails: []fleet.ScimUserEmail{{Email: "a@example.com", Type: ptr.String("work"), Primary: ptr.Bool(true)}}}
	p, err := scimfilter.ParsePath([]byte(`emails[type eq "work"].value`))
	require.NoError(t, err)
	require.NoError(t, applyUserEmailsPatch(user, "replace", &p, "b@example.com"))
	require.Len(t, user.Emails, 1)
	assert.Equal(t, "b@example.com", user.Emails[0].Email)

	require.NoError(t, applyUserEmailsPatch(user, "remove", &p, nil))
	require.Len(t, user.Emails, 1)
	assert.Equal(t, "", user.Emails[0].Email)
}
