package service

// Cross-cutting tests for the core (no-license) suite that fit no single topic.
//
// Belongs here: the status, ping and version endpoints; license gating of
// premium-only endpoints on an unlicensed deployment; responses when MDM is not
// configured; API versioning; the translator; debug endpoints; and cross-origin
// request handling.
//
// This is the bucket of last resort. If a test has a real home in one of the other
// integration_core_* files, put it there instead.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"

	"github.com/Heretek-AI/noosphere/pkg/fleethttp"
	"github.com/Heretek-AI/noosphere/server/datastore/mysql"
	"github.com/Heretek-AI/noosphere/server/fleet"
	microsoft_mdm "github.com/Heretek-AI/noosphere/server/mdm/microsoft"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/guregu/null.v3"
)

// TestMDMAnyMiddlewareAccess performs an end-to-end check through the HTTP
// handler to confirm the new middleware respects each platform toggle.
func (s *integrationTestSuite) TestMDMAnyMiddlewareAccess() {
	t := s.T()
	ctx := context.Background()
	appCfg, err := s.ds.AppConfig(ctx)
	require.NoError(t, err)

	ensureAppleMDMAssets := func() {
		assets := []fleet.MDMConfigAsset{
			{Name: fleet.MDMAssetCACert, Value: []byte("test-ca-cert")},
			{Name: fleet.MDMAssetCAKey, Value: []byte("test-ca-key")},
			{Name: fleet.MDMAssetAPNSCert, Value: []byte("test-apns-cert")},
			{Name: fleet.MDMAssetAPNSKey, Value: []byte("test-apns-key")},
		}
		if err := s.ds.InsertMDMConfigAssets(ctx, assets, nil); err != nil && !mysql.IsDuplicate(err) {
			require.NoError(t, err)
		}
	}
	ensureAppleMDMAssets()

	origMDM := appCfg.MDM
	defer func(orig fleet.MDM) {
		appCfg.MDM = orig
		require.NoError(t, s.ds.SaveAppConfig(ctx, appCfg))
		require.NoError(t, s.ds.SetAndroidEnabledAndConfigured(ctx, orig.AndroidEnabledAndConfigured))
	}(origMDM)

	const endpoint = "/api/latest/fleet/configuration_profiles"

	requestProfiles := func() *http.Response {
		req, err := http.NewRequest("GET", s.server.URL+endpoint, nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+s.token)

		resp, err := fleethttp.NewClient().Do(req)
		require.NoError(t, err)
		return resp
	}

	setConfig := func(apple, windows, android bool) {
		appCfg.MDM.EnabledAndConfigured = apple
		appCfg.MDM.WindowsEnabledAndConfigured = windows
		require.NoError(t, s.ds.SaveAppConfig(ctx, appCfg))

		require.NoError(t, s.ds.SetAndroidEnabledAndConfigured(ctx, android))

		appCfg, err = s.ds.AppConfig(ctx)
		require.NoError(t, err)
	}

	setConfig(false, false, false)
	res := s.Do("GET", endpoint, nil, http.StatusBadRequest)
	errMsg := extractServerErrorText(res.Body)
	require.Contains(t, errMsg, fleet.ErrMDMNotConfigured.Error())
	require.NoError(t, res.Body.Close())

	assertNotMDMNotConfigured := func() {
		resp := requestProfiles()
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		require.NotEqual(t, http.StatusBadRequest, resp.StatusCode)
		require.NotContains(t, string(body), fleet.ErrMDMNotConfigured.Error())
	}

	setConfig(true, false, false)
	assertNotMDMNotConfigured()

	setConfig(false, true, false)
	assertNotMDMNotConfigured()

	setConfig(false, false, true)
	assertNotMDMNotConfigured()
}

func (s *integrationTestSuite) TestTranslator() {
	t := s.T()

	payload := translatorResponse{}
	params := translatorRequest{List: []fleet.TranslatePayload{
		{
			Type:    fleet.TranslatorTypeUserEmail,
			Payload: fleet.StringIdentifierToIDPayload{Identifier: "admin1@example.com"},
		},
	}}
	s.DoJSON("POST", "/api/latest/fleet/translate", &params, http.StatusOK, &payload)
	require.Len(t, payload.List, 1)

	assert.Equal(t, s.users[payload.List[0].Payload.Identifier].ID, payload.List[0].Payload.ID)

	tm, err := s.ds.NewTeam(t.Context(), &fleet.Team{Name: t.Name()})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.ds.DeleteTeam(context.Background(), tm.ID)) })
	payload = translatorResponse{}
	params = translatorRequest{List: []fleet.TranslatePayload{{Type: fleet.TranslatorTypeFleet, Payload: fleet.StringIdentifierToIDPayload{Identifier: tm.Name}}}}
	s.DoJSON("POST", "/api/latest/fleet/translate", &params, http.StatusOK, &payload)
	require.Len(t, payload.List, 1)
	assert.Equal(t, fleet.TranslatorTypeFleet, payload.List[0].Type)
	assert.Equal(t, tm.ID, payload.List[0].Payload.ID)

	// empty body
	s.DoJSON("POST", "/api/latest/fleet/translate", &translatorRequest{}, http.StatusBadRequest, &payload)

	s.DoJSON("POST", "/api/latest/fleet/translate", &translatorRequest{List: []fleet.TranslatePayload{{Type: "notavalidtype", Payload: fleet.StringIdentifierToIDPayload{}}}}, http.StatusBadRequest, &payload)
}

func (s *integrationTestSuite) TestCrossOriginJSONSecurity() {
	t := s.T()

	// valid request with no Origin or Referer headers
	createInviteReq := createInviteRequest{InvitePayload: fleet.InvitePayload{
		Email:      new("some email"),
		Name:       new("some name"),
		GlobalRole: null.StringFrom(fleet.RoleAdmin),
	}}
	createInviteResp := createInviteResponse{}
	s.DoJSON("POST", "/api/latest/fleet/invites", createInviteReq, http.StatusOK, &createInviteResp)
	require.NotNil(t, createInviteResp.Invite)
	require.NotZero(t, createInviteResp.Invite.ID)

	createInviteReq.Email = new("other@email.com")
	createInviteReq.Name = new("other name")
	req, err := json.Marshal(createInviteReq)
	require.NoError(t, err)

	// cross origin request with Origin header and no Content-Type
	resp := s.DoRawWithHeaders("POST", "/api/latest/fleet/invites", req, http.StatusUnsupportedMediaType, map[string]string{
		"Authorization": fmt.Sprintf("Bearer %s", s.withServer.token),
		"Origin":        "example.com",
	})
	resp.Body.Close()

	// cross origin request with Referer header and no Content-Type
	resp = s.DoRawWithHeaders("POST", "/api/latest/fleet/invites", req, http.StatusUnsupportedMediaType, map[string]string{
		"Authorization": fmt.Sprintf("Bearer %s", s.withServer.token),
		"Referer":       "example.com",
	})
	resp.Body.Close()

	// cross origin request with valid Content-Type
	resp = s.DoRawWithHeaders("POST", "/api/latest/fleet/invites", req, http.StatusOK, map[string]string{
		"Authorization": fmt.Sprintf("Bearer %s", s.withServer.token),
		"Origin":        "example.com",
		"Referer":       "example.com",
		"Content-Type":  "application/json",
	})
	resp.Body.Close()
}

func (s *integrationTestSuite) TestPremiumEndpointsWithoutLicense() {
	t := s.T()
	ctx := t.Context()

	// Create, list, get, modify, and configure a fleet without a premium license.
	var tmResp teamResponse
	s.DoJSON("POST", "/api/latest/fleet/fleets", &createTeamRequest{TeamPayload: fleet.TeamPayload{Name: new("misc-team-" + t.Name())}}, http.StatusOK, &tmResp)
	require.NotNil(t, tmResp.Team)
	teamID := tmResp.Team.ID
	require.NotZero(t, teamID)
	assert.Equal(t, "misc-team-"+t.Name(), tmResp.Team.Name)

	var listResp listTeamsResponse
	s.DoJSON("GET", "/api/latest/fleet/fleets", nil, http.StatusOK, &listResp)
	found := false
	for _, tm := range listResp.Teams {
		if tm.ID == teamID {
			found = true
			break
		}
	}
	assert.True(t, found, "created fleet should be listed")

	var getResp getTeamResponse
	s.DoJSON("GET", fmt.Sprintf("/api/latest/fleet/fleets/%d", teamID), nil, http.StatusOK, &getResp)
	require.NotNil(t, getResp.Team)
	assert.Equal(t, teamID, getResp.Team.ID)

	renamed := "misc-team-renamed-" + t.Name()
	s.DoJSON("PATCH", fmt.Sprintf("/api/latest/fleet/fleets/%d", teamID), fleet.TeamPayload{Name: &renamed}, http.StatusOK, &tmResp)
	require.NotNil(t, tmResp.Team)
	assert.Equal(t, renamed, tmResp.Team.Name)

	// Applying team specs creates and returns the fleet id.
	specName := "misc-spec-team-" + t.Name()
	var specResp applyTeamSpecsResponse
	s.DoJSON("POST", "/api/latest/fleet/spec/fleets", applyTeamSpecsRequest{
		Specs: []*fleet.TeamSpec{{Name: specName}},
	}, http.StatusOK, &specResp)
	specID, ok := specResp.TeamIDsByName[specName]
	require.True(t, ok, "applied spec should be in fleet_ids_by_name")
	require.NotZero(t, specID)

	// Modifying agent options is available without a premium license.
	s.DoJSON("POST", fmt.Sprintf("/api/latest/fleet/fleets/%d/agent_options", teamID), json.RawMessage(`{}`), http.StatusOK, &tmResp)
	require.NotNil(t, tmResp.Team)

	// Team users can be listed, added/updated, and removed.
	member := &fleet.User{
		Name:       "Misc Team Member",
		Email:      "misc-team-member@example.com",
		GlobalRole: new(fleet.RoleObserver),
	}
	member, err := s.ds.NewUser(ctx, member)
	require.NoError(t, err)

	var usersResp listUsersResponse
	s.DoJSON("GET", fmt.Sprintf("/api/latest/fleet/fleets/%d/users", teamID), nil, http.StatusOK, &usersResp)
	assert.Empty(t, usersResp.Users)

	s.DoJSON("PATCH", fmt.Sprintf("/api/latest/fleet/fleets/%d/users", teamID),
		modifyTeamUsersRequest{Users: []fleet.TeamUser{{ID: member.ID, Role: fleet.RoleObserver}}},
		http.StatusOK, &tmResp)
	require.NotNil(t, tmResp.Team)
	require.Len(t, tmResp.Team.Users, 1)
	assert.Equal(t, member.ID, tmResp.Team.Users[0].ID)

	s.DoJSON("PATCH", fmt.Sprintf("/api/latest/fleet/fleets/%d/users", teamID),
		modifyTeamUsersRequest{Users: []fleet.TeamUser{{ID: member.ID, Role: fleet.RoleMaintainer}}},
		http.StatusOK, &tmResp)
	usersResp = listUsersResponse{}
	s.DoJSON("GET", fmt.Sprintf("/api/latest/fleet/fleets/%d/users", teamID), nil, http.StatusOK, &usersResp)
	require.Len(t, usersResp.Users, 1)
	require.Len(t, usersResp.Users[0].Teams, 1)
	assert.Equal(t, fleet.RoleMaintainer, usersResp.Users[0].Teams[0].Role)

	s.DoJSON("DELETE", fmt.Sprintf("/api/latest/fleet/fleets/%d/users", teamID),
		modifyTeamUsersRequest{Users: []fleet.TeamUser{{ID: member.ID}}},
		http.StatusOK, &tmResp)
	usersResp = listUsersResponse{}
	s.DoJSON("GET", fmt.Sprintf("/api/latest/fleet/fleets/%d/users", teamID), nil, http.StatusOK, &usersResp)
	assert.Empty(t, usersResp.Users)

	// Team enroll secrets can be read and replaced.
	var secResp teamEnrollSecretsResponse
	s.DoJSON("GET", fmt.Sprintf("/api/latest/fleet/fleets/%d/secrets", teamID), nil, http.StatusOK, &secResp)
	require.NotEmpty(t, secResp.Secrets)
	s.DoJSON("PATCH", fmt.Sprintf("/api/latest/fleet/fleets/%d/secrets", teamID),
		modifyTeamEnrollSecretsRequest{Secrets: []fleet.EnrollSecret{{Secret: "DEF"}}}, http.StatusOK, &secResp)
	require.Len(t, secResp.Secrets, 1)
	assert.Equal(t, "DEF", secResp.Secrets[0].Secret)

	// Batch-apply an empty set of MDM profiles succeeds, a non-empty set requires MDM configured.
	s.Do("POST", "/api/latest/fleet/mdm/profiles/batch", appleProfilesBatchRequest(nil), http.StatusNoContent)
	res := s.Do("POST", "/api/latest/fleet/mdm/profiles/batch",
		appleProfilesBatchRequest([][]byte{mobileconfigForTest("N1", "I1")}), http.StatusUnprocessableEntity)
	errMsg := extractServerErrorText(res.Body)
	require.Contains(t, errMsg, fleet.AppleMDMNotConfiguredMessage)

	// Disk encryption and host name template endpoints are available without a premium license.
	s.Do("POST", "/api/latest/fleet/disk_encryption", fleet.MDMAppleSettingsPayload{}, http.StatusNoContent)
	s.Do("POST", "/api/latest/fleet/host_name_template", updateHostNameTemplateRequest{}, http.StatusNoContent)

	// Turn on MDM for the remaining endpoint checks.
	appCfg, err := s.ds.AppConfig(ctx)
	require.NoError(t, err)
	origMDM := appCfg.MDM
	appCfg.MDM.EnabledAndConfigured = true
	require.NoError(t, s.ds.SaveAppConfig(ctx, appCfg))
	defer func() {
		appCfg, err := s.ds.AppConfig(ctx)
		require.NoError(t, err)
		appCfg.MDM = origMDM
		require.NoError(t, s.ds.SaveAppConfig(ctx, appCfg))
	}()

	// The device migration endpoint is reachable and reports the migration is not configured.
	createHostAndDeviceToken(t, s.ds, "some-token")
	res = s.Do("POST", fmt.Sprintf("/api/v1/fleet/device/%s/migrate_mdm", "some-token"), nil, http.StatusBadRequest)
	assert.Contains(t, extractServerErrorText(res.Body), "macOS MDM migration is not configured.")

	// Apple DDM declarations with Fleet variables upload and apply without a premium license.
	ddmWithFleetVar := []byte(`{
		"Type": "com.apple.configuration.management.test",
		"Identifier": "com.example.fleetvar-test",
		"Payload": {"Value": "$FLEET_VAR_HOST_HARDWARE_SERIAL"}
	}`)
	body, headers := generateNewProfileMultipartRequest(t, "fleetvar-test.json", ddmWithFleetVar, s.token, nil)
	res = s.DoRawWithHeaders("POST", "/api/latest/fleet/configuration_profiles", body.Bytes(), http.StatusOK, headers)
	var uploadResp struct {
		ProfileUUID string `json:"profile_uuid"`
	}
	require.NoError(t, json.NewDecoder(res.Body).Decode(&uploadResp))
	require.NotEmpty(t, uploadResp.ProfileUUID)
	require.NoError(t, res.Body.Close())

	batchDDM := []byte(`{
		"Type": "com.apple.configuration.management.test",
		"Identifier": "com.example.fleetvar-batch-test",
		"Payload": {"Value": "$FLEET_VAR_HOST_HARDWARE_SERIAL"}
	}`)
	s.Do("POST", "/api/latest/fleet/mdm/profiles/batch", batchSetMDMProfilesRequest{Profiles: []fleet.MDMProfileBatchPayload{
		{Name: "N-batch-fleetvar", Contents: batchDDM},
	}}, http.StatusNoContent)
	t.Cleanup(func() {
		_ = s.ds.DeleteMDMAppleDeclaration(context.Background(), uploadResp.ProfileUUID)
		_ = s.ds.DeleteMDMAppleDeclarationByName(context.Background(), nil, "N-batch-fleetvar")
	})

	// Software title and version filters are available without a premium license.
	var titlesResp listSoftwareTitlesResponse
	s.DoJSON("GET", "/api/latest/fleet/software/titles", listSoftwareTitlesRequest{}, http.StatusOK, &titlesResp)
	titlesResp = listSoftwareTitlesResponse{}
	s.DoJSON("GET", "/api/latest/fleet/software/titles", listSoftwareTitlesRequest{}, http.StatusOK, &titlesResp, "fleet_id", fmt.Sprint(teamID))
	for _, opts := range []fleet.SoftwareTitleListOptions{
		{VulnerableOnly: true, MinimumCVSS: 7.5},
		{VulnerableOnly: true, MaximumCVSS: 7.5},
		{VulnerableOnly: true, KnownExploit: true},
	} {
		var resp listSoftwareTitlesResponse
		s.DoJSON("GET", "/api/latest/fleet/software/titles", listSoftwareTitlesRequest{opts}, http.StatusOK, &resp)
	}
	for _, opts := range []fleet.SoftwareListOptions{
		{VulnerableOnly: true, MinimumCVSS: 7.5},
		{VulnerableOnly: true, MaximumCVSS: 7.5},
		{VulnerableOnly: true, KnownExploit: true},
	} {
		var resp listSoftwareVersionsResponse
		s.DoJSON("GET", "/api/latest/fleet/software/versions", listSoftwareRequest{opts}, http.StatusOK, &resp)
	}

	// Host management endpoints are reachable; nonexistent hosts return 404 and an unenrolled host returns validation errors.
	wipeHost := s.createHosts(t, "darwin")[0]
	s.Do("POST", "/api/v1/fleet/hosts/123/lock", nil, http.StatusNotFound)
	s.Do("POST", "/api/v1/fleet/hosts/123/unlock", nil, http.StatusNotFound)
	res = s.Do("POST", fmt.Sprintf("/api/v1/fleet/hosts/%d/wipe", wipeHost.ID), nil, http.StatusUnprocessableEntity)
	assert.Contains(t, extractServerErrorText(res.Body), "doesn't have MDM turned on")
	s.Do("POST", "/api/v1/fleet/hosts/123/reset", nil, http.StatusNotFound)

	// Setup experience updates are available without a premium license.
	s.Do("PATCH", "/api/v1/fleet/setup_experience", fleet.MDMAppleSetupPayload{EnableReleaseDeviceManually: new(true)}, http.StatusNoContent)

	s.Do("PATCH", "/api/v1/fleet/config", json.RawMessage(`{
		"mdm": { "setup_experience": { "apple_enable_release_device_manually": true } }
	}`), http.StatusOK).Body.Close()

	s.Do("PATCH", "/api/v1/fleet/config", json.RawMessage(`{
		"mdm": { "apple_require_hardware_attestation": true }
	}`), http.StatusOK).Body.Close()

	res = s.Do("PATCH", "/api/v1/fleet/config", json.RawMessage(`{
		"mdm": { "windows_mdm_migration_enabled": true }
	}`), http.StatusUnprocessableEntity)
	errName, errReason := extractServerErrorNameReason(res.Body)
	require.Equal(t, "mdm.windows_mdm_migration_enabled", errName)
	require.Contains(t, errReason, "Windows MDM is not enabled")

	// List API endpoints works without a premium license.
	var listAPIEndpointsResp listAPIEndpointsResponse
	s.DoJSON("GET", "/api/latest/fleet/rest_api", nil, http.StatusOK, &listAPIEndpointsResp)
	assert.NotEmpty(t, listAPIEndpointsResp.APIEndpoints)

	// App Store app mutation endpoints are reached and report their normal validation/not-found errors.
	res = s.Do("POST", "/api/latest/fleet/software/app_store_apps",
		&addAppStoreAppRequest{AppStoreID: "123", Platform: fleet.IOSPlatform, Name: "Test"}, http.StatusUnprocessableEntity)
	assert.Contains(t, extractServerErrorText(res.Body), "No VPP token is configured")
	s.Do("PATCH", "/api/latest/fleet/software/titles/123/app_store_app",
		&updateAppStoreAppRequest{VersionID: new(uint(1)), Name: new("Test")}, http.StatusNotFound)
	s.Do("DELETE", "/api/latest/fleet/software/titles/123/available_for_install", nil, http.StatusNotFound,
		"fleet_id", "0", "version_id", "1")

	for _, id := range []string{"1", "0"} {
		s.Do("PATCH", "/api/latest/fleet/software/titles/123/app_store_apps/"+id,
			&updateAppStoreAppRequest{Name: new("Test")}, http.StatusNotFound)
		s.Do("DELETE", "/api/latest/fleet/software/titles/123/app_store_apps/"+id, nil, http.StatusNotFound, "fleet_id", "0")
		s.Do("DELETE", "/api/latest/fleet/software/titles/123/packages/"+id, nil, http.StatusNotFound, "fleet_id", "0")
	}
	for _, path := range []string{
		"/api/latest/fleet/software/titles/123/packages/1",
		"/api/latest/fleet/software/titles/123/packages/0",
		"/api/latest/fleet/software/titles/123/package",
	} {
		body, headers := generateMultipartRequest(t, "", "", nil, s.token, map[string][]string{"fleet_id": {"0"}})
		s.DoRawWithHeaders("PATCH", path, body.Bytes(), http.StatusNotFound, headers)
	}

	s.Do("GET", "/api/latest/fleet/software/titles/123/packages/1", nil, http.StatusNotFound, "fleet_id", "0", "alt", "media")
	s.Do("POST", "/api/latest/fleet/software/titles/123/packages/1/token", nil, http.StatusNotFound, "fleet_id", "0", "alt", "media")

	// Patch deadline settings can be read and updated without a premium license.
	var deadlineResp patchDeadlineSettingsResponse
	s.DoJSON("GET", "/api/latest/fleet/software/patch_deadline_settings", nil, http.StatusOK, &deadlineResp, "fleet_id", "0")
	require.NotNil(t, deadlineResp.PatchDeadlineSettings)
	var patchDeadlineResp patchDeadlineSettingsResponse
	s.DoJSON("PATCH", "/api/latest/fleet/software/patch_deadline_settings",
		map[string]any{"fleet_id": 0, "days": []string{"monday"}, "time": "09:00"}, http.StatusOK, &patchDeadlineResp)
	require.NotNil(t, patchDeadlineResp.PatchDeadlineSettings)
	assert.Equal(t, []string{"monday"}, patchDeadlineResp.PatchDeadlineSettings.Days)
	assert.Equal(t, "09:00", patchDeadlineResp.PatchDeadlineSettings.Time)

	// Deleting a fleet is available without a premium license.
	var delResp deleteTeamResponse
	s.DoJSON("DELETE", fmt.Sprintf("/api/latest/fleet/fleets/%d", teamID), nil, http.StatusOK, &delResp)
	s.Do("GET", fmt.Sprintf("/api/latest/fleet/fleets/%d", teamID), nil, http.StatusNotFound)
}

func (s *integrationTestSuite) TestScriptsEndpointsWithoutLicense() {
	t := s.T()

	// This checks that the endpoints are reachable without a license; detailed script
	// behavior is covered by the enterprise integration tests.
	host := s.createHosts(t, "linux")[0]

	// run a script
	var runResp fleet.RunScriptResponse
	s.DoJSON("POST", "/api/latest/fleet/scripts/run", fleet.HostScriptRequestPayload{HostID: host.ID + 100000, ScriptContents: "echo foo"}, http.StatusNotFound, &runResp)

	// run a script sync
	s.DoJSON("POST", "/api/latest/fleet/scripts/run/sync", fleet.HostScriptRequestPayload{HostID: host.ID + 100000, ScriptContents: "echo foo"}, http.StatusNotFound, &runResp)

	// get script result
	var scriptResultResp fleet.GetScriptResultResponse
	s.DoJSON("GET", "/api/latest/fleet/scripts/results/test-id", nil, http.StatusNotFound, &scriptResultResp)

	// create a saved script
	body, headers := generateNewScriptMultipartRequest(t,
		"myscript.sh", []byte(`echo "hello"`), s.token, nil)
	s.DoRawWithHeaders("POST", "/api/latest/fleet/scripts", body.Bytes(), http.StatusOK, headers)

	// run a saved script by name without team id (host not found)
	res := s.Do("POST", "/api/latest/fleet/scripts/run/sync", fleet.RunScriptSyncRequest{ScriptName: "myscript.sh", HostID: host.ID + 100000}, http.StatusNotFound)
	errMsg := extractServerErrorText(res.Body)
	require.Contains(t, errMsg, "was not found in the datastore")

	// run a saved script by name with team id (script isn't available to that fleet)
	res = s.Do("POST", "/api/latest/fleet/scripts/run/sync", fleet.RunScriptSyncRequest{ScriptName: "myscript.sh", TeamID: 1}, http.StatusUnprocessableEntity)
	errMsg = extractServerErrorText(res.Body)
	require.Contains(t, errMsg, "Script 'myscript.sh'")

	// scripts containing Fleet variables are validated without a license error
	res = s.Do("POST", "/api/latest/fleet/scripts/run", fleet.HostScriptRequestPayload{HostID: host.ID, ScriptContents: "echo $FLEET_VAR_HOST_UUID"}, http.StatusUnprocessableEntity)
	errMsg = extractServerErrorText(res.Body)
	require.Contains(t, errMsg, "Scripts are disabled for this host")

	body, headers = generateNewScriptMultipartRequest(t,
		"varscript.sh", []byte("echo $FLEET_VAR_HOST_UUID"), s.token, nil)
	res = s.DoRawWithHeaders("POST", "/api/latest/fleet/scripts", body.Bytes(), http.StatusOK, headers)
	var createVarResp fleet.CreateScriptResponse
	require.NoError(t, json.NewDecoder(res.Body).Decode(&createVarResp))
	require.NoError(t, createVarResp.Error())
	assert.NotZero(t, createVarResp.ScriptID)

	var batchResp fleet.BatchSetScriptsResponse
	s.DoJSON("POST", "/api/v1/fleet/scripts/batch", fleet.BatchSetScriptsRequest{Scripts: []fleet.ScriptPayload{
		{Name: "vars.sh", ScriptContents: []byte("echo $FLEET_VAR_HOST_UUID")},
	}}, http.StatusOK, &batchResp)
	require.Len(t, batchResp.Scripts, 1)
	assert.Equal(t, "vars.sh", batchResp.Scripts[0].Name)

	// delete a saved script
	var delScriptResp fleet.DeleteScriptResponse
	s.DoJSON("DELETE", "/api/latest/fleet/scripts/123", nil, http.StatusNotFound, &delScriptResp)

	// list saved scripts
	var listScriptsResp fleet.ListScriptsResponse
	s.DoJSON("GET", "/api/latest/fleet/scripts", nil, http.StatusOK, &listScriptsResp, "per_page", "10")

	// get a saved script
	var getScriptResp fleet.GetScriptResponse
	s.DoJSON("GET", "/api/latest/fleet/scripts/123", nil, http.StatusNotFound, &getScriptResp)

	// get host script details
	var getHostScriptDetailsResp fleet.GetHostScriptDetailsResponse
	s.DoJSON("GET", "/api/latest/fleet/hosts/123/scripts", nil, http.StatusNotFound, &getHostScriptDetailsResp)

	// batch set scripts
	s.Do("POST", "/api/v1/fleet/scripts/batch", fleet.BatchSetScriptsRequest{Scripts: nil}, http.StatusOK)
}

func (s *integrationTestSuite) TestStatus() {
	var statusResp statusResponse
	s.DoJSON("GET", "/api/latest/fleet/status/result_store", nil, http.StatusOK, &statusResp)
	s.DoJSON("GET", "/api/latest/fleet/status/live_query", nil, http.StatusOK, &statusResp)
}

func (s *integrationTestSuite) TestPingEndpoints() {
	t := s.T()

	s.DoRaw("HEAD", "/api/fleet/orbit/ping", nil, http.StatusOK)
	// unauthenticated works too
	s.DoRawNoAuth("HEAD", "/api/fleet/orbit/ping", nil, http.StatusOK)

	s.DoRaw("HEAD", "/api/fleet/device/ping", nil, http.StatusOK)
	// unauthenticated works too
	s.DoRawNoAuth("HEAD", "/api/fleet/device/ping", nil, http.StatusOK)

	// device authenticated ping
	createHostAndDeviceToken(t, s.ds, "ping-token")
	s.DoRaw("HEAD", fmt.Sprintf("/api/v1/fleet/device/%s/ping", "ping-token"), nil, http.StatusOK)
	s.DoRawNoAuth("HEAD", fmt.Sprintf("/api/v1/fleet/device/%s/ping", "ping-token"), nil, http.StatusOK)
	s.DoRaw("HEAD", fmt.Sprintf("/api/v1/fleet/device/%s/ping", "bozo-token"), nil, http.StatusUnauthorized)
	s.DoRawNoAuth("HEAD", fmt.Sprintf("/api/v1/fleet/device/%s/ping", "bozo-token"), nil, http.StatusUnauthorized)
}

func (s *integrationTestSuite) TestInitiateDeviceSSOFreeTier() {
	t := s.T()

	createHostAndDeviceToken(t, s.ds, "device-sso-token")

	// Valid device token reaches the unlocked endpoint and reports SSO is not enabled.
	res := s.DoRawNoAuth("POST", "/api/latest/fleet/device/device-sso-token/sso", nil, http.StatusBadRequest)
	assert.Contains(t, extractServerErrorText(res.Body), "Fleet Desktop single sign-on is not enabled")

	// invalid device token behaves like every other device-authenticated route
	s.DoRawNoAuth("POST", "/api/latest/fleet/device/bozo-token/sso", nil, http.StatusUnauthorized)

	res = s.DoRawNoAuth("POST", "/api/latest/fleet/device/device-sso-token/sso/exchange", []byte(`{"code":"abc"}`), http.StatusBadRequest)
	assert.Contains(t, extractServerErrorText(res.Body), "invalid or expired device SSO code")
	s.DoRawNoAuth("POST", "/api/latest/fleet/device/bozo-token/sso/exchange", []byte(`{"code":"abc"}`), http.StatusUnauthorized)
}

func (s *integrationTestSuite) TestMDMNotConfiguredEndpoints() {
	t := s.T()

	// create a host with device token to test device authenticated routes
	tkn := "D3V1C370K3N"
	h := createHostAndDeviceToken(t, s.ds, tkn)
	orbitKey := setOrbitEnrollment(t, h, s.ds)
	h.OrbitNodeKey = &orbitKey

	// The Windows MDM protocol routes take no sign-in, so they must turn a request away before reading any of its body. The loop
	// below checks the error they return.
	for _, path := range []string{
		microsoft_mdm.MDE2DiscoveryPath, microsoft_mdm.MDE2PolicyPath, microsoft_mdm.MDE2EnrollPath, microsoft_mdm.MDE2ManagementPath,
	} {
		body := &uploadPreAuthBody{Reader: bytes.NewReader([]byte(`<SyncML/>`))}
		s.server.Config.Handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, path, body))
		assert.Zero(t, body.bytesRead, path)
	}

	windowsOnly := windowsMDMConfigurationRequiredEndpoints()
	androidOnly := androidMDMConfigurationRequiredEndpoints()

	for _, route := range mdmConfigurationRequiredEndpoints() {
		var expectedErr fleet.ErrWithStatusCode = fleet.ErrMDMNotConfigured
		path := route.path
		if slices.Contains(windowsOnly, path) {
			expectedErr = fleet.ErrWindowsMDMNotConfigured
		} else if slices.Contains(androidOnly, path) {
			expectedErr = fleet.ErrAndroidMDMNotConfigured
		}

		if route.deviceAuthenticated {
			path = fmt.Sprintf(path, tkn)
		}

		// build the body of the request
		var params any
		var multipartBody *bytes.Buffer
		var headers map[string]string
		switch {
		case route.method == "POST" && route.path == "/api/fleet/orbit/setup_experience/status":
			params = fleet.GetOrbitSetupExperienceStatusRequest{
				OrbitNodeKey: *h.OrbitNodeKey,
			}

		case route.method == "POST" && route.path == "/api/latest/fleet/software/web_apps":
			multipartBody, headers = generateMultipartRequest(t, "", "", nil, s.token, map[string][]string{
				"title": {"Test App"},
				"url":   {"https://example.com"},
			})

		case route.method == "PATCH" && route.path == "/api/latest/fleet/setup_experience":
			// This route doesn't require MDM because it can be used to change end-user auth,
			// and it is available without a premium license.
			res := s.Do(route.method, path, params, http.StatusNoContent)
			res.Body.Close()
			continue
		}

		var res *http.Response
		if multipartBody != nil {
			res = s.DoRawWithHeaders(route.method, path, multipartBody.Bytes(), expectedErr.StatusCode(), headers)
		} else {
			res = s.Do(route.method, path, params, expectedErr.StatusCode())
		}
		errMsg := extractServerErrorText(res.Body)
		assert.Contains(t, errMsg, expectedErr.Error(), "%s %s", route.method, path)
	}

	// The routes that set up Apple MDM work before it's configured, and they store the keys they generate. Run them with no keys, as
	// on a new server, and put back the assets that other tests left.
	setupAssets := []fleet.MDMAssetName{
		fleet.MDMAssetCACert, fleet.MDMAssetCAKey, fleet.MDMAssetAPNSKey, fleet.MDMAssetABMCert, fleet.MDMAssetABMKey,
	}
	savedAssets, err := s.ds.GetAllMDMConfigAssetsByName(t.Context(), setupAssets, nil)
	if !fleet.IsNotFound(err) && !errors.Is(err, mysql.ErrPartialResult) {
		require.NoError(t, err)
	}
	removeSetupAssets := func(ctx context.Context) {
		for _, name := range setupAssets {
			require.NoError(t, s.ds.HardDeleteMDMConfigAsset(ctx, name))
		}
	}
	removeSetupAssets(t.Context())
	t.Cleanup(func() {
		removeSetupAssets(context.Background())
		if len(savedAssets) > 0 {
			require.NoError(t, s.ds.InsertMDMConfigAssets(context.Background(), slices.Collect(maps.Values(savedAssets)), nil))
		}
	})
	fleetdmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"csr": "Y3Ny"}`))
	}))
	t.Setenv("NOOSPHERE_APNS_CSR_SIGNING_URL", fleetdmSrv.URL)
	t.Cleanup(fleetdmSrv.Close)

	s.Do("GET", "/api/latest/fleet/mdm/apple/request_csr", nil, http.StatusOK)
	s.Do("GET", "/api/latest/fleet/mdm/apple/ab_public_key", nil, http.StatusOK)
}

func (s *integrationTestSuite) TestDebugDB() {
	t := s.T()
	var response map[string]string
	s.DoJSON("GET", "/debug/db/locks", nil, http.StatusOK, &response)
	assert.Empty(t, response)

	var responseString string
	s.DoJSON("GET", "/debug/db/innodb-status", nil, http.StatusOK, &responseString)
	assert.Contains(t, responseString, "INNODB MONITOR OUTPUT")
}

func (s *integrationTestSuite) TestConditionalAccessRequiresPremium() {
	// Conditional access endpoints are reachable without a premium license and
	// perform their normal validation/auth checks.
	var r conditionalAccessMicrosoftCreateResponse
	s.DoJSON("POST", "/api/latest/fleet/conditional-access/microsoft", conditionalAccessMicrosoftCreateRequest{
		MicrosoftTenantID: "foobar",
	}, http.StatusUnprocessableEntity, &r)

	var c conditionalAccessMicrosoftConfirmResponse
	s.DoJSON("POST", "/api/latest/fleet/conditional-access/microsoft/confirm", conditionalAccessMicrosoftConfirmRequest{},
		http.StatusNotFound, &c)

	var d conditionalAccessMicrosoftDeleteResponse
	s.DoJSON("DELETE", "/api/latest/fleet/conditional-access/microsoft", nil,
		http.StatusBadRequest, &d)

	// The core suite does not configure a Google conditional access client, so the
	// unlocked endpoints reach the client check rather than returning a license error.
	var g googleConditionalAccessResponse
	s.DoJSON("POST", "/api/latest/fleet/conditional_access/google", connectGoogleConditionalAccessRequest{
		CustomerID:        "C02cajzvg",
		AdminEmail:        "admin@example.com",
		ServiceAccountKey: json.RawMessage(`{"client_email":"sa@example.com","private_key":"k"}`),
	}, http.StatusInternalServerError, &g)
	s.DoJSON("PATCH", "/api/latest/fleet/conditional_access/google", json.RawMessage(`{"admin_email": "admin@example.com"}`),
		http.StatusInternalServerError, &g)
	var gd deleteGoogleConditionalAccessResponse
	s.DoJSON("DELETE", "/api/latest/fleet/conditional_access/google", nil, http.StatusBadRequest, &gd)

	t := s.T()
	host := createOrbitEnrolledHost(t, "ios", "google", s.ds)
	cleanupCtx := context.WithoutCancel(t.Context())
	t.Cleanup(func() { _ = s.ds.DeleteHost(cleanupCtx, host.ID) })
	// The device flows are off: nothing is enabled and no sign-in starts.
	var st fleet.GoogleConditionalAccessDeviceStatus
	res := s.DoRawNoAuth("POST", "/api/latest/fleet/device/"+host.UUID+"/conditional_access/google", nil, http.StatusOK)
	require.NoError(t, json.NewDecoder(res.Body).Decode(&st))
	require.Equal(t, fleet.GoogleConditionalAccessDeviceStatus{}, st)

	res = s.Do("PATCH", "/api/latest/fleet/config", json.RawMessage(`{
		"integrations": {"google_conditional_access": {"customer_id": "C02cajzvg", "admin_email": "admin@example.com"}}
	}`), http.StatusInternalServerError)
	require.Contains(t, extractServerErrorText(res.Body), "google conditional access client is not configured")
}
