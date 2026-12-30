package service

import (
	"fmt"
	"net/http"

	"github.com/Heretek-AI/noosphere/server/fleet"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func (s *integrationTestSuite) TestMicrosoftStoreAppsRequirePremium() {
	t := s.T()
	newFakeMicrosoftStore(t)

	// Adding and editing a Microsoft Store app is available without a premium license.
	var addResp addAppStoreAppResponse
	s.DoJSON("POST", "/api/latest/fleet/software/app_store_apps",
		&addAppStoreAppRequest{AppStoreID: "9PLM9XGG6VKS", Platform: fleet.WindowsPlatform, InstallScript: new("echo hi")},
		http.StatusOK, &addResp)
	require.NotZero(t, addResp.TitleID)
	require.NotZero(t, addResp.VersionID)
	assert.Equal(t, "ChatGPT", addResp.Name)

	var updateResp updateAppStoreAppResponse
	s.DoJSON("PATCH", fmt.Sprintf("/api/latest/fleet/software/titles/%d/app_store_apps/%d", addResp.TitleID, addResp.VersionID),
		&updateAppStoreAppRequest{InstallScript: new("echo updated")}, http.StatusOK, &updateResp)
	require.NotNil(t, updateResp.AppStoreApp)
	require.NotNil(t, updateResp.AppStoreApp.InstallScript)
	assert.Equal(t, "echo updated", *updateResp.AppStoreApp.InstallScript)

	// Missing titles return not found rather than a license error.
	s.Do("PATCH", "/api/latest/fleet/software/titles/123/app_store_apps/1",
		&updateAppStoreAppRequest{InstallScript: new("echo hi")}, http.StatusNotFound)
}
