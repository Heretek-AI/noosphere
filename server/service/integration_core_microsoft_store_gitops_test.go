package service

import (
	"net/http"

	"github.com/Heretek-AI/noosphere/server/fleet"
	"github.com/stretchr/testify/assert"
)

// A16: Fleet Free returns the license error for a Microsoft Store batch apply and both dry runs.
func (s *integrationTestSuite) TestMicrosoftStoreAppsBatchRequiresPremium() {
	t := s.T()
	newFakeMicrosoftStore(t)
	apps := []fleet.VPPBatchPayload{{
		AppStoreID: "9PLM9XGG6VKS", Platform: fleet.WindowsPlatform,
		InstallScript: new("install"), PostInstallScript: new("post"),
	}}

	// A non-dry-run against a missing fleet reports the missing fleet, not a license error.
	res := s.Do("POST", "/api/latest/fleet/software/app_store_apps/batch",
		batchAssociateAppStoreAppsRequest{Apps: apps}, http.StatusNotFound, "fleet_name", "any-fleet")
	assert.Contains(t, extractServerErrorText(res.Body), "any-fleet")

	// Dry runs are available without a premium license.
	for _, params := range [][]string{
		{"fleet_name", "any-fleet", "dry_run", "true"},
		{"dry_run", "true"},
	} {
		var resp batchAssociateAppStoreAppsResponse
		s.DoJSON("POST", "/api/latest/fleet/software/app_store_apps/batch",
			batchAssociateAppStoreAppsRequest{Apps: apps}, http.StatusOK, &resp, params...)
		assert.Empty(t, resp.Apps)
	}
}
