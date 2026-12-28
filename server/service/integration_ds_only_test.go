package service

import (
	"net/http"
	"testing"
	"time"

	"github.com/Heretek-AI/noosphere/server/fleet"
	"github.com/stretchr/testify/require"
	"github.com/stretchr/testify/suite"
)

type integrationDSTestSuite struct {
	withDS
	suite.Suite
}

func TestIntegrationsDSTestSuite(t *testing.T) {
	testingSuite := new(integrationDSTestSuite)
	testingSuite.withDS.s = &testingSuite.Suite
	suite.Run(t, testingSuite)
}

func (s *integrationDSTestSuite) SetupSuite() {
	s.withDS.SetupSuite("integrationDSTestSuite")
}

func (s *integrationDSTestSuite) TestLicenseExpiration() {
	testCases := []struct {
		name       string
		tier       string
		expiration time.Time
	}{
		{"basic expired", fleet.TierPremium, time.Now().Add(-24 * time.Hour)},
		{"basic not expired", fleet.TierPremium, time.Now().Add(24 * time.Hour)},
		{"core expired", fleet.TierFree, time.Now().Add(-24 * time.Hour)},
		{"core not expired", fleet.TierFree, time.Now().Add(24 * time.Hour)},
	}

	createTestUsers(s.T(), s.ds)
	for _, tt := range testCases {
		s.Run(tt.name, func() {
			t := s.T()

			license := &fleet.LicenseInfo{Tier: tt.tier, Expiration: tt.expiration}
			_, server := RunServerForTestsWithDS(t, s.ds, &TestServerOpts{License: license, SkipCreateTestUsers: true})

			ts := withServer{server: server}
			ts.s = &s.Suite
			ts.token = ts.getTestAdminToken()

			resp := ts.Do("GET", "/api/latest/fleet/config", nil, http.StatusOK)
			require.Empty(t, resp.Header.Get(fleet.HeaderLicenseKey), "an expired license must not be flagged")
		})
	}
}
