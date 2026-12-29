package service

import (
	"context"
	"testing"

	activity_api "github.com/Heretek-AI/noosphere/server/activity/api"
	"github.com/Heretek-AI/noosphere/server/contexts/viewer"
	"github.com/Heretek-AI/noosphere/server/fleet"
	fleet_mock "github.com/Heretek-AI/noosphere/server/mock"
	common_mysql "github.com/Heretek-AI/noosphere/server/platform/mysql"
	"github.com/stretchr/testify/require"
)

func TestPatchDeadlineSettings(t *testing.T) {
	adminCtx := viewer.NewContext(context.Background(), viewer.Viewer{User: &fleet.User{ID: 1, GlobalRole: new(fleet.RoleAdmin)}})

	ds := new(fleet_mock.Store)
	team := &fleet.TeamLite{ID: 7, Name: "Team Seven"}
	stored := map[uint]*fleet.PatchDeadlineSettings{}
	ds.TeamLiteFunc = func(_ context.Context, id uint) (*fleet.TeamLite, error) {
		if id == team.ID {
			return team, nil
		}
		return nil, &common_mysql.NotFoundError{ResourceType: "Team"}
	}
	ds.GetPatchDeadlineSettingsFunc = func(_ context.Context, teamID uint) (*fleet.PatchDeadlineSettings, error) {
		if s := stored[teamID]; s != nil {
			return s, nil
		}
		return fleet.DefaultPatchDeadlineSettings(teamID), nil
	}
	ds.SetPatchDeadlineSettingsFunc = func(_ context.Context, settings fleet.PatchDeadlineSettings) error {
		cp := settings
		stored[settings.TeamID] = &cp
		return nil
	}

	opts := &TestServerOpts{}
	svc, baseCtx := newTestService(t, ds, nil, nil, opts)
	opts.ActivityMock.NewActivityFunc = func(_ context.Context, _ *activity_api.User, a activity_api.ActivityDetails) error {
		return nil
	}

	// Missing fleet_id is rejected.
	_, err := svc.GetPatchDeadlineSettings(adminCtx, nil)
	var invalid *fleet.InvalidArgumentError
	require.ErrorAs(t, err, &invalid)
	_, err = svc.UpdatePatchDeadlineSettings(adminCtx, nil, []string{"monday"}, "09:00")
	require.ErrorAs(t, err, &invalid)

	// Defaults.
	got, err := svc.GetPatchDeadlineSettings(adminCtx, new(uint(0)))
	require.NoError(t, err)
	require.Equal(t, []string{"tuesday"}, got.Days)
	require.Equal(t, "17:00", got.Time)

	// Unknown team is not found.
	_, err = svc.GetPatchDeadlineSettings(adminCtx, new(uint(999)))
	require.True(t, fleet.IsNotFound(err))

	// Update stores normalized days/time and returns them.
	updated, err := svc.UpdatePatchDeadlineSettings(adminCtx, &team.ID, []any{"friday", "monday"}, "9:00")
	require.NoError(t, err)
	require.Equal(t, []string{"monday", "friday"}, updated.Days)
	require.Equal(t, "09:00", updated.Time)
	require.Equal(t, "09:00", stored[team.ID].Time)
	require.Equal(t, []string{"monday", "friday"}, stored[team.ID].Days)

	// Invalid input returns a bad request.
	_, err = svc.UpdatePatchDeadlineSettings(adminCtx, &team.ID, []any{}, "09:00")
	var badReq *fleet.BadRequestError
	require.ErrorAs(t, err, &badReq)

	// Unassigned fleet uses nil team fields in activity.
	_, err = svc.UpdatePatchDeadlineSettings(adminCtx, new(uint(0)), []any{"sunday"}, "06:05")
	require.NoError(t, err)

	// Observer can read but not write.
	observerCtx := viewer.NewContext(baseCtx, viewer.Viewer{User: &fleet.User{ID: 2, GlobalRole: new(fleet.RoleObserver)}})
	_, err = svc.GetPatchDeadlineSettings(observerCtx, &team.ID)
	require.NoError(t, err)
	_, err = svc.UpdatePatchDeadlineSettings(observerCtx, &team.ID, []any{"monday"}, "09:00")
	require.Error(t, err)

	// Team maintainer can write their team, not another.
	teamMaintainerCtx := viewer.NewContext(baseCtx, viewer.Viewer{User: &fleet.User{
		ID: 3, Teams: []fleet.UserTeam{{Team: fleet.Team{ID: team.ID}, Role: fleet.RoleMaintainer}},
	}})
	_, err = svc.UpdatePatchDeadlineSettings(teamMaintainerCtx, &team.ID, []any{"tuesday"}, "10:00")
	require.NoError(t, err)
	_, err = svc.UpdatePatchDeadlineSettings(teamMaintainerCtx, new(uint(0)), []any{"tuesday"}, "10:00")
	require.Error(t, err)
}

func TestHostAISessionsService(t *testing.T) {
	adminCtx := viewer.NewContext(context.Background(), viewer.Viewer{User: &fleet.User{ID: 1, GlobalRole: new(fleet.RoleAdmin)}})
	teamID := uint(9)

	ds := new(fleet_mock.Store)
	ds.HostLiteFunc = func(_ context.Context, id uint) (*fleet.Host, error) {
		if id == 10 {
			return &fleet.Host{ID: 10, TeamID: &teamID}, nil
		}
		return nil, &common_mysql.NotFoundError{ResourceType: "Host"}
	}
	var gotListOpts fleet.HostAISessionListOptions
	ds.ListHostAISessionsFunc = func(_ context.Context, hostID uint, opts fleet.HostAISessionListOptions) ([]*fleet.HostAISession, *fleet.PaginationMetadata, error) {
		gotListOpts = opts
		return []*fleet.HostAISession{{ID: 1, HostID: hostID}}, &fleet.PaginationMetadata{TotalResults: 1}, nil
	}
	ds.GetHostAISessionFunc = func(_ context.Context, hostID, id uint) (*fleet.HostAISession, error) {
		if hostID == 10 && id == 1 {
			return &fleet.HostAISession{ID: 1, HostID: hostID}, nil
		}
		return nil, &common_mysql.NotFoundError{ResourceType: "HostAISession"}
	}
	var gotEventOpts fleet.HostAISessionEventListOptions
	ds.ListHostAISessionEventsFunc = func(_ context.Context, aiSessionID uint, opts fleet.HostAISessionEventListOptions) ([]*fleet.HostAISessionEvent, *fleet.PaginationMetadata, error) {
		gotEventOpts = opts
		return []*fleet.HostAISessionEvent{{ID: 1}}, &fleet.PaginationMetadata{TotalResults: 1}, nil
	}
	svc, baseCtx := newTestService(t, ds, nil, nil)

	sessions, meta, err := svc.ListHostAISessions(adminCtx, 10, fleet.HostAISessionListOptions{})
	require.NoError(t, err)
	require.Len(t, sessions, 1)
	require.EqualValues(t, 1, meta.TotalResults)
	require.EqualValues(t, 50, gotListOpts.PerPage)
	require.True(t, gotListOpts.IncludeMetadata)

	// Invalid options.
	for _, tc := range []struct {
		opts fleet.HostAISessionListOptions
		want string
	}{
		{fleet.HostAISessionListOptions{Agent: "nope"}, "claude_code, copilot_cli"},
		{fleet.HostAISessionListOptions{Category: "network"}, `"command" or "file_access"`},
		{fleet.HostAISessionListOptions{ListOptions: fleet.ListOptions{OrderKey: "id"}}, "started_at, ended_at"},
		{fleet.HostAISessionListOptions{ListOptions: fleet.ListOptions{OrderKey: "ended_at", After: "x"}}, "not supported"},
		{fleet.HostAISessionListOptions{ListOptions: fleet.ListOptions{PerPage: 10001}}, "no greater than 10000"},
	} {
		_, _, err := svc.ListHostAISessions(adminCtx, 10, tc.opts)
		require.ErrorContains(t, err, tc.want)
	}

	// Host not found.
	_, _, err = svc.ListHostAISessions(adminCtx, 999, fleet.HostAISessionListOptions{})
	require.True(t, fleet.IsNotFound(err))

	// Observer forbidden, team admin allowed.
	observerCtx := viewer.NewContext(baseCtx, viewer.Viewer{User: &fleet.User{ID: 2, GlobalRole: new(fleet.RoleObserver)}})
	_, _, err = svc.ListHostAISessions(observerCtx, 10, fleet.HostAISessionListOptions{})
	require.Error(t, err)
	teamAdminCtx := viewer.NewContext(baseCtx, viewer.Viewer{User: &fleet.User{
		ID: 3, Teams: []fleet.UserTeam{{Team: fleet.Team{ID: teamID}, Role: fleet.RoleAdmin}},
	}})
	_, _, err = svc.ListHostAISessions(teamAdminCtx, 10, fleet.HostAISessionListOptions{})
	require.NoError(t, err)

	// Get and events.
	session, err := svc.GetHostAISession(adminCtx, 10, 1)
	require.NoError(t, err)
	require.Equal(t, uint(1), session.ID)
	_, err = svc.GetHostAISession(adminCtx, 10, 2)
	require.True(t, fleet.IsNotFound(err))

	events, meta, err := svc.ListHostAISessionEvents(adminCtx, 10, 1, fleet.HostAISessionEventListOptions{})
	require.NoError(t, err)
	require.Len(t, events, 1)
	require.EqualValues(t, 1, meta.TotalResults)
	require.EqualValues(t, 50, gotEventOpts.PerPage)
	require.True(t, gotEventOpts.IncludeMetadata)

	_, _, err = svc.ListHostAISessionEvents(adminCtx, 10, 2, fleet.HostAISessionEventListOptions{})
	require.True(t, fleet.IsNotFound(err))
	_, _, err = svc.ListHostAISessionEvents(adminCtx, 10, 1, fleet.HostAISessionEventListOptions{Category: "network"})
	require.ErrorContains(t, err, `"command" or "file_access"`)
	_, _, err = svc.ListHostAISessionEvents(adminCtx, 10, 1, fleet.HostAISessionEventListOptions{ListOptions: fleet.ListOptions{After: "1"}})
	require.ErrorContains(t, err, "not supported")
	_, _, err = svc.ListHostAISessionEvents(adminCtx, 10, 1, fleet.HostAISessionEventListOptions{ListOptions: fleet.ListOptions{PerPage: 10001}})
	require.ErrorContains(t, err, "no greater than 10000")
}

func TestListVulnerabilitiesUnlocked(t *testing.T) {
	adminCtx := viewer.NewContext(context.Background(), viewer.Viewer{User: &fleet.User{ID: 1, GlobalRole: new(fleet.RoleAdmin)}})
	ds := new(fleet_mock.Store)
	var captured fleet.VulnListOptions
	ds.ListVulnerabilitiesFunc = func(_ context.Context, opt fleet.VulnListOptions) ([]fleet.VulnerabilityWithMetadata, *fleet.PaginationMetadata, error) {
		captured = opt
		return nil, &fleet.PaginationMetadata{}, nil
	}
	ds.CountVulnerabilitiesFunc = func(_ context.Context, opt fleet.VulnListOptions) (uint, error) {
		return 0, nil
	}
	svc, _ := newTestService(t, ds, nil, nil)

	_, _, err := svc.ListVulnerabilities(adminCtx, fleet.VulnListOptions{
		ListOptions:  fleet.ListOptions{OrderKey: "cvss_score", OrderDirection: fleet.OrderDescending},
		KnownExploit: true,
	})
	require.NoError(t, err)
	require.True(t, captured.IsEE)
	require.True(t, captured.KnownExploit)
	require.Equal(t, "cvss_score", captured.ListOptions.OrderKey)

	_, err = svc.CountVulnerabilities(adminCtx, fleet.VulnListOptions{KnownExploit: true})
	require.NoError(t, err)

	_, _, err = svc.ListVulnerabilities(adminCtx, fleet.VulnListOptions{ListOptions: fleet.ListOptions{OrderKey: "bogus"}})
	require.ErrorContains(t, err, "invalid order key")
}
