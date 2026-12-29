package service

import (
	"context"
	"testing"

	"github.com/Heretek-AI/noosphere/server/contexts/viewer"
	"github.com/Heretek-AI/noosphere/server/fleet"
	"github.com/Heretek-AI/noosphere/server/mock"
	"github.com/stretchr/testify/require"
)

func TestListAvailableTeamsForUser(t *testing.T) {
	ds := new(mock.Store)
	svc, ctx := newTestService(t, ds, nil, nil)
	teams := []*fleet.TeamSummary{
		{ID: 1, Name: "one", Description: "first"},
		{ID: 2, Name: "two", Description: "second"},
	}
	ds.TeamsSummaryFunc = func(ctx context.Context) ([]*fleet.TeamSummary, error) {
		return teams, nil
	}

	t.Run("global role sees all teams", func(t *testing.T) {
		user := &fleet.User{GlobalRole: new(fleet.RoleObserver)}
		got, err := svc.ListAvailableTeamsForUser(ctx, user)
		require.NoError(t, err)
		require.Equal(t, teams, got)
	})

	t.Run("team role sees assigned teams only", func(t *testing.T) {
		user := &fleet.User{Teams: []fleet.UserTeam{{Team: fleet.Team{ID: 2, Name: "two", Description: "second"}, Role: fleet.RoleMaintainer}}}
		got, err := svc.ListAvailableTeamsForUser(ctx, user)
		require.NoError(t, err)
		require.Equal(t, []*fleet.TeamSummary{teams[1]}, got)
	})

	t.Run("no role sees no teams", func(t *testing.T) {
		got, err := svc.ListAvailableTeamsForUser(ctx, &fleet.User{})
		require.NoError(t, err)
		require.Empty(t, got)
	})
}

func TestListAPIEndpointsAuthz(t *testing.T) {
	ds := new(mock.Store)
	svc, baseCtx := newTestService(t, ds, nil, nil)

	t.Run("global admin allowed", func(t *testing.T) {
		ctx := viewer.NewContext(baseCtx, viewer.Viewer{User: &fleet.User{GlobalRole: new(fleet.RoleAdmin)}})
		got, err := svc.ListAPIEndpoints(ctx)
		require.NoError(t, err)
		require.NotEmpty(t, got)
	})

	t.Run("team admin allowed", func(t *testing.T) {
		ctx := viewer.NewContext(baseCtx, viewer.Viewer{User: &fleet.User{
			Teams: []fleet.UserTeam{{Team: fleet.Team{ID: 1}, Role: fleet.RoleAdmin}},
		}})
		got, err := svc.ListAPIEndpoints(ctx)
		require.NoError(t, err)
		require.NotEmpty(t, got)
	})

	t.Run("global observer forbidden", func(t *testing.T) {
		ctx := viewer.NewContext(baseCtx, viewer.Viewer{User: &fleet.User{GlobalRole: new(fleet.RoleObserver)}})
		_, err := svc.ListAPIEndpoints(ctx)
		require.Error(t, err)
	})
}
