package service

import (
	"context"
	"errors"
	"testing"

	"github.com/Heretek-AI/noosphere/pkg/optjson"
	activity_api "github.com/Heretek-AI/noosphere/server/activity/api"
	"github.com/Heretek-AI/noosphere/server/contexts/viewer"
	"github.com/Heretek-AI/noosphere/server/fleet"
	fleet_mock "github.com/Heretek-AI/noosphere/server/mock"
	common_mysql "github.com/Heretek-AI/noosphere/server/platform/mysql"
	"github.com/stretchr/testify/require"
)

func TestSetupExperienceSoftwareService(t *testing.T) {
	ds := new(fleet_mock.Store)
	var gotPlatform string
	var gotTeamID uint
	var gotTitleIDs []uint
	ds.SetSetupExperienceSoftwareTitlesFunc = func(ctx context.Context, platform string, teamID uint, titleIDs []uint) error {
		gotPlatform, gotTeamID, gotTitleIDs = platform, teamID, titleIDs
		return nil
	}
	ds.ListSetupExperienceSoftwareTitlesFunc = func(ctx context.Context, platform string, teamID uint, opts fleet.ListOptions) ([]fleet.SoftwareTitleListResult, int, *fleet.PaginationMetadata, error) {
		return nil, 0, &fleet.PaginationMetadata{}, nil
	}
	ds.TeamLiteFunc = func(ctx context.Context, id uint) (*fleet.TeamLite, error) {
		return &fleet.TeamLite{ID: id, Name: "Team One"}, nil
	}

	opts := &TestServerOpts{}
	svc, baseCtx := newTestService(t, ds, nil, nil, opts)
	ctx := viewer.NewContext(baseCtx, viewer.Viewer{User: &fleet.User{ID: 1, GlobalRole: new(fleet.RoleAdmin)}})
	var activities []activity_api.ActivityDetails
	opts.ActivityMock.NewActivityFunc = func(_ context.Context, _ *activity_api.User, a activity_api.ActivityDetails) error {
		activities = append(activities, a)
		return nil
	}

	require.NoError(t, svc.SetSetupExperienceSoftware(ctx, "darwin", 5, nil))
	require.Equal(t, "darwin", gotPlatform)
	require.Equal(t, uint(5), gotTeamID)
	require.NotNil(t, gotTitleIDs)
	require.Empty(t, gotTitleIDs)
	require.Len(t, activities, 1)
	act, ok := activities[0].(fleet.ActivityEditedSetupExperienceSoftware)
	require.True(t, ok)
	require.Equal(t, "darwin", act.Platform)
	require.Equal(t, uint(5), act.TeamID)
	require.Equal(t, "Team One", act.TeamName)

	require.NoError(t, svc.SetSetupExperienceSoftware(ctx, "windows", 0, []uint{3, 4}))
	require.Equal(t, []uint{3, 4}, gotTitleIDs)
	act, ok = activities[1].(fleet.ActivityEditedSetupExperienceSoftware)
	require.True(t, ok)
	require.Equal(t, uint(0), act.TeamID)
	require.Empty(t, act.TeamName)

	titles, count, meta, err := svc.ListSetupExperienceSoftware(ctx, "darwin", 0, fleet.ListOptions{})
	require.NoError(t, err)
	require.NotNil(t, titles)
	require.Zero(t, count)
	require.NotNil(t, meta)

	// A user with no role cannot modify the setup experience.
	noRoleCtx := viewer.NewContext(baseCtx, viewer.Viewer{User: &fleet.User{ID: 2}})
	require.Error(t, svc.SetSetupExperienceSoftware(noRoleCtx, "darwin", 0, nil))
}

func TestListDevicePoliciesHiddenFilter(t *testing.T) {
	ds := new(fleet_mock.Store)
	ds.ListPoliciesForHostFunc = func(ctx context.Context, host *fleet.Host) ([]*fleet.HostPolicy, error) {
		return []*fleet.HostPolicy{
			{PolicyData: fleet.PolicyData{ID: 1, Name: "visible", Description: "shown"}, Response: "pass"},
			{PolicyData: fleet.PolicyData{ID: 2, Name: "hidden", Description: "hidden", Hidden: true}, Response: "fail"},
		}, nil
	}
	svc, ctx := newTestService(t, ds, nil, nil)
	host := &fleet.Host{ID: 10}

	policies, err := svc.ListDevicePolicies(ctx, host, false)
	require.NoError(t, err)
	require.Len(t, policies, 1)
	require.Equal(t, uint(1), policies[0].ID)
	require.Equal(t, "visible", policies[0].Name)

	policies, err = svc.ListDevicePolicies(ctx, host, true)
	require.NoError(t, err)
	require.Len(t, policies, 2)
}

func TestBypassConditionalAccess(t *testing.T) {
	host := &fleet.Host{ID: 42, Hostname: "host.local", ComputerName: "Host"}
	newSvc := func(t *testing.T) (fleet.Service, context.Context, *fleet_mock.Store, *[]activity_api.ActivityDetails) {
		t.Helper()
		ds := new(fleet_mock.Store)
		ds.AppConfigFunc = func(ctx context.Context) (*fleet.AppConfig, error) {
			return &fleet.AppConfig{}, nil
		}
		ds.ListPoliciesForHostFunc = func(ctx context.Context, host *fleet.Host) ([]*fleet.HostPolicy, error) {
			return nil, nil
		}
		ds.ListHostDeviceMappingFunc = func(ctx context.Context, hostID uint) ([]*fleet.HostDeviceMapping, error) {
			return nil, nil
		}
		ds.ScimUserByHostIDFunc = func(ctx context.Context, hostID uint) (*fleet.HostScimUser, error) {
			return nil, &common_mysql.NotFoundError{ResourceType: "ScimUser"}
		}
		opts := &TestServerOpts{}
		svc, baseCtx := newTestService(t, ds, nil, nil, opts)
		var activities []activity_api.ActivityDetails
		opts.ActivityMock.NewActivityFunc = func(_ context.Context, _ *activity_api.User, a activity_api.ActivityDetails) error {
			activities = append(activities, a)
			return nil
		}
		return svc, baseCtx, ds, &activities
	}

	t.Run("records bypass and default activity", func(t *testing.T) {
		svc, ctx, ds, activities := newSvc(t)
		called := false
		ds.ConditionalAccessBypassDeviceFunc = func(ctx context.Context, hostID uint) error {
			called = true
			require.Equal(t, host.ID, hostID)
			return nil
		}
		require.NoError(t, svc.BypassConditionalAccess(ctx, host))
		require.True(t, called)
		require.Len(t, *activities, 1)
		act, ok := (*activities)[0].(fleet.ActivityTypeHostBypassedConditionalAccess)
		require.True(t, ok)
		require.Equal(t, host.ID, act.HostID)
		require.Equal(t, host.DisplayName(), act.HostDisplayName)
		require.Equal(t, "An end user", act.IdPFullName)
	})

	t.Run("activity uses SCIM name", func(t *testing.T) {
		svc, ctx, ds, activities := newSvc(t)
		ds.ListHostDeviceMappingFunc = func(ctx context.Context, hostID uint) ([]*fleet.HostDeviceMapping, error) {
			return nil, nil
		}
		ds.ScimUserByHostIDFunc = func(ctx context.Context, hostID uint) (*fleet.HostScimUser, error) {
			given, family := "John", "Doe"
			return &fleet.HostScimUser{ScimUser: fleet.ScimUser{UserName: "john.doe@example.com", GivenName: &given, FamilyName: &family}}, nil
		}
		ds.ConditionalAccessBypassDeviceFunc = func(ctx context.Context, hostID uint) error { return nil }
		require.NoError(t, svc.BypassConditionalAccess(ctx, host))
		act, ok := (*activities)[0].(fleet.ActivityTypeHostBypassedConditionalAccess)
		require.True(t, ok)
		require.Equal(t, "John Doe", act.IdPFullName)
	})

	t.Run("bypass disabled", func(t *testing.T) {
		svc, ctx, ds, _ := newSvc(t)
		ds.AppConfigFunc = func(ctx context.Context) (*fleet.AppConfig, error) {
			cfg := &fleet.AppConfig{ConditionalAccess: &fleet.ConditionalAccessSettings{BypassDisabled: optjson.SetBool(true)}}
			return cfg, nil
		}
		ds.ConditionalAccessBypassDeviceFunc = func(ctx context.Context, hostID uint) error {
			t.Fatal("bypass must not be recorded when disabled")
			return nil
		}
		err := svc.BypassConditionalAccess(ctx, host)
		require.Error(t, err)
		require.ErrorContains(t, err, "disabled")
	})

	t.Run("failing critical conditional access policy blocks bypass", func(t *testing.T) {
		svc, ctx, ds, _ := newSvc(t)
		ds.ListPoliciesForHostFunc = func(ctx context.Context, host *fleet.Host) ([]*fleet.HostPolicy, error) {
			return []*fleet.HostPolicy{{PolicyData: fleet.PolicyData{ID: 1, Critical: true, ConditionalAccessEnabled: true}, Response: "fail"}}, nil
		}
		ds.ConditionalAccessBypassDeviceFunc = func(ctx context.Context, hostID uint) error {
			t.Fatal("bypass must not be recorded while a critical CA policy fails")
			return nil
		}
		err := svc.BypassConditionalAccess(ctx, host)
		var badReq *fleet.BadRequestError
		require.ErrorAs(t, err, &badReq)
	})

	t.Run("non CA critical failing policy does not block bypass", func(t *testing.T) {
		svc, ctx, ds, _ := newSvc(t)
		ds.ListPoliciesForHostFunc = func(ctx context.Context, host *fleet.Host) ([]*fleet.HostPolicy, error) {
			return []*fleet.HostPolicy{{PolicyData: fleet.PolicyData{ID: 1, Critical: true}, Response: "fail"}}, nil
		}
		ds.ConditionalAccessBypassDeviceFunc = func(ctx context.Context, hostID uint) error { return nil }
		require.NoError(t, svc.BypassConditionalAccess(ctx, host))
	})
}

func TestBypassConditionalAccessErrors(t *testing.T) {
	// Ensure errors from the datastore are returned rather than panicking.
	ds := new(fleet_mock.Store)
	want := errors.New("boom")
	ds.AppConfigFunc = func(ctx context.Context) (*fleet.AppConfig, error) { return nil, want }
	svc, ctx := newTestService(t, ds, nil, nil)
	err := svc.BypassConditionalAccess(ctx, &fleet.Host{ID: 1})
	require.ErrorIs(t, err, want)
}
