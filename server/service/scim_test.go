package service

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Heretek-AI/noosphere/server/contexts/viewer"
	"github.com/Heretek-AI/noosphere/server/fleet"
	"github.com/Heretek-AI/noosphere/server/mock"
)

func TestScimDetails(t *testing.T) {
	ds := new(mock.Store)
	svc, ctx := newTestService(t, ds, nil, nil)

	want := &fleet.ScimLastRequest{
		Status:      "error",
		Details:     "invalid token",
		RequestedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
	}
	ds.ScimLastRequestFunc = func(context.Context) (*fleet.ScimLastRequest, error) {
		return want, nil
	}

	admin := &fleet.User{GlobalRole: new(fleet.RoleAdmin)}
	adminCtx := viewer.NewContext(ctx, viewer.Viewer{User: admin})
	details, err := svc.ScimDetails(adminCtx)
	require.NoError(t, err)
	require.NotNil(t, details.LastRequest)
	assert.Equal(t, "error", details.LastRequest.Status)
	assert.Equal(t, "invalid token", details.LastRequest.Details)
	assert.Equal(t, want.RequestedAt, details.LastRequest.RequestedAt)

	// No last request yet.
	ds.ScimLastRequestFunc = func(context.Context) (*fleet.ScimLastRequest, error) {
		return nil, nil
	}
	details, err = svc.ScimDetails(adminCtx)
	require.NoError(t, err)
	assert.Nil(t, details.LastRequest)

	// Non-admin roles cannot read SCIM details.
	ds.ScimLastRequestFunc = func(context.Context) (*fleet.ScimLastRequest, error) {
		t.Fatal("ScimLastRequest should not be called for an unauthorized user")
		return nil, nil
	}
	observer := &fleet.User{GlobalRole: new(fleet.RoleObserver)}
	observerCtx := viewer.NewContext(ctx, viewer.Viewer{User: observer})
	_, err = svc.ScimDetails(observerCtx)
	require.Error(t, err)
	assert.Equal(t, "forbidden", err.Error())
}
