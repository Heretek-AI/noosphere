// Package googleworkspace creates the Google Workspace directory sync client.
// The clean-room API client is rebuilt in the identity milestone; this
// placeholder keeps the cron registration compiling.
package googleworkspace

import (
	"context"
	"errors"
	"log/slog"

	"github.com/Heretek-AI/noosphere/server/fleet"
)

// Limits bounds the number of Google Workspace objects synced.
type Limits struct {
	MaxUsers            int
	MaxGroups           int
	MaxGroupMembers     int
	MaxGroupMemberships int
}

// DirectoryFactory builds a Google Workspace directory client for one integration.
type DirectoryFactory = func(ctx context.Context, intg *fleet.GoogleWorkspaceIntegration, logger *slog.Logger) (fleet.GoogleWorkspaceDirectory, error)

// NewDirectoryFactory returns a directory factory enforcing limits.
func NewDirectoryFactory(limits Limits) DirectoryFactory {
	return func(_ context.Context, _ *fleet.GoogleWorkspaceIntegration, _ *slog.Logger) (fleet.GoogleWorkspaceDirectory, error) {
		return nil, errors.New("google workspace directory sync is not available in this build")
	}
}
