// Package homebrew ingests Homebrew cask metadata into Fleet-maintained app
// manifests.
package homebrew

import (
	"context"
	"log/slog"

	"github.com/Heretek-AI/noosphere/pkg/appcatalog"
)

// IngestApps returns the app manifests generated from the Homebrew cask inputs
// in inputDir. It is a stub pending the clean-room implementation.
func IngestApps(_ context.Context, _ *slog.Logger, _ string, _ string) ([]*appcatalog.FMAManifestApp, error) {
	return nil, nil
}
