// Package condaccess registers the conditional access SCEP and IdP HTTP
// handlers. The clean-room handlers are rebuilt in the conditional access
// milestone; these registration hooks keep the server wiring compiling.
package condaccess

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/Heretek-AI/noosphere/server/config"
	"github.com/Heretek-AI/noosphere/server/fleet"
)

// RegisterSCEP registers the conditional access SCEP proxy endpoints.
func RegisterSCEP(_ context.Context, _ *http.ServeMux, _ any, _ fleet.Datastore, _ *slog.Logger, _ *config.FleetConfig) error {
	return nil
}

// RegisterIdP registers the conditional access identity provider endpoints.
func RegisterIdP(_ *http.ServeMux, _ fleet.Datastore, _ *slog.Logger, _ *config.FleetConfig, _ any) error {
	return nil
}
