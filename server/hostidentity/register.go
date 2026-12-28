// Package hostidentity registers the host identity SCEP enrollment endpoints.
// The clean-room handlers are rebuilt in the host identity milestone; this
// hook keeps the server wiring compiling.
package hostidentity

import (
	"log/slog"
	"net/http"

	"github.com/fleetdm/fleet/v4/server/config"
	"github.com/fleetdm/fleet/v4/server/fleet"
)

// RegisterSCEP registers the host identity SCEP endpoints on rootMux.
func RegisterSCEP(_ *http.ServeMux, _ any, _ fleet.Datastore, _ *slog.Logger, _ *config.FleetConfig) error {
	return nil
}
