// Package scim registers the SCIM 2.0 (RFC 7644) provisioning endpoints.
// The clean-room SCIM server is rebuilt in the identity milestone; these
// registration hooks keep the server wiring compiling.
package scim

import (
	"log/slog"
	"net/http"

	apiendpoints "github.com/fleetdm/fleet/v4/server/api_endpoints"
	"github.com/fleetdm/fleet/v4/server/config"
	"github.com/fleetdm/fleet/v4/server/fleet"
	"github.com/fleetdm/fleet/v4/server/platform/endpointer"
	kithttp "github.com/go-kit/kit/transport/http"
)

// RegisterValidationRoutes is a no-op route declaration for the API endpoint
// catalog validator (the SCIM handler is prefix-mounted, not a route-table
// handler).
var RegisterValidationRoutes apiendpoints.FeatureRouteFunc = func(_ *endpointer.Router, _ []kithttp.ServerOption) {}

// RegisterSCIM registers the SCIM endpoints on rootMux.
func RegisterSCIM(_ *http.ServeMux, _ fleet.Datastore, _ fleet.Service, _ *slog.Logger, _ *config.FleetConfig) error {
	return nil
}
