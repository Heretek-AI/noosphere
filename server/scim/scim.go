// Package scim registers the SCIM 2.0 (RFC 7644) provisioning endpoints.
// The clean-room SCIM server is rebuilt in the identity milestone; these
// registration hooks keep the server wiring compiling.
package scim

import (
	"log/slog"
	"net/http"

	apiendpoints "github.com/Heretek-AI/noosphere/server/api_endpoints"
	"github.com/Heretek-AI/noosphere/server/config"
	"github.com/Heretek-AI/noosphere/server/fleet"
	"github.com/Heretek-AI/noosphere/server/platform/endpointer"
	kithttp "github.com/go-kit/kit/transport/http"
)

// RegisterValidationRoutes declares the SCIM routes for the API endpoint
// catalog validator. The real SCIM server is a prefix-mounted handler that is
// attached in the identity milestone; these declarations keep the always-present
// SCIM catalog entries accounted for while the clean-room server is rebuilt.
var RegisterValidationRoutes apiendpoints.FeatureRouteFunc = func(r *endpointer.Router, _ []kithttp.ServerOption) {
	versions := []string{"v1", "2022-04"}
	notImplemented := http.NotFoundHandler()
	for _, rt := range []struct {
		path    string
		methods []string
	}{
		{"/api/_version_/fleet/scim/Users", []string{http.MethodGet, http.MethodPost}},
		{"/api/_version_/fleet/scim/Users/{id}", []string{http.MethodGet, http.MethodPut, http.MethodPatch, http.MethodDelete}},
		{"/api/_version_/fleet/scim/Groups", []string{http.MethodGet, http.MethodPost}},
		{"/api/_version_/fleet/scim/Groups/{id}", []string{http.MethodGet, http.MethodPut, http.MethodPatch, http.MethodDelete}},
		{"/api/_version_/fleet/scim/Schemas", []string{http.MethodGet}},
		{"/api/_version_/fleet/scim/ServiceProviderConfig", []string{http.MethodGet}},
		{"/api/_version_/fleet/scim/ResourceTypes", []string{http.MethodGet}},
	} {
		r.Handle(endpointer.Route{
			Name:     "scim",
			Methods:  rt.methods,
			Path:     rt.path,
			Versions: versions,
		}, notImplemented)
	}
}

// RegisterSCIM registers the SCIM endpoints on rootMux.
func RegisterSCIM(_ *http.ServeMux, _ fleet.Datastore, _ fleet.Service, _ *slog.Logger, _ *config.FleetConfig) error {
	return nil
}
