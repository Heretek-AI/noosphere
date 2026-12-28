// Package bootstrap provides the public entry point for the activity bounded context.
// It wires together internal components and exposes them for use in serve.go.
package bootstrap

import (
	"log/slog"

	"github.com/Heretek-AI/noosphere/server/activity"
	"github.com/Heretek-AI/noosphere/server/activity/api"
	"github.com/Heretek-AI/noosphere/server/activity/internal/mysql"
	"github.com/Heretek-AI/noosphere/server/activity/internal/service"
	platform_authz "github.com/Heretek-AI/noosphere/server/platform/authz"
	eu "github.com/Heretek-AI/noosphere/server/platform/endpointer"
	platform_mysql "github.com/Heretek-AI/noosphere/server/platform/mysql"
	"github.com/Heretek-AI/noosphere/server/platform/tracing"
	"github.com/go-kit/kit/endpoint"
)

// New creates a new activity bounded context and returns its service and route handler.
func New(
	dbConns *platform_mysql.DBConnections,
	authorizer platform_authz.Authorizer,
	providers activity.DataProviders,
	logger *slog.Logger,
) (api.Service, func(authMiddleware endpoint.Middleware) eu.HandlerRoutesFunc) {
	ds := mysql.NewDatastore(dbConns, logger)
	svc := service.NewService(authorizer, ds, providers, logger)

	routesFn := func(authMiddleware endpoint.Middleware) eu.HandlerRoutesFunc {
		return service.GetRoutes(svc, authMiddleware)
	}

	return svc, routesFn
}

// RegisterTracingTiers classifies the activity context's routes for trace sampling.
func RegisterTracingTiers(registry *tracing.Registry) {
	service.RegisterTracingTiers(registry)
}
