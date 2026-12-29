// Package scim implements Fleet's SCIM 2.0 (RFC 7643/7644) provisioning
// endpoints and registers them on the server mux.
package scim

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"unicode/utf8"

	scimlib "github.com/elimity-com/scim"
	scimerrors "github.com/elimity-com/scim/errors"
	scimoptional "github.com/elimity-com/scim/optional"
	scimschema "github.com/elimity-com/scim/schema"
	scimfilter "github.com/scim2/filter-parser/v2"

	apiendpoints "github.com/Heretek-AI/noosphere/server/api_endpoints"
	"github.com/Heretek-AI/noosphere/server/authz"
	"github.com/Heretek-AI/noosphere/server/config"
	authz_ctx "github.com/Heretek-AI/noosphere/server/contexts/authz"
	"github.com/Heretek-AI/noosphere/server/contexts/ctxerr"
	"github.com/Heretek-AI/noosphere/server/contexts/logging"
	"github.com/Heretek-AI/noosphere/server/contexts/token"
	"github.com/Heretek-AI/noosphere/server/contexts/viewer"
	"github.com/Heretek-AI/noosphere/server/fleet"
	"github.com/Heretek-AI/noosphere/server/platform/endpointer"
	"github.com/Heretek-AI/noosphere/server/service/middleware/auth"
	"github.com/Heretek-AI/noosphere/server/service/middleware/log"
	"github.com/Heretek-AI/noosphere/server/service/middleware/otel"
	kithttp "github.com/go-kit/kit/transport/http"
)

const (
	scimContentType = "application/scim+json"
	scimMaxResults  = 100

	// enterpriseUserSchemaID is the SCIM Enterprise User extension URI used
	// for the optional department attribute.
	enterpriseUserSchemaID = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"

	scimStatusSuccess = "success"
	scimStatusError   = "error"
)

// RegisterValidationRoutes declares the SCIM routes for the API endpoint
// catalog validator. The SCIM server is a prefix-mounted handler registered by
// RegisterSCIM, so its routes are surfaced explicitly to API endpoint
// validation.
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

// RegisterSCIM registers the SCIM 2.0 endpoints on rootMux.
func RegisterSCIM(rootMux *http.ServeMux, ds fleet.Datastore, svc fleet.Service, logger *slog.Logger, cfg *config.FleetConfig) error {
	if rootMux == nil {
		return errors.New("scim: nil mux")
	}
	if ds == nil {
		return errors.New("scim: nil datastore")
	}
	if svc == nil {
		return errors.New("scim: nil service")
	}
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	if cfg == nil {
		cfg = &config.FleetConfig{}
	}

	authorizer, err := authz.NewAuthorizer()
	if err != nil {
		return fmt.Errorf("scim: initialize authorizer: %w", err)
	}

	h, err := newHandler(ds, svc, logger, authorizer)
	if err != nil {
		return err
	}

	handler := http.Handler(h)
	if cfg.OTELEnabled() {
		handler = otel.WrapHandler(handler, "/api/v1/fleet/scim/*", *cfg)
	}
	// Ensure the standard request logging context is initialized for SCIM
	// requests, including when tracing is disabled.
	handler = log.NewLoggingMiddleware(logger)(handler)

	versions := []string{"v1", "2022-04", "latest"}
	for _, version := range versions {
		base := "/api/" + version + "/fleet/scim"
		// Prefix-mounted handler for /api/{version}/fleet/scim/* routes. Strip
		// the API prefix so the SCIM server sees standard paths (/Users, ...).
		prefixBase := base
		rootMux.Handle(base+"/", http.StripPrefix(prefixBase, handler))
		// Also handle the bare base path so a request to the configured SCIM
		// base URL returns a SCIM 404 instead of falling through to the fleet
		// API router.
		rootMux.Handle(base, http.StripPrefix(prefixBase, handler))
	}

	return nil
}

// scimServerLogger adapts the vendored SCIM server logger to slog.
type scimServerLogger struct {
	logger *slog.Logger
}

func (l scimServerLogger) Error(args ...interface{}) {
	if l.logger != nil {
		l.logger.Error("scim server error", "detail", fmt.Sprint(args...))
	}
}

type handler struct {
	ds         fleet.Datastore
	svc        fleet.Service
	logger     *slog.Logger
	authorizer *authz.Authorizer
	server     scimlib.Server
}

func newHandler(ds fleet.Datastore, svc fleet.Service, logger *slog.Logger, authorizer *authz.Authorizer) (*handler, error) {
	userHandler := &userHandler{ds: ds, svc: svc, logger: logger}
	groupHandler := &groupHandler{ds: ds, svc: svc, logger: logger}

	server, err := scimlib.NewServer(
		&scimlib.ServerArgs{
			ServiceProviderConfig: &scimlib.ServiceProviderConfig{
				DocumentationURI: scimoptional.NewString("https://heretek-ai.github.io/noosphere-site/docs/get-started/why-fleet"),
				MaxResults:       scimMaxResults,
				SupportFiltering: true,
				SupportPatch:     true,
			},
			ResourceTypes: []scimlib.ResourceType{
				{
					ID:          scimoptional.NewString("User"),
					Name:        "User",
					Endpoint:    "/Users",
					Description: scimoptional.NewString("User Account"),
					Schema:      userSchema(),
					SchemaExtensions: []scimlib.SchemaExtension{
						{Schema: scimschema.ExtensionEnterpriseUser()},
					},
					Handler: userHandler,
				},
				{
					ID:          scimoptional.NewString("Group"),
					Name:        "Group",
					Endpoint:    "/Groups",
					Description: scimoptional.NewString("Group"),
					Schema:      groupSchema(),
					Handler:     groupHandler,
				},
			},
		},
		scimlib.WithLogger(scimServerLogger{logger: logger}),
	)
	if err != nil {
		return nil, fmt.Errorf("scim: initialize server: %w", err)
	}

	return &handler{
		ds:         ds,
		svc:        svc,
		logger:     logger,
		authorizer: authorizer,
		server:     server,
	}, nil
}

// ServeHTTP authenticates and authorizes SCIM requests, enforces the Google
// Workspace mutual exclusion, normalizes the Entra email filter syntax, and
// records the outcome for the IdP connection status UI.
func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx := kithttp.PopulateRequestContext(r.Context(), r)
	ctx = logging.NewContext(ctx, &logging.LoggingContext{})
	ctx = logging.WithStartTime(ctx)
	r = r.WithContext(ctx)

	// Authenticate using the Fleet API token (Bearer).
	bearer := token.FromHTTPRequest(r)
	if bearer == "" {
		writeSCIMError(w, http.StatusUnauthorized, "Authentication required")
		return
	}
	v, err := auth.AuthViewer(ctx, string(bearer), h.svc)
	if err != nil {
		if unavailable, ok := errors.AsType[*fleet.AuthUnavailableError](err); ok {
			logging.WithErr(ctx, err)
			writeSCIMError(w, http.StatusInternalServerError, unavailable.Error())
			return
		}
		if required, ok := errors.AsType[*fleet.AuthRequiredError](err); ok {
			writeSCIMError(w, http.StatusUnauthorized, required.Error())
			return
		}
		writeSCIMError(w, http.StatusUnauthorized, err.Error())
		return
	}
	if v.User.IsAdminForcedPasswordReset() {
		writeSCIMError(w, http.StatusUnauthorized, fleet.ErrPasswordResetRequired.Error())
		return
	}

	ctx = viewer.NewContext(ctx, *v)
	ctx = ctxerr.AddErrorContextProvider(ctx, v)
	ctx = logging.WithUserEmailer(ctx, v)
	ctx = authz_ctx.NewContext(ctx, &authz_ctx.AuthorizationContext{})

	// Enforce API-only endpoint restrictions for restricted API-only users.
	ctx = endpointer.WithRouteTemplate(ctx, scimRouteTemplate(r.URL.Path))
	noop := func(context.Context, any) (any, error) { return nil, nil }
	if _, err := auth.APIOnlyEndpointCheck(noop)(ctx, nil); err != nil {
		h.writeEndpointError(ctx, w, err)
		return
	}

	action := fleet.ActionWrite
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		action = fleet.ActionRead
	}
	if err := h.authorizer.Authorize(ctx, &fleet.ScimUser{}, action); err != nil {
		h.writeEndpointError(ctx, w, err)
		return
	}

	// Google Workspace directory sync replaces SCIM provisioning. While it is
	// configured, ignore SCIM requests so an old IdP integration cannot
	// overwrite directory data.
	appConfig, err := h.ds.AppConfig(ctx)
	if err != nil {
		h.logger.ErrorContext(ctx, "scim: load app config", "err", err)
		writeSCIMError(w, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	if appConfig.Integrations.IsGoogleWorkspaceConfigured() {
		writeSCIMError(w, http.StatusConflict, "SCIM provisioning is disabled while Google Workspace integration is configured")
		return
	}

	normalizeEntraUserFilter(r)

	rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
	h.server.ServeHTTP(rec, r.WithContext(ctx))

	h.recordLastRequest(ctx, rec)
}

func (h *handler) writeEndpointError(ctx context.Context, w http.ResponseWriter, err error) {
	if _, ok := errors.AsType[*fleet.AuthUnavailableError](err); ok {
		logging.WithErr(ctx, err)
		writeSCIMError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Policy denials and API-only endpoint restrictions are 403 Forbidden.
	writeSCIMError(w, http.StatusForbidden, err.Error())
}

func (h *handler) recordLastRequest(ctx context.Context, rec *statusRecorder) {
	status := scimStatusSuccess
	details := ""
	if rec.status >= http.StatusBadRequest {
		status = scimStatusError
		body := bytes.TrimSpace(rec.body.Bytes())
		var se struct {
			Detail string `json:"detail"`
		}
		if len(body) > 0 && json.Unmarshal(body, &se) == nil && se.Detail != "" {
			details = se.Detail
		} else if len(body) > 0 {
			details = string(body)
		} else {
			details = http.StatusText(rec.status)
		}
		details = truncateRunes(details, fleet.SCIMMaxFieldLength)
	}

	if err := h.ds.UpdateScimLastRequest(ctx, &fleet.ScimLastRequest{
		Status:  status,
		Details: details,
	}); err != nil {
		h.logger.ErrorContext(ctx, "scim: update last request", "err", err)
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status      int
	body        bytes.Buffer
	wroteHeader bool
}

func (r *statusRecorder) WriteHeader(status int) {
	if r.wroteHeader {
		return
	}
	r.wroteHeader = true
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

func (r *statusRecorder) Write(p []byte) (int, error) {
	if !r.wroteHeader {
		r.WriteHeader(http.StatusOK)
	}
	if r.body.Len() < 4096 {
		remaining := 4096 - r.body.Len()
		if len(p) < remaining {
			remaining = len(p)
		}
		_, _ = r.body.Write(p[:remaining])
	}
	return r.ResponseWriter.Write(p)
}

func writeSCIMError(w http.ResponseWriter, status int, detail string) {
	w.Header().Set("Content-Type", scimContentType)
	raw, err := json.Marshal(scimerrors.ScimError{Status: status, Detail: detail})
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}

func truncateRunes(s string, maxRunes int) string {
	if len(s) <= maxRunes {
		return s
	}
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	return string([]rune(s)[:maxRunes])
}

// entraEmailFilterRe matches the Entra ID email filter syntax:
// emails[type eq "work"].value eq "user@example.com". The SCIM filter grammar
// accepted by the vendored filter parser only supports value paths, so we
// rewrite it to the equivalent value-path-with-and expression.
var entraEmailFilterRe = regexp.MustCompile(`(?i)^\s*emails\s*\[\s*type\s+eq\s+"([^"]*)"\s*\]\s*\.\s*value\s+eq\s+"([^"]*)"\s*$`)

func normalizeEntraUserFilter(r *http.Request) {
	if r.Method != http.MethodGet || !strings.HasSuffix(r.URL.Path, "/Users") {
		return
	}
	q := r.URL.Query()
	rawFilter := q.Get("filter")
	if rawFilter == "" {
		return
	}
	if _, err := scimfilter.ParseFilter([]byte(rawFilter)); err == nil {
		return
	}
	m := entraEmailFilterRe.FindStringSubmatch(rawFilter)
	if m == nil {
		return
	}
	normalized := fmt.Sprintf(`emails[type eq %q and value eq %q]`, m[1], m[2])
	q.Set("filter", normalized)
	r.URL.RawQuery = q.Encode()
}

func scimRouteTemplate(path string) string {
	rest := path
	for _, version := range []string{"v1", "2022-04", "latest"} {
		base := "/api/" + version + "/fleet/scim"
		if strings.HasPrefix(path, base) {
			rest = strings.TrimPrefix(path, base)
			break
		}
	}
	switch {
	case rest == "/Users":
		return "/api/v1/fleet/scim/Users"
	case strings.HasPrefix(rest, "/Users/") && !strings.Contains(strings.TrimPrefix(rest, "/Users/"), "/"):
		return "/api/v1/fleet/scim/Users/:id"
	case rest == "/Groups":
		return "/api/v1/fleet/scim/Groups"
	case strings.HasPrefix(rest, "/Groups/") && !strings.Contains(strings.TrimPrefix(rest, "/Groups/"), "/"):
		return "/api/v1/fleet/scim/Groups/:id"
	case rest == "/Schemas" || strings.HasPrefix(rest, "/Schemas/"):
		return "/api/v1/fleet/scim/Schemas"
	case rest == "/ServiceProviderConfig":
		return "/api/v1/fleet/scim/ServiceProviderConfig"
	case rest == "/ResourceTypes" || strings.HasPrefix(rest, "/ResourceTypes/"):
		return "/api/v1/fleet/scim/ResourceTypes"
	}
	return ""
}

// scimErrorFromError converts a plain Go/datastore error into a SCIM error
// value. The vendored SCIM server expects scimerrors.ScimError values (not
// pointers) returned from resource handlers.
func scimErrorFromError(ctx context.Context, logger *slog.Logger, err error, notFoundID string) scimerrors.ScimError {
	var scimPtr *scimerrors.ScimError
	if errors.As(err, &scimPtr) && scimPtr != nil {
		return *scimPtr
	}
	var scimErr scimerrors.ScimError
	if errors.As(err, &scimErr) {
		return scimErr
	}
	var validationErr *fleet.SCIMValidationError
	if errors.As(err, &validationErr) {
		return scimerrors.ScimError{
			Status:   http.StatusBadRequest,
			ScimType: scimerrors.ScimTypeInvalidValue,
			Detail:   validationErr.Error(),
		}
	}
	type isExister interface{ IsExists() bool }
	var existsErr isExister
	if errors.As(err, &existsErr) && existsErr.IsExists() {
		return scimerrors.ScimErrorUniqueness
	}
	if fleet.IsNotFound(err) {
		if notFoundID != "" {
			return scimerrors.ScimErrorResourceNotFound(notFoundID)
		}
		return scimerrors.ScimError{
			Status: http.StatusNotFound,
			Detail: err.Error(),
		}
	}
	if logger != nil && ctx != nil {
		logger.ErrorContext(ctx, "scim: request failed", "err", err)
	}
	return scimerrors.ScimErrorInternal
}

func invalidValue(detail string) scimerrors.ScimError {
	return scimerrors.ScimError{
		Status:   http.StatusBadRequest,
		ScimType: scimerrors.ScimTypeInvalidValue,
		Detail:   detail,
	}
}

func invalidFilter() scimerrors.ScimError {
	return scimerrors.ScimErrorInvalidFilter
}

func invalidPath() scimerrors.ScimError {
	return scimerrors.ScimErrorInvalidPath
}
