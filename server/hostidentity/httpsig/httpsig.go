// Package httpsig verifies host identity HTTP message signatures for agent
// enrollment and authenticated agent endpoints. This MIT-clean implementation
// provides the context plumbing and endpoint classification; full RFC 9421
// signature verification is rebuilt in the host identity milestone.
package httpsig

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/Heretek-AI/noosphere/server/fleet"
	"github.com/Heretek-AI/noosphere/server/hostidentity/types"
)

type contextKey int

const hostIdentityKey contextKey = iota

// NewContext stores the host identity certificate extracted from a verified
// HTTP message signature on the request context.
func NewContext(ctx context.Context, cert types.HostIdentityCertificate) context.Context {
	return context.WithValue(ctx, hostIdentityKey, cert)
}

// FromContext returns the host identity certificate attached to ctx, if any.
func FromContext(ctx context.Context) (types.HostIdentityCertificate, bool) {
	cert, ok := ctx.Value(hostIdentityKey).(types.HostIdentityCertificate)
	return cert, ok
}

// IsSigAuthEndpoint reports whether path is an agent endpoint that may be
// authenticated with a host identity HTTP message signature.
func IsSigAuthEndpoint(path string) bool {
	prefixes := []string{
		"/osquery/",
		"/api/osquery/",
		"/api/fleet/orbit/",
		"/api/v1/fleet/certificate_authorities/",
		"/api/v1/fleet/mdm/",
	}
	for _, prefix := range prefixes {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

// Middleware returns an HTTP middleware that verifies host identity message
// signatures on requests when requireSignature is enabled. Until the
// clean-room verifier ships, the middleware passes requests through so agents
// fall back to their existing authentication mechanisms.
func Middleware(_ fleet.Datastore, _ bool, _ *slog.Logger) (func(http.Handler) http.Handler, error) {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r)
		})
	}, nil
}

// VerifyHostIdentity confirms that the request's host identity certificate
// matches the host it claims to authenticate as.
func VerifyHostIdentity(ctx context.Context, _ fleet.Datastore, host *fleet.Host) error {
	cert, ok := FromContext(ctx)
	if !ok {
		return errors.New("missing host identity HTTP message signature")
	}
	if host == nil {
		return errors.New("nil host for host identity verification")
	}
	if cert.HostID == nil || *cert.HostID != host.ID {
		return errors.New("host identity certificate does not match host")
	}
	return nil
}
