// Package condaccess registers the conditional access SCEP and IdP HTTP
// handlers.
package condaccess

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/Heretek-AI/noosphere/server/config"
	"github.com/Heretek-AI/noosphere/server/fleet"
	scep_depot "github.com/Heretek-AI/noosphere/server/mdm/scep/depot"
	scepserver "github.com/Heretek-AI/noosphere/server/mdm/scep/server"
	"github.com/smallstep/scep"
)

// RegisterSCEP registers the conditional access SCEP server endpoint.
func RegisterSCEP(ctx context.Context, mux *http.ServeMux, storage any, ds fleet.Datastore, logger *slog.Logger, _ *config.FleetConfig) error {
	depot, ok := storage.(scep_depot.Depot)
	if !ok || depot == nil {
		return nil
	}
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	caCerts, caKey, err := depot.CA(nil)
	if err != nil {
		return err
	}
	if len(caCerts) == 0 || caKey == nil {
		return errors.New("conditional access SCEP CA is not configured")
	}
	caCert := caCerts[0]

	baseSigner := scep_depot.NewSigner(depot, scep_depot.WithValidityDays(365))
	signer := scepserver.CSRSignerContextFunc(func(ctx context.Context, m *scep.CSRReqMessage) (*x509.Certificate, error) {
		if m == nil || m.CSR == nil {
			return nil, errors.New("missing certificate request")
		}
		hostUUID := conditionalAccessHostUUID(m.CSR.URIs)
		if hostUUID == "" {
			return nil, errors.New("conditional access certificate request has no host UUID")
		}
		if err := ds.ConsumeConditionalAccessSCEPChallenge(ctx, m.ChallengePassword, hostUUID); err != nil {
			return nil, err
		}
		subject := pkix.Name{
			CommonName:         fleet.ConditionalAccessOktaCertificateCN,
			OrganizationalUnit: append([]string(nil), m.CSR.Subject.OrganizationalUnit...),
		}
		return baseSigner.SignX509CSRWithCallback(m.CSR, subject, func(tmpl *x509.Certificate) {
			tmpl.URIs = append([]*url.URL(nil), m.CSR.URIs...)
			tmpl.KeyUsage = x509.KeyUsageDigitalSignature
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		})
	})

	svc, err := scepserver.NewService(caCert, caKey, signer)
	if err != nil {
		return err
	}
	slogLogger := logger.With("component", "http-condaccess-scep")
	endpoints := scepserver.MakeServerEndpoints(svc)
	endpoints.GetEndpoint = scepserver.EndpointLoggingMiddleware(slogLogger)(endpoints.GetEndpoint)
	endpoints.PostEndpoint = scepserver.EndpointLoggingMiddleware(slogLogger)(endpoints.PostEndpoint)
	handler := scepserver.MakeHTTPHandler(endpoints, svc, slogLogger)
	mux.Handle(fleet.ConditionalAccessSCEPPath, handler)
	mux.Handle(fleet.ConditionalAccessSCEPPath+"/", handler)
	return nil
}

func conditionalAccessHostUUID(uris []*url.URL) string {
	for _, u := range uris {
		if u == nil {
			continue
		}
		raw := u.String()
		for _, prefix := range []string{"urn:device:fleet:uuid:", "urn:device:apple:uuid:"} {
			if uuid, ok := strings.CutPrefix(raw, prefix); ok && uuid != "" {
				return uuid
			}
		}
	}
	return ""
}

// RegisterIdP registers the conditional access identity provider endpoints.
func RegisterIdP(_ *http.ServeMux, _ fleet.Datastore, _ *slog.Logger, _ *config.FleetConfig, _ any) error {
	return nil
}
