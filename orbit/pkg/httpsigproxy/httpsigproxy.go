// Package httpsigproxy provides a localhost TLS proxy that signs requests
// forwarded to Fleet with HTTP message signatures.
package httpsigproxy

import (
	"errors"
	"net/url"

	httpsig "github.com/remitly-oss/httpsig-go"
)

// Proxy is a localhost TLS proxy targeting a Fleet server. It is created by
// NewProxy.
type Proxy struct {
	// ParsedURL is the localhost URL osquery should use to reach the proxy.
	ParsedURL *url.URL
	// CertificatePath is the path to the proxy's server certificate.
	CertificatePath string
	// ClientCertificatePath is the path to the client certificate osquery uses.
	ClientCertificatePath string
	// ClientKeyPath is the path to the client key osquery uses.
	ClientKeyPath string
}

// NewProxy creates a localhost TLS proxy that signs proxied requests with
// signer before forwarding them to fleetURL.
//
// The HTTP signature proxy backend is not implemented in this MIT-clean build,
// so NewProxy currently reports an error.
func NewProxy(proxyDirectory, fleetURL, fleetCertificate string, insecure bool, signer *httpsig.Signer) (*Proxy, error) {
	return nil, errors.New("httpsigproxy: HTTP signature proxy is not implemented in this build")
}

// Serve runs the proxy until it is closed.
func (p *Proxy) Serve() error {
	return errors.New("httpsigproxy: HTTP signature proxy is not implemented in this build")
}

// Close shuts down the proxy and releases its resources.
func (p *Proxy) Close() error {
	return nil
}
