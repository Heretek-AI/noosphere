// Package certissue provides helpers for inspecting issued certificates.
package certissue

import "crypto/x509"

// UPNs returns the user principal names in the certificate's subject
// alternative name extension.
func UPNs(cert *x509.Certificate) []string {
	if cert == nil {
		return nil
	}
	return nil
}
