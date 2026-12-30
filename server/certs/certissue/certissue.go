// Package certissue provides helpers for inspecting issued certificates.
package certissue

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
)

var (
	oidSubjectAltName = asn1.ObjectIdentifier{2, 5, 29, 17}
	oidUserPrincipal  = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3}
)

// UPNs returns the user principal names in the certificate's subject
// alternative name extension. User principal names are carries in the
// Microsoft OtherName SAN entry (OID 1.3.6.1.4.1.311.20.2.3).
func UPNs(cert *x509.Certificate) []string {
	if cert == nil {
		return nil
	}
	return UPNsFromExtensions(cert.Extensions)
}

// SerialNumber formats a certificate's serial number as the 40-character
// zero-padded lowercase hex string Fleet stores for managed certificates.
func SerialNumber(cert *x509.Certificate) string {
	if cert == nil || cert.SerialNumber == nil {
		return ""
	}
	return fmt.Sprintf("%040s", cert.SerialNumber.Text(16))
}

// CSRUPNs returns the requested user principal names in a certificate request's
// extension request attributes.
func CSRUPNs(csr *x509.CertificateRequest) []string {
	if csr == nil {
		return nil
	}
	return UPNsFromExtensions(csr.Extensions)
}

// UPNsFromExtensions returns the user principal names in the subject
// alternative name extension among exts.
func UPNsFromExtensions(exts []pkix.Extension) []string {
	var out []string
	for _, ext := range exts {
		if !ext.Id.Equal(oidSubjectAltName) {
			continue
		}
		var seq asn1.RawValue
		if _, err := asn1.Unmarshal(ext.Value, &seq); err != nil {
			continue
		}
		rest := seq.Bytes
		for len(rest) > 0 {
			var gn asn1.RawValue
			var err error
			rest, err = asn1.Unmarshal(rest, &gn)
			if err != nil {
				break
			}
			if gn.Class != asn1.ClassContextSpecific || gn.Tag != 0 {
				continue
			}
			// AnotherName ::= SEQUENCE { type-id OBJECT IDENTIFIER, value [0] EXPLICIT ANY }
			// GeneralName otherName is [0] IMPLICIT AnotherName, so gn.Bytes holds
			// the OID followed by the explicit [0] value.
			var oid asn1.ObjectIdentifier
			remaining, err := asn1.Unmarshal(gn.Bytes, &oid)
			if err != nil || !oid.Equal(oidUserPrincipal) {
				continue
			}
			var explicit asn1.RawValue
			if _, err := asn1.Unmarshal(remaining, &explicit); err != nil {
				continue
			}
			var value asn1.RawValue
			if _, err := asn1.Unmarshal(explicit.Bytes, &value); err != nil {
				continue
			}
			if len(value.Bytes) > 0 {
				out = append(out, string(value.Bytes))
			}
		}
	}
	return out
}
