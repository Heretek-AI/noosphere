// Package types holds the MIT-clean host identity certificate model. It
// replaces the deleted proprietary package at the same functionality level
// needed by the datastore and enrollment paths; the full host identity flow is
// rebuilt from public specifications in later milestones.
package types

import (
	"crypto/ecdsa"
	"crypto/x509"
	"errors"
	"time"
)

// HostIdentityCertificate mirrors the host_identity_scep_certificates row used
// to authenticate agent enrollment and HTTP message signatures.
type HostIdentityCertificate struct {
	SerialNumber  uint64    `db:"serial" json:"serial"`
	HostID        *uint     `db:"host_id" json:"host_id,omitempty"`
	CommonName    string    `db:"name" json:"common_name"`
	NotValidAfter time.Time `db:"not_valid_after" json:"not_valid_after"`
	PublicKeyRaw  []byte    `db:"public_key_raw" json:"public_key_raw"`
	CreatedAt     time.Time `db:"created_at" json:"created_at"`
	Revoked       bool      `db:"revoked" json:"revoked"`
}

// UnmarshalPublicKey parses PublicKeyRaw as a PKIX-encoded ECDSA public key.
func (c *HostIdentityCertificate) UnmarshalPublicKey() (*ecdsa.PublicKey, error) {
	if len(c.PublicKeyRaw) == 0 {
		return nil, errors.New("empty host identity public key")
	}
	key, err := x509.ParsePKIXPublicKey(c.PublicKeyRaw)
	if err != nil {
		return nil, err
	}
	ecKey, ok := key.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("host identity public key is not ECDSA")
	}
	return ecKey, nil
}

// CreateECDSAPublicKeyRaw encodes a public key in PKIX form.
func CreateECDSAPublicKeyRaw(pub *ecdsa.PublicKey) ([]byte, error) {
	if pub == nil {
		return nil, errors.New("nil ECDSA public key")
	}
	return x509.MarshalPKIXPublicKey(pub)
}
