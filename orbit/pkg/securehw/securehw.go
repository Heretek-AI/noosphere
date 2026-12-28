// Package securehw provides an abstraction over hardware-backed keys used to
// sign HTTP requests for Fleet host identity certificates.
package securehw

import (
	"crypto"
	"fmt"

	"github.com/rs/zerolog"
)

// ECCAlgorithm identifies the elliptic curve of a hardware-backed key.
type ECCAlgorithm string

const (
	// ECCAlgorithmP256 selects ECDSA with the NIST P-256 curve.
	ECCAlgorithmP256 ECCAlgorithm = "P256"
	// ECCAlgorithmP384 selects ECDSA with the NIST P-384 curve.
	ECCAlgorithmP384 ECCAlgorithm = "P384"
)

// ErrSecureHWUnavailable is returned when secure hardware (for example a TPM
// 2.0 device) cannot be used to hold a private key.
type ErrSecureHWUnavailable struct {
	Reason string
}

func (e ErrSecureHWUnavailable) Error() string {
	if e.Reason != "" {
		return "secure hardware unavailable: " + e.Reason
	}
	return "secure hardware unavailable"
}

// ErrKeyNotFound is returned when no previously stored key exists in secure
// hardware.
type ErrKeyNotFound struct {
	Reason string
}

func (e ErrKeyNotFound) Error() string {
	if e.Reason != "" {
		return "secure hardware key not found: " + e.Reason
	}
	return "secure hardware key not found"
}

// CryptoSigner is a crypto.Signer backed by secure hardware that knows which
// ECC algorithm its key uses, so callers can pick the matching HTTP signature
// algorithm.
type CryptoSigner interface {
	crypto.Signer
	ECCAlgorithm() ECCAlgorithm
}

// Key is a private key held by secure hardware.
type Key interface {
	// Public returns the public key corresponding to the hardware-backed key.
	Public() (crypto.PublicKey, error)
	// HTTPSigner returns a signer usable for HTTP message signing.
	HTTPSigner() (CryptoSigner, error)
	// Close releases any resources held by the key.
	Close() error
}

// SecureHW represents a secure hardware device that stores private keys.
type SecureHW interface {
	// LoadKey loads the existing hardware-backed key.
	LoadKey() (Key, error)
	// Close releases any resources held by the device.
	Close() error
}

// New initializes a secure hardware device rooted at rootDir.
//
// This MIT-clean build does not include a hardware-backed key backend, so it
// always reports ErrSecureHWUnavailable.
func New(rootDir string, logger zerolog.Logger) (SecureHW, error) {
	return nil, fmt.Errorf("initialize secure hardware in %q: %w", rootDir, ErrSecureHWUnavailable{
		Reason: "no hardware-backed key backend is available in this build",
	})
}
