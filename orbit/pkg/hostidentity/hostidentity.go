// Package hostidentity manages a Fleet-managed host identity certificate and
// its hardware-backed signing key.
package hostidentity

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/Heretek-AI/noosphere/orbit/pkg/securehw"
	"github.com/rs/zerolog"
)

// Credentials holds a host identity certificate and its corresponding private
// key handle stored in secure hardware.
type Credentials struct {
	// Certificate holds the public certificate issued via SCEP.
	Certificate *x509.Certificate
	// SecureHWKey holds the private key protected by secure hardware.
	SecureHWKey securehw.Key
	// CertificatePath is the file path to the public certificate issued via SCEP.
	CertificatePath string
	// SecureHW is the secure hardware device holding the key.
	SecureHW securehw.SecureHW
}

// Close releases key resources.
func (c *Credentials) Close() {
	if c == nil {
		return
	}
	if c.SecureHWKey != nil {
		_ = c.SecureHWKey.Close()
	}
	if c.SecureHW != nil {
		_ = c.SecureHW.Close()
	}
}

// Setup obtains or loads the Fleet-managed host identity credentials.
//
// The secure hardware-backed certificate enrollment flow is not implemented in
// this MIT-clean build, so Setup reports that secure hardware is unavailable.
func Setup(
	ctx context.Context,
	rootDir string,
	scepURL string,
	enrollSecret string,
	commonName string,
	fleetCertificate string,
	insecure bool,
	logger zerolog.Logger,
	onRestart func(reason string),
) (*Credentials, error) {
	_, err := securehw.New(rootDir, logger)
	if err != nil {
		return nil, fmt.Errorf("host identity setup unavailable: %w", err)
	}
	return nil, errors.New("host identity setup unavailable")
}
