// Package depot provides the conditional access SCEP certificate depot.
package depot

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/url"
	"strings"
	"sync"

	"github.com/Heretek-AI/noosphere/server/config"
	"github.com/Heretek-AI/noosphere/server/fleet"
	scep_depot "github.com/Heretek-AI/noosphere/server/mdm/scep/depot"
	"github.com/jmoiron/sqlx"
)

type depot struct {
	db *sqlx.DB
	ds fleet.Datastore

	mu sync.Mutex
}

var _ scep_depot.Depot = (*depot)(nil)

// NewConditionalAccessSCEPDepot returns a SCEP depot backed by Fleet's
// datastore for its own conditional access CA and issued certificates.
func NewConditionalAccessSCEPDepot(primary any, ds fleet.Datastore, _ *slog.Logger, _ *config.FleetConfig) (scep_depot.Depot, error) {
	db, ok := primary.(*sqlx.DB)
	if !ok || db == nil {
		return nil, errors.New("conditional access SCEP depot requires a SQL database")
	}
	if ds == nil {
		return nil, errors.New("conditional access SCEP depot requires a datastore")
	}
	return &depot{db: db, ds: ds}, nil
}

func (d *depot) ensureCA(ctx context.Context) (*x509.Certificate, *rsa.PrivateKey, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	names := []fleet.MDMAssetName{fleet.MDMAssetConditionalAccessCACert, fleet.MDMAssetConditionalAccessCAKey}
	assets, err := d.ds.GetAllMDMConfigAssetsByName(ctx, names, nil)
	if err == nil {
		if cert, key, parseErr := parseCA(assets); parseErr == nil {
			return cert, key, nil
		}
	} else if !fleet.IsNotFound(err) {
		// A partial result (one of the pair exists) returns a non-empty map;
		// regenerate both below so the certificate and key always match. Other
		// errors are real datastore failures.
		if len(assets) == 0 {
			return nil, nil, fmt.Errorf("load conditional access SCEP CA assets: %w", err)
		}
	}

	cert, key, err := scep_depot.NewSCEPCACertKey()
	if err != nil {
		return nil, nil, fmt.Errorf("generate conditional access SCEP CA: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	newAssets := []fleet.MDMConfigAsset{
		{Name: fleet.MDMAssetConditionalAccessCACert, Value: certPEM},
		{Name: fleet.MDMAssetConditionalAccessCAKey, Value: keyPEM},
	}
	if err := d.ds.ReplaceMDMConfigAssets(ctx, newAssets, nil); err != nil {
		return nil, nil, fmt.Errorf("store conditional access SCEP CA assets: %w", err)
	}
	return cert, key, nil
}

func parseCA(assets map[fleet.MDMAssetName]fleet.MDMConfigAsset) (*x509.Certificate, *rsa.PrivateKey, error) {
	certAsset, okCert := assets[fleet.MDMAssetConditionalAccessCACert]
	keyAsset, okKey := assets[fleet.MDMAssetConditionalAccessCAKey]
	if !okCert || !okKey {
		return nil, nil, errors.New("missing conditional access SCEP CA asset")
	}
	certBlock, _ := pem.Decode(certAsset.Value)
	if certBlock == nil {
		return nil, nil, errors.New("decoding conditional access SCEP CA certificate")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parsing conditional access SCEP CA certificate: %w", err)
	}
	keyBlock, _ := pem.Decode(keyAsset.Value)
	if keyBlock == nil {
		return nil, nil, errors.New("decoding conditional access SCEP CA key")
	}
	if key, err := x509.ParsePKCS1PrivateKey(keyBlock.Bytes); err == nil {
		return cert, key, nil
	}
	keyAny, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parsing conditional access SCEP CA key: %w", err)
	}
	key, ok := keyAny.(*rsa.PrivateKey)
	if !ok {
		return nil, nil, errors.New("conditional access SCEP CA key is not RSA")
	}
	return cert, key, nil
}

// CA returns the conditional access CA certificate and key, creating and
// storing a new pair on first use.
func (d *depot) CA(_ []byte) ([]*x509.Certificate, *rsa.PrivateKey, error) {
	cert, key, err := d.ensureCA(context.Background())
	if err != nil {
		return nil, nil, err
	}
	return []*x509.Certificate{cert}, key, nil
}

// Serial reserves the next certificate serial number.
func (d *depot) Serial() (*big.Int, error) {
	res, err := d.db.ExecContext(context.Background(), `INSERT INTO conditional_access_scep_serials () VALUES ()`)
	if err != nil {
		return nil, fmt.Errorf("reserve conditional access certificate serial: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, fmt.Errorf("read conditional access certificate serial: %w", err)
	}
	return big.NewInt(id), nil
}

func hostUUIDFromURIs(uris []*url.URL) string {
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

// Put records an issued certificate for the host named in its SAN URI.
func (d *depot) Put(cn string, crt *x509.Certificate) error {
	if crt == nil {
		return errors.New("nil certificate")
	}
	hostUUID := hostUUIDFromURIs(crt.URIs)
	if hostUUID == "" {
		return errors.New("conditional access certificate has no host UUID SAN")
	}
	ctx := context.Background()
	var hostID uint
	if err := sqlx.GetContext(ctx, d.db, &hostID, `SELECT id FROM hosts WHERE uuid = ?`, hostUUID); err != nil {
		return fmt.Errorf("find host for conditional access certificate: %w", err)
	}
	if cn == "" {
		cn = crt.Subject.CommonName
	}
	if len(cn) > 64 {
		cn = cn[:64]
	}
	serial := crt.SerialNumber.Uint64()
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: crt.Raw})
	_, err := d.db.ExecContext(ctx, `
		INSERT INTO conditional_access_scep_certificates
			(serial, host_id, name, not_valid_before, not_valid_after, certificate_pem)
		VALUES (?, ?, ?, ?, ?, ?)`,
		serial, hostID, cn, crt.NotBefore, crt.NotAfter, string(certPEM),
	)
	if err != nil {
		return fmt.Errorf("record conditional access certificate: %w", err)
	}
	return nil
}

// HasCN reports whether a certificate with the given CN already exists in the
// depot. Conditional access certificates are uniquely identified by serial, so
// this is not used for issuance.
func (d *depot) HasCN(string, int, *x509.Certificate, bool) (bool, error) {
	return false, nil
}
