// Package scep provides helpers for checking keys associated with SCEP-issued
// certificates.
package scep

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"fmt"
)

// PublicKeysEqual reports whether pub1 and pub2 are the same ECDSA or RSA
// public key.
func PublicKeysEqual(pub1, pub2 any) (bool, error) {
	switch k1 := pub1.(type) {
	case *ecdsa.PublicKey:
		k2, ok := pub2.(*ecdsa.PublicKey)
		if !ok {
			return false, nil
		}
		if k1 == nil || k2 == nil {
			return k1 == k2, nil
		}
		return k1.Equal(k2), nil
	case ecdsa.PublicKey:
		k2, ok := pub2.(ecdsa.PublicKey)
		if !ok {
			if k2ptr, ok := pub2.(*ecdsa.PublicKey); ok && k2ptr != nil {
				return k1.Equal(k2ptr), nil
			}
			return false, nil
		}
		return k1.Equal(&k2), nil
	case *rsa.PublicKey:
		k2, ok := pub2.(*rsa.PublicKey)
		if !ok {
			return false, nil
		}
		if k1 == nil || k2 == nil {
			return k1 == k2, nil
		}
		return k1.Equal(k2), nil
	case rsa.PublicKey:
		k2, ok := pub2.(rsa.PublicKey)
		if !ok {
			if k2ptr, ok := pub2.(*rsa.PublicKey); ok && k2ptr != nil {
				return k1.Equal(k2ptr), nil
			}
			return false, nil
		}
		return k1.Equal(&k2), nil
	default:
		return false, fmt.Errorf("unsupported public key type %T", pub1)
	}
}
