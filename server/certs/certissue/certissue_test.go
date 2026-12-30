package certissue

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSerialNumber(t *testing.T) {
	cert := &x509.Certificate{SerialNumber: big.NewInt(0x30f58cf7f7e868da)}
	require.Equal(t, "00000000000000000000000030f58cf7f7e868da", SerialNumber(cert))
	require.Empty(t, SerialNumber(nil))
}

func TestUPNs(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	oidSAN := asn1.ObjectIdentifier{2, 5, 29, 17}
	oidUPN := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3}
	valueDER, err := asn1.MarshalWithParams("user@example.com", "utf8")
	require.NoError(t, err)
	explicit := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: valueDER}
	explicitDER, err := asn1.Marshal(explicit)
	require.NoError(t, err)
	oidDER, err := asn1.Marshal(oidUPN)
	require.NoError(t, err)
	content := append(append([]byte{}, oidDER...), explicitDER...)
	names := []asn1.RawValue{
		{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: content},
	}
	sanValue, err := asn1.Marshal(names)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		ExtraExtensions: []pkix.Extension{
			{Id: oidSAN, Value: sanValue},
		},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	require.Equal(t, []string{"user@example.com"}, UPNs(cert))
	require.Nil(t, UPNs(nil))
}
