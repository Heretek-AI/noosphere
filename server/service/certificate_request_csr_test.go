package service

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"testing"

	"github.com/Heretek-AI/noosphere/server/mdm/scep/x509util"
	"github.com/stretchr/testify/require"
)

func testUPNGeneralName(value string) asn1.RawValue {
	oidDER, err := asn1.Marshal(oidUPN)
	if err != nil {
		panic(err)
	}
	valueDER, err := asn1.MarshalWithParams(value, "utf8")
	if err != nil {
		panic(err)
	}
	explicit := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: valueDER}
	explicitDER, err := asn1.Marshal(explicit)
	if err != nil {
		panic(err)
	}
	return asn1.RawValue{
		Class:      asn1.ClassContextSpecific,
		Tag:        0,
		IsCompound: true,
		Bytes:      append(append([]byte{}, oidDER...), explicitDER...),
	}
}

func testSANExtension(entries ...asn1.RawValue) pkix.Extension {
	value, err := asn1.Marshal(entries)
	if err != nil {
		panic(err)
	}
	return pkix.Extension{Id: oidSubjectAltName, Value: value}
}

func testEmailGeneralName(value string) asn1.RawValue {
	return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, Bytes: []byte(value)}
}

func testCSRDER(t *testing.T, key crypto.Signer, subject pkix.Name, extras []pkix.Extension, challenge string) []byte {
	t.Helper()
	der, err := x509util.CreateCertificateRequest(rand.Reader, &x509util.CertificateRequest{
		CertificateRequest: x509.CertificateRequest{
			Subject:         subject,
			ExtraExtensions: extras,
		},
		ChallengePassword: challenge,
	}, key)
	require.NoError(t, err)
	return der
}

func TestParseRequestCertificateCSR(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der := testCSRDER(t, key, pkix.Name{CommonName: "host.example.com"},
		[]pkix.Extension{testSANExtension(testUPNGeneralName("alice@example.com"), testEmailGeneralName("alice@example.com"))}, "challenge-value")

	for name, raw := range map[string]string{
		"pem":        string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})),
		"legacy pem": string(pem.EncodeToMemory(&pem.Block{Type: "NEW CERTIFICATE REQUEST", Bytes: der})),
		"base64":     base64.StdEncoding.EncodeToString(der),
		"raw der":    string(der),
		"two pems":   string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})) + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})),
	} {
		t.Run(name, func(t *testing.T) {
			parsed, err := parseRequestCertificate(raw)
			require.NoError(t, err)
			require.Equal(t, []string{"alice@example.com"}, parsed.Emails)
			require.Equal(t, []string{"alice@example.com"}, parsed.UPNs)
			require.Equal(t, 2, parsed.SubjectAltNameCount)
			require.Equal(t, 1, parsed.ExtensionReqs)
		})
	}

	t.Run("multiple UPNs rejected", func(t *testing.T) {
		bad := testCSRDER(t, key, pkix.Name{CommonName: "x"},
			[]pkix.Extension{testSANExtension(testUPNGeneralName("a@example.com"), testUPNGeneralName("b@example.com"))}, "")
		_, err := parseRequestCertificate(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: bad})))
		require.ErrorContains(t, err, "more than one user principal name")
	})

	t.Run("constructed email SAN rejected", func(t *testing.T) {
		bad := testCSRDER(t, key, pkix.Name{CommonName: "x"},
			[]pkix.Extension{testSANExtension(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: []byte("alice@example.com")})}, "")
		_, err := parseRequestCertificate(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: bad})))
		require.Error(t, err)
	})

	t.Run("empty rejected", func(t *testing.T) {
		_, err := parseRequestCertificate(" ")
		require.ErrorContains(t, err, "required")
	})
}

type testRawCSRAttribute struct {
	Type   asn1.ObjectIdentifier
	Values []asn1.RawValue `asn1:"set"`
}

type testRawCSRInfo struct {
	Version    int
	Subject    pkix.RDNSequence
	PublicKey  asn1.RawValue
	Attributes []testRawCSRAttribute `asn1:"optional,tag:0"`
}

type testRawCSR struct {
	Info             testRawCSRInfo
	SigningAlgorithm pkix.AlgorithmIdentifier
	Signature        asn1.BitString
}

func testRawCSRWithAttributes(t *testing.T, baseDER []byte, attrs []testRawCSRAttribute) []byte {
	t.Helper()
	var env testRawCSR
	rest, err := asn1.Unmarshal(baseDER, &env)
	require.NoError(t, err)
	require.Empty(t, rest)
	env.Info.Attributes = attrs
	der, err := asn1.Marshal(env)
	require.NoError(t, err)
	return der
}

func TestParseRequestCertificateCSRStrictDER(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	baseDER := testCSRDER(t, key, pkix.Name{CommonName: "host"}, nil, "")
	extensionsValue, err := asn1.Marshal([]pkix.Extension{testSANExtension(testUPNGeneralName("alice@example.com"))})
	require.NoError(t, err)
	extReqAttr := testRawCSRAttribute{
		Type:   oidExtensionRequest,
		Values: []asn1.RawValue{{FullBytes: extensionsValue}},
	}

	parsePEM := func(der []byte) (*parsedCertificateRequest, error) {
		return parseRequestCertificate(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})))
	}

	t.Run("signature is verified", func(t *testing.T) {
		bad := append([]byte(nil), baseDER...)
		bad[len(bad)-1] ^= 0x01
		_, err := parsePEM(bad)
		require.ErrorContains(t, err, "signature is invalid")
	})

	t.Run("Microsoft extension request attribute rejected", func(t *testing.T) {
		der := testRawCSRWithAttributes(t, baseDER, []testRawCSRAttribute{{
			Type:   oidMicrosoftExtRequest,
			Values: []asn1.RawValue{{FullBytes: extensionsValue}},
		}})
		_, err := parsePEM(der)
		require.ErrorContains(t, err, "Microsoft extension request")
	})

	t.Run("Microsoft enrollment attributes rejected", func(t *testing.T) {
		der := testRawCSRWithAttributes(t, baseDER, []testRawCSRAttribute{{
			Type:   oidMicrosoftNameValuePairs,
			Values: []asn1.RawValue{{FullBytes: []byte{0x30, 0x00}}},
		}})
		_, err := parsePEM(der)
		require.ErrorContains(t, err, "Microsoft enrollment")
	})

	t.Run("CMC ChangeSubjectName rejected", func(t *testing.T) {
		der := testRawCSRWithAttributes(t, baseDER, []testRawCSRAttribute{{
			Type:   oidCMCChangeSubjectName,
			Values: []asn1.RawValue{{FullBytes: []byte{0x30, 0x00}}},
		}})
		_, err := parsePEM(der)
		require.ErrorContains(t, err, "ChangeSubjectName")
	})

	t.Run("duplicate extension request rejected", func(t *testing.T) {
		der := testRawCSRWithAttributes(t, baseDER, []testRawCSRAttribute{extReqAttr, extReqAttr})
		_, err := parsePEM(der)
		require.Error(t, err)
	})

	t.Run("non-DER attribute value rejected", func(t *testing.T) {
		// An IA5String "abcdef" encoded with a non-minimal long-form length.
		nonMinimal := []byte{0x16, 0x81, 0x06, 'a', 'b', 'c', 'd', 'e', 'f'}
		der := testRawCSRWithAttributes(t, baseDER, []testRawCSRAttribute{{
			Type:   asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 7},
			Values: []asn1.RawValue{{FullBytes: nonMinimal}},
		}})
		_, err := parsePEM(der)
		require.Error(t, err)
	})

	t.Run("data after SAN sequence rejected", func(t *testing.T) {
		sanValue, err := asn1.Marshal([]asn1.RawValue{testUPNGeneralName("alice@example.com")})
		require.NoError(t, err)
		badSAN := append(append([]byte(nil), sanValue...), 0x05, 0x00)
		badCSR := testCSRDER(t, key, pkix.Name{CommonName: "host"},
			[]pkix.Extension{{Id: oidSubjectAltName, Value: badSAN}}, "")
		_, err = parsePEM(badCSR)
		require.Error(t, err)
	})

	t.Run("extension padding data rejected", func(t *testing.T) {
		padded := append(append([]byte(nil), extensionsValue...), 0x05, 0x00)
		der := testRawCSRWithAttributes(t, baseDER, []testRawCSRAttribute{{
			Type:   oidExtensionRequest,
			Values: []asn1.RawValue{{FullBytes: padded}},
		}})
		_, err := parsePEM(der)
		require.Error(t, err)
	})
}

func TestUPNMatches(t *testing.T) {
	require.True(t, UPNMatches("bob@example.com", "bob@example.com"))
	require.True(t, UPNMatches("BOB", "bob@example.com"))
	require.True(t, UPNMatches("BOB@EXAMPLE.COM", "bob@example.com"))
	require.False(t, UPNMatches("alice", "bob@example.com"))
	require.True(t, UPNMatches("bob", "bob"))
	require.True(t, UPNMatches("bob", "bob@"))
}

func TestValidateGoogleCASCSR(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	upn := "alice@example.com"
	valid := testCSRDER(t, key, pkix.Name{CommonName: "CustomerUserNetworkAccess:" + upn},
		[]pkix.Extension{testSANExtension(testUPNGeneralName(upn))}, "")
	parsed, err := parseRequestCertificate(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: valid})))
	require.NoError(t, err)
	require.NoError(t, validateGoogleCASCSR(parsed))

	for name, mutate := range map[string]func(*parsedCertificateRequest){
		"extra email": func(p *parsedCertificateRequest) { p.SubjectAltNameCount = 2 },
		"no upn":      func(p *parsedCertificateRequest) { p.UPNs = nil },
		"other ext": func(p *parsedCertificateRequest) {
			p.Extensions = append(p.Extensions, pkix.Extension{Id: asn1.ObjectIdentifier{1, 2, 3}})
		},
		"bad subject": func(p *parsedCertificateRequest) {
			p.Subject = pkix.RDNSequence{{{Type: asn1.ObjectIdentifier{2, 5, 4, 6}, Value: "US"}}}
		},
		"bad cn": func(p *parsedCertificateRequest) {
			p.Subject = pkix.RDNSequence{{{Type: oidCommonName, Value: "not-the-upn"}}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			copy := *parsed
			mutate(&copy)
			require.Error(t, validateGoogleCASCSR(&copy))
		})
	}
}
