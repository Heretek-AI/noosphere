package service

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"unicode/utf8"
)

var (
	oidExtensionRequest        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 14}
	oidSubjectAltName          = asn1.ObjectIdentifier{2, 5, 29, 17}
	oidCommonName              = asn1.ObjectIdentifier{2, 5, 4, 3}
	oidUPN                     = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3}
	oidMicrosoftExtRequest     = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 1, 14}
	oidMicrosoftNameValuePairs = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 13, 2, 1}
	oidCMCChangeSubjectName    = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 7, 36}
)

type csrAttributeASN1 struct {
	Type   asn1.ObjectIdentifier
	Values []asn1.RawValue `asn1:"set"`
}

type csrInfoASN1 struct {
	Version    int
	Subject    pkix.RDNSequence
	PublicKey  asn1.RawValue
	Attributes []csrAttributeASN1 `asn1:"optional,tag:0"`
}

type csrEnvelopeASN1 struct {
	Info             csrInfoASN1
	SigningAlgorithm pkix.AlgorithmIdentifier
	Signature        asn1.BitString
}

// parsedCertificateRequest is a CSR plus the identity and requested-extension
// fields Fleet reads from it. Parsing is deliberately strict so the CA and
// Fleet cannot disagree about what the CSR says.
type parsedCertificateRequest struct {
	Request *x509.CertificateRequest

	Emails              []string
	UPNs                []string
	SubjectAltNameCount int

	Subject       pkix.RDNSequence
	Extensions    []pkix.Extension
	ExtensionReqs int
}

// UPNMatches reports whether upn names email or its complete local part,
// compared case-insensitively.
func UPNMatches(upn, email string) bool {
	if strings.EqualFold(upn, email) {
		return true
	}
	local, _, ok := strings.Cut(email, "@")
	return ok && local != "" && strings.EqualFold(upn, local)
}

// parseRequestCertificateCSR keeps the original helper contract for callers
// that only need the parsed x509 request.
func parseRequestCertificateCSR(raw string) (*x509.CertificateRequest, error) {
	parsed, err := parseRequestCertificate(raw)
	if err != nil {
		return nil, err
	}
	return parsed.Request, nil
}

func parseRequestCertificate(raw string) (*parsedCertificateRequest, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errors.New("A certificate signing request is required.")
	}

	var der []byte
	if block, _ := pem.Decode([]byte(strings.TrimSpace(raw))); block != nil {
		der = block.Bytes
	} else if decoded, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(raw), "")); err == nil && len(decoded) > 0 && decoded[0] == 0x30 {
		der = decoded
	} else {
		// Do not TrimSpace raw DER: a valid binary DER value can end in a
		// byte that TrimSpace would strip.
		der = []byte(raw)
	}

	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, fmt.Errorf("the certificate signing request is invalid: %w", err)
	}
	// Go's x509 parser is intentionally lenient about some BER encodings and
	// ignores attributes it doesn't know. A CA may read those differently, so
	// require the whole request and every attribute to be exact DER.
	if err := validateExactDER(der); err != nil {
		return nil, fmt.Errorf("the certificate signing request is not valid DER: %w", err)
	}

	var env csrEnvelopeASN1
	rest, err := asn1.Unmarshal(der, &env)
	if err != nil {
		return nil, fmt.Errorf("the certificate signing request is invalid: %w", err)
	}
	if len(rest) != 0 {
		return nil, errors.New("the certificate signing request has trailing data")
	}
	canonical, err := asn1.Marshal(env)
	if err != nil {
		return nil, fmt.Errorf("the certificate signing request is invalid: %w", err)
	}
	if !bytes.Equal(canonical, der) {
		return nil, errors.New("the certificate signing request is not canonical DER")
	}

	// Also require the embedded public key info to be canonical DER: asn1
	// keeps RawValue fields byte-for-byte, so the comparison above does not
	// inspect inside it.
	if err := validateExactDER(env.Info.PublicKey.FullBytes); err != nil {
		return nil, fmt.Errorf("the certificate signing request public key is not valid DER: %w", err)
	}
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	rest, err = asn1.Unmarshal(env.Info.PublicKey.FullBytes, &spki)
	if err != nil || len(rest) != 0 {
		return nil, errors.New("the certificate signing request public key is invalid")
	}
	spkiCanonical, err := asn1.Marshal(spki)
	if err != nil || !bytes.Equal(spkiCanonical, env.Info.PublicKey.FullBytes) {
		return nil, errors.New("the certificate signing request public key is not canonical DER")
	}

	if rsaKey, ok := csr.PublicKey.(*rsa.PublicKey); ok && rsaKey.N.BitLen() > 8192 {
		return nil, errors.New("the certificate signing request RSA key is larger than 8192 bits")
	}

	parsed := &parsedCertificateRequest{
		Request: csr,
		Subject: env.Info.Subject,
	}

	seenExtensionRequest := false
	seenExtensions := make(map[string]struct{})
	seenSAN := false

	for _, attr := range env.Info.Attributes {
		// The typed decode above only reads one value per field Go knows;
		// checking the re-encoded attributes is handled by the envelope
		// comparison, while this check validates every value's DER form.
		for _, value := range attr.Values {
			if err := validateExactDER(value.FullBytes); err != nil {
				return nil, fmt.Errorf("the certificate signing request attribute %s is not valid DER: %w", attr.Type, err)
			}
		}

		switch {
		case attr.Type.Equal(oidMicrosoftExtRequest):
			return nil, errors.New("the certificate signing request uses the unsupported Microsoft extension request attribute")
		case attr.Type.Equal(oidMicrosoftNameValuePairs):
			return nil, errors.New("the certificate signing request uses the unsupported Microsoft enrollment request attributes")
		case attr.Type.Equal(oidCMCChangeSubjectName):
			return nil, errors.New("the certificate signing request uses the unsupported CMC ChangeSubjectName attribute")
		case attr.Type.Equal(oidExtensionRequest):
			if seenExtensionRequest {
				return nil, errors.New("the certificate signing request has more than one extension request attribute")
			}
			seenExtensionRequest = true
			parsed.ExtensionReqs++
			if len(attr.Values) != 1 {
				return nil, errors.New("the certificate signing request extension request must have exactly one value")
			}
			var extensions []pkix.Extension
			rest, err := asn1.Unmarshal(attr.Values[0].FullBytes, &extensions)
			if err != nil || len(rest) != 0 {
				return nil, errors.New("the certificate signing request extension request is invalid")
			}
			extensionsCanonical, err := asn1.Marshal(extensions)
			if err != nil || !bytes.Equal(extensionsCanonical, attr.Values[0].FullBytes) {
				return nil, errors.New("the certificate signing request extension request is not canonical DER")
			}
			for _, ext := range extensions {
				oidStr := ext.Id.String()
				if _, ok := seenExtensions[oidStr]; ok {
					return nil, fmt.Errorf("the certificate signing request requests duplicate extension %s", ext.Id)
				}
				seenExtensions[oidStr] = struct{}{}
				if ext.Id.Equal(oidSubjectAltName) {
					if seenSAN {
						return nil, errors.New("the certificate signing request has more than one subject alternative name extension")
					}
					seenSAN = true
					emails, upns, count, err := parseCSRSANExtension(ext.Value)
					if err != nil {
						return nil, err
					}
					parsed.Emails = emails
					parsed.UPNs = upns
					parsed.SubjectAltNameCount = count
				}
			}
			parsed.Extensions = append(parsed.Extensions, extensions...)
		}
	}

	if len(parsed.UPNs) > 1 {
		return nil, errors.New("the certificate signing request has more than one user principal name (UPN)")
	}
	if !sameStrings(parsed.Emails, csr.EmailAddresses) {
		return nil, errors.New("the certificate signing request email subject alternative name is not in canonical form")
	}
	if err := csr.CheckSignature(); err != nil && !errors.Is(err, x509.ErrUnsupportedAlgorithm) {
		return nil, fmt.Errorf("the certificate signing request signature is invalid: %w", err)
	}

	return parsed, nil
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// parseCSRSANExtension parses the DER value of a subjectAltName extension. It
// rejects forms OpenSSL might read but Go does not, or the reverse.
func parseCSRSANExtension(value []byte) (emails, upns []string, count int, err error) {
	if err := validateExactDER(value); err != nil {
		return nil, nil, 0, fmt.Errorf("the certificate signing request subject alternative name is not valid DER: %w", err)
	}
	var seq asn1.RawValue
	rest, err := asn1.Unmarshal(value, &seq)
	if err != nil || len(rest) != 0 || seq.Class != asn1.ClassUniversal || seq.Tag != asn1.TagSequence || !seq.IsCompound {
		return nil, nil, 0, errors.New("the certificate signing request subject alternative name is invalid")
	}
	body := seq.Bytes
	for len(body) > 0 {
		var gn asn1.RawValue
		body, err = asn1.Unmarshal(body, &gn)
		if err != nil {
			return nil, nil, 0, fmt.Errorf("the certificate signing request subject alternative name is invalid: %w", err)
		}
		if gn.Class != asn1.ClassContextSpecific || gn.Tag < 0 || gn.Tag > 8 {
			return nil, nil, 0, errors.New("the certificate signing request subject alternative name has an invalid entry")
		}
		constructed := gn.Tag == 0 || gn.Tag == 3 || gn.Tag == 4 || gn.Tag == 5
		if gn.IsCompound != constructed {
			return nil, nil, 0, fmt.Errorf("the certificate signing request subject alternative name entry [%d] has the wrong DER form", gn.Tag)
		}
		if err := validateExactDER(gn.FullBytes); err != nil {
			return nil, nil, 0, fmt.Errorf("the certificate signing request subject alternative name entry [%d] is not valid DER: %w", gn.Tag, err)
		}
		count++
		switch gn.Tag {
		case 0:
			oid, val, err := parseOtherName(gn.Bytes)
			if err != nil {
				return nil, nil, 0, err
			}
			if oid.Equal(oidUPN) {
				if val == "" {
					return nil, nil, 0, errors.New("the certificate signing request has an empty user principal name (UPN)")
				}
				upns = append(upns, val)
			}
		case 1:
			email := string(gn.Bytes)
			if !isIA5(email) {
				return nil, nil, 0, errors.New("the certificate signing request email subject alternative name is not an IA5String")
			}
			emails = append(emails, email)
		case 2:
			if !isIA5(string(gn.Bytes)) {
				return nil, nil, 0, errors.New("the certificate signing request DNS subject alternative name is not an IA5String")
			}
		case 4:
			var rdns pkix.RDNSequence
			rest, err := asn1.Unmarshal(gn.Bytes, &rdns)
			if err != nil || len(rest) != 0 {
				return nil, nil, 0, errors.New("the certificate signing request directoryName subject alternative name is invalid")
			}
		case 6:
			if !isIA5(string(gn.Bytes)) {
				return nil, nil, 0, errors.New("the certificate signing request URI subject alternative name is not an IA5String")
			}
			if _, err := url.Parse(string(gn.Bytes)); err != nil {
				return nil, nil, 0, errors.New("the certificate signing request URI subject alternative name is invalid")
			}
		case 7:
			if len(gn.Bytes) != net.IPv4len && len(gn.Bytes) != net.IPv6len {
				return nil, nil, 0, errors.New("the certificate signing request IP subject alternative name is invalid")
			}
		case 8:
			var oid asn1.ObjectIdentifier
			raw, err := encodeDERContent(0x06, gn.Bytes)
			if err != nil {
				return nil, nil, 0, errors.New("the certificate signing request registeredID subject alternative name is invalid")
			}
			rest, err := asn1.Unmarshal(raw, &oid)
			if err != nil || len(rest) != 0 {
				return nil, nil, 0, errors.New("the certificate signing request registeredID subject alternative name is invalid")
			}
		}
	}
	return emails, upns, count, nil
}

func parseOtherName(content []byte) (asn1.ObjectIdentifier, string, error) {
	var oid asn1.ObjectIdentifier
	rest, err := asn1.Unmarshal(content, &oid)
	if err != nil || len(rest) == 0 {
		return nil, "", errors.New("the certificate signing request otherName subject alternative name is invalid")
	}
	if err := validateExactDER(rest); err != nil {
		return nil, "", fmt.Errorf("the certificate signing request otherName subject alternative name is not valid DER: %w", err)
	}
	var explicit asn1.RawValue
	rest2, err := asn1.Unmarshal(rest, &explicit)
	if err != nil || len(rest2) != 0 || explicit.Class != asn1.ClassContextSpecific || explicit.Tag != 0 || !explicit.IsCompound {
		return nil, "", errors.New("the certificate signing request otherName subject alternative name is invalid")
	}
	if err := validateExactDER(explicit.Bytes); err != nil {
		return nil, "", fmt.Errorf("the certificate signing request otherName value is not valid DER: %w", err)
	}
	var val asn1.RawValue
	rest3, err := asn1.Unmarshal(explicit.Bytes, &val)
	if err != nil || len(rest3) != 0 || val.Class != asn1.ClassUniversal || val.IsCompound {
		return nil, "", errors.New("the certificate signing request otherName value is invalid")
	}
	switch val.Tag {
	case asn1.TagUTF8String:
		if !utf8.Valid(val.Bytes) {
			return nil, "", errors.New("the certificate signing request otherName UTF8String is invalid")
		}
	case asn1.TagPrintableString, asn1.TagIA5String, 20, 30:
	default:
		return nil, "", errors.New("the certificate signing request otherName value has an unsupported string type")
	}
	return oid, string(val.Bytes), nil
}

func encodeDERContent(tag byte, content []byte) ([]byte, error) {
	if tag < 0x1f {
		if len(content) < 0x80 {
			return append([]byte{tag, byte(len(content))}, content...), nil
		}
		var lenBytes []byte
		n := len(content)
		for n > 0 {
			lenBytes = append([]byte{byte(n & 0xff)}, lenBytes...)
			n >>= 8
		}
		out := []byte{tag, byte(0x80 | len(lenBytes))}
		out = append(out, lenBytes...)
		return append(out, content...), nil
	}
	return nil, errors.New("unsupported tag")
}

func isIA5(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] > 127 {
			return false
		}
	}
	return true
}

// validateExactDER checks that b is a single DER-encoded TLV tree. It rejects
// BER forms such as indefinite or non-minimal lengths and non-minimal tags.
func validateExactDER(b []byte) error {
	_, rest, err := validateDERValue(b)
	if err != nil {
		return err
	}
	if len(rest) != 0 {
		return errors.New("unexpected trailing data")
	}
	return nil
}

func validateDERValue(b []byte) (full, rest []byte, err error) {
	if len(b) < 2 {
		return nil, nil, errors.New("truncated DER value")
	}
	i := 0
	first := b[i]
	i++
	if first&0x1f == 0x1f {
		if i >= len(b) || b[i] == 0x80 {
			return nil, nil, errors.New("invalid DER high tag number")
		}
		tagNum := 0
		for {
			if i >= len(b) {
				return nil, nil, errors.New("truncated DER tag")
			}
			c := b[i]
			i++
			if tagNum == 0 && c&0x7f == 0 {
				return nil, nil, errors.New("non-minimal DER tag")
			}
			tagNum = tagNum<<7 | int(c&0x7f)
			if c&0x80 == 0 {
				break
			}
			if i > 5 {
				return nil, nil, errors.New("DER tag number too large")
			}
		}
		if tagNum < 31 {
			return nil, nil, errors.New("non-minimal DER tag")
		}
	}
	if i >= len(b) {
		return nil, nil, errors.New("missing DER length")
	}
	lengthByte := b[i]
	i++
	var length int
	if lengthByte < 0x80 {
		length = int(lengthByte)
	} else {
		n := int(lengthByte & 0x7f)
		if n == 0 {
			return nil, nil, errors.New("indefinite length is not DER")
		}
		if n > 4 || i+n > len(b) {
			return nil, nil, errors.New("invalid DER length")
		}
		if b[i] == 0 {
			return nil, nil, errors.New("non-minimal DER length")
		}
		for j := 0; j < n; j++ {
			length = length<<8 | int(b[i+j])
		}
		i += n
		if length < 0x80 {
			return nil, nil, errors.New("non-minimal DER length")
		}
	}
	if length < 0 || length > len(b)-i {
		return nil, nil, errors.New("DER length exceeds available data")
	}
	fullEnd := i + length
	content := b[i:fullEnd]
	constructed := first&0x20 != 0
	if constructed {
		for len(content) > 0 {
			_, r, err := validateDERValue(content)
			if err != nil {
				return nil, nil, err
			}
			content = r
		}
	} else if first&0xc0 == 0 {
		// Canonical DER restrictions for the universal primitive types that
		// commonly appear in CSR attributes and extensions.
		tag := first & 0x1f
		if err := validateUniversalPrimitive(tag, content); err != nil {
			return nil, nil, err
		}
	}
	return b[:fullEnd], b[fullEnd:], nil
}

func validateUniversalPrimitive(tag byte, content []byte) error {
	switch tag {
	case 1: // BOOLEAN
		if len(content) != 1 || (content[0] != 0x00 && content[0] != 0xff) {
			return errors.New("invalid DER BOOLEAN")
		}
	case 2: // INTEGER
		if len(content) == 0 {
			return errors.New("invalid DER INTEGER")
		}
		if len(content) > 1 {
			if content[0] == 0x00 && content[1]&0x80 == 0 {
				return errors.New("non-minimal DER INTEGER")
			}
			if content[0] == 0xff && content[1]&0x80 != 0 {
				return errors.New("non-minimal DER INTEGER")
			}
		}
	case 3: // BIT STRING
		if len(content) == 0 {
			return errors.New("invalid DER BIT STRING")
		}
		unused := content[0]
		if unused > 7 || (len(content) == 1 && unused != 0) {
			return errors.New("invalid DER BIT STRING")
		}
		if len(content) > 1 && unused > 0 && content[len(content)-1]&byte((1<<unused)-1) != 0 {
			return errors.New("non-zero padding in DER BIT STRING")
		}
	case 5: // NULL
		if len(content) != 0 {
			return errors.New("invalid DER NULL")
		}
	case 6: // OBJECT IDENTIFIER
		raw, err := encodeDERContent(0x06, content)
		if err != nil {
			return err
		}
		var oid asn1.ObjectIdentifier
		rest, err := asn1.Unmarshal(raw, &oid)
		if err != nil || len(rest) != 0 {
			return errors.New("invalid DER OBJECT IDENTIFIER")
		}
	case 12: // UTF8String
		if !utf8.Valid(content) {
			return errors.New("invalid DER UTF8String")
		}
	case 22: // IA5String
		if !isIA5(string(content)) {
			return errors.New("invalid DER IA5String")
		}
	}
	return nil
}

// validateGoogleCASCSR enforces the CSR shape Google CAS needs: one extension
// request containing only a SAN with exactly one UPN, and an empty subject or a
// single CN equal to that UPN, optionally prefixed and separated by a colon.
func validateGoogleCASCSR(parsed *parsedCertificateRequest) error {
	if parsed.ExtensionReqs != 1 {
		return errors.New("Google CAS requires the CSR to contain exactly one extension request")
	}
	if len(parsed.Extensions) != 1 || !parsed.Extensions[0].Id.Equal(oidSubjectAltName) {
		return errors.New("Google CAS requires the CSR's only requested extension to be the subject alternative name")
	}
	if len(parsed.UPNs) != 1 || parsed.SubjectAltNameCount != 1 {
		return errors.New("Google CAS requires the CSR to contain exactly one user principal name (UPN) and no other subject alternative names")
	}
	if len(parsed.Subject) == 0 {
		return nil
	}
	if len(parsed.Subject) != 1 || len(parsed.Subject[0]) != 1 || !parsed.Subject[0][0].Type.Equal(oidCommonName) {
		return errors.New("Google CAS requires the CSR subject to be empty or a single common name")
	}
	cn, ok := parsed.Subject[0][0].Value.(string)
	if !ok || cn == "" {
		return errors.New("Google CAS requires the CSR subject common name to be a string")
	}
	upn := parsed.UPNs[0]
	if strings.EqualFold(cn, upn) {
		return nil
	}
	if prefix, ok := strings.CutSuffix(cn, ":"+upn); ok {
		if prefix != "" && len(prefix) <= 64 && !strings.ContainsAny(prefix, ":\r\n\x00") {
			return nil
		}
	}
	return errors.New("Google CAS requires the CSR common name to be the UPN or a prefix followed by a colon and the UPN")
}
