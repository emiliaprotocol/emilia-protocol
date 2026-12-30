// SPDX-License-Identifier: Apache-2.0
//
// Cross-language conformance + unit coverage for the RFC 3161 timestamp-proof Go
// port. Runs the SHARED conformance/vectors/timestamp-proof.v1.json (the same
// file the JS and Python lanes consume, produced by
// conformance/vectors/generate-timestamp-proof.mjs) through VerifyTimestampProof
// and asserts every vector's expect.valid. A pass proves the Go verifier agrees
// with the JS reference on each accept/refuse decision over identical token
// bytes. The reason-string assertions below additionally pin that the Go port
// refuses along the SAME distinct path as the JS/Python references.
package emiliaverify

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"strconv"
	"strings"
	"testing"
)

// tspPinnedKeysFromAny normalizes the polymorphic `pinned_tsa_keys` vector field
// (a single string, a []any of strings, or a map[string]any {id: key}) into the
// []string the Go verifier takes. Mirrors the JS pinnedList assembly.
func tspPinnedKeysFromAny(v any) []string {
	switch t := v.(type) {
	case string:
		return []string{t}
	case []any:
		out := make([]string, 0, len(t))
		for _, e := range t {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case map[string]any:
		out := make([]string, 0, len(t))
		for _, e := range t {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func TestTimestampProofVectors(t *testing.T) {
	suite := loadSuite(t, "timestamp-proof.v1.json")
	vectors := suiteVectors(t, suite, "timestamp-proof.v1.json")
	if len(vectors) == 0 {
		t.Fatal("no timestamp-proof vectors")
	}
	for _, v := range vectors {
		id := vecID(v)
		tp, _ := v["timestamp_proof"].(string)
		ed, _ := v["expected_digest"].(string)
		keys := tspPinnedKeysFromAny(v["pinned_tsa_keys"])
		got := VerifyTimestampProof(tp, ed, keys).Verified
		want := expectValid(v)
		if got != want {
			t.Errorf("%s: Verified=%v want %v", id, got, want)
		}
	}
}

// TestTimestampProofReasons pins the DISTINCT refusal path for each reject
// vector, so the Go port refuses for the same reason as the JS reference (not
// merely "some" refusal). It re-reads the shared suite and asserts per-id.
func TestTimestampProofReasons(t *testing.T) {
	suite := loadSuite(t, "timestamp-proof.v1.json")
	vectors := suiteVectors(t, suite, "timestamp-proof.v1.json")
	byID := map[string]map[string]any{}
	for _, v := range vectors {
		byID[vecID(v)] = v
	}
	run := func(id string) TimestampProofResult {
		v := byID[id]
		if v == nil {
			t.Fatalf("vector %s missing from suite", id)
		}
		tp, _ := v["timestamp_proof"].(string)
		ed, _ := v["expected_digest"].(string)
		return VerifyTimestampProof(tp, ed, tspPinnedKeysFromAny(v["pinned_tsa_keys"]))
	}

	// Accept: tsa_key_id is the SHA-256 fingerprint of the pinned SPKI; gen_time
	// is a well-formed RFC 3339 UTC instant ending in Z.
	acc := run("accept_authentic_pinned_rsa_sha256")
	if !acc.Verified {
		t.Fatalf("accept vector refused: %s", acc.Reason)
	}
	if len(acc.TSAKeyID) != len("sha256:")+64 || acc.TSAKeyID[:7] != "sha256:" {
		t.Errorf("tsa_key_id malformed: %q", acc.TSAKeyID)
	}
	if len(acc.GenTime) == 0 || acc.GenTime[len(acc.GenTime)-1] != 'Z' {
		t.Errorf("gen_time not a UTC instant: %q", acc.GenTime)
	}

	cases := map[string]string{
		"reject_missing_token":             "missing_token",
		"reject_malformed_expected_digest": "missing_or_malformed_expected_digest",
		"reject_unpinned_tsa_empty":        "unpinned_tsa",
		"reject_unloadable_pinned_key":     "unpinned_tsa",
		"reject_digest_mismatch":           "digest_mismatch",
		"reject_wrong_pinned_key":          "bad_signature",
		"reject_tampered_signature":        "bad_signature",
		"reject_unparseable_garbage":       "unparseable_token",
		"reject_not_signed_data":           "not_signed_data",
	}
	for id, wantReason := range cases {
		r := run(id)
		if r.Verified {
			t.Errorf("%s: expected refusal, got verified", id)
			continue
		}
		if r.Reason != wantReason {
			t.Errorf("%s: reason=%q want %q", id, r.Reason, wantReason)
		}
	}
}

// TestTimestampProofDigestBindsBeforeSignature checks the JS invariant that a
// wrong expected digest refuses with digest_mismatch even when the pinned key is
// the correct signer (never leaking a signature-based verdict first).
func TestTimestampProofDigestBindsBeforeSignature(t *testing.T) {
	suite := loadSuite(t, "timestamp-proof.v1.json")
	vectors := suiteVectors(t, suite, "timestamp-proof.v1.json")
	var token, correctDigest string
	var keys []string
	for _, v := range vectors {
		if vecID(v) == "accept_authentic_pinned_rsa_sha256" {
			token, _ = v["timestamp_proof"].(string)
			correctDigest, _ = v["expected_digest"].(string)
			keys = tspPinnedKeysFromAny(v["pinned_tsa_keys"])
		}
	}
	if token == "" {
		t.Fatal("could not find accept vector")
	}
	// Flip the expected digest to a different (but well-formed) 64-hex value.
	wrong := "sha256:" + repeatHex("a", 64)
	if wrong[7:] == correctDigest[len(correctDigest)-64:] {
		wrong = "sha256:" + repeatHex("b", 64)
	}
	r := VerifyTimestampProof(token, wrong, keys)
	if r.Verified || r.Reason != "digest_mismatch" {
		t.Errorf("expected digest_mismatch, got verified=%v reason=%q", r.Verified, r.Reason)
	}
}

// TestTimestampProofMalformedDER mirrors the malformed-token cases in
// packages/verify/timestamp-proof.test.ts. The length cases also cover builds
// where int is 32 bits (GOARCH=386 go test).
func TestTimestampProofMalformedDER(t *testing.T) {
	suite := loadSuite(t, "timestamp-proof.v1.json")
	var token []byte
	var digest string
	var keys []string
	for _, v := range suiteVectors(t, suite, "timestamp-proof.v1.json") {
		if vecID(v) == "accept_authentic_pinned_rsa_sha256" {
			encoded, _ := v["timestamp_proof"].(string)
			decoded, err := base64.StdEncoding.DecodeString(encoded)
			if err != nil {
				t.Fatal(err)
			}
			token = decoded
			digest, _ = v["expected_digest"].(string)
			keys = tspPinnedKeysFromAny(v["pinned_tsa_keys"])
		}
	}
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	attributes := bytes.Index(token, unhex("a081a4301a"))
	if attributes < 0 {
		t.Fatal("could not find the signed attributes of the accept vector")
	}
	// The token with bytes written over the start of its first signed attribute.
	withSignedAttribute := func(s string) []byte {
		out := append([]byte{}, token...)
		copy(out[attributes+3:], unhex(s))
		return out
	}
	contentInfo := func(parts ...[]byte) []byte {
		body := bytes.Join(parts, nil)
		return append(binary.BigEndian.AppendUint16([]byte{0x30, 0x82}, uint16(len(body))), body...)
	}
	body := token[4:]
	afterContentType := token[15:]

	cases := []struct {
		name  string
		token []byte
		want  string
	}{
		{"unchanged", contentInfo(body), ""},
		{"element length fffffffa", unhex("30060284fffffffa"), "unparseable_token"},
		{"second element length fffffff7", unhex("30090201000284fffffff7"), "unparseable_token"},
		{"appended length 7fffffff", contentInfo(body, unhex("05847fffffff")), "unparseable_token"},
		{"appended length 80000000", contentInfo(body, unhex("058480000000")), "unparseable_token"},
		{"appended length ffff0000", contentInfo(body, unhex("0584ffff0000")), "unparseable_token"},
		{"signed attribute length fffffffa", withSignedAttribute("3084fffffffa"), "unparseable_token"},
		{"signed attribute length 80000000", withSignedAttribute("308480000000"), "unparseable_token"},
		{"signed attribute type NULL", withSignedAttribute("301a0509"), "unparseable_token"},
		{"contentType arc 2^32+2", contentInfo(unhex("060d2a864886f70d01079080808002"), afterContentType), "not_signed_data"},
		{"contentType arc 2^64+2", contentInfo(unhex("06122a864886f70d010782808080808080808002"), afterContentType), "not_signed_data"},
		{"tag number 2^32+16", append(unhex("3f9080808010"), token[1:]...), "unparseable_token"},
		{"tag number 2^64+16", append(unhex("3f82808080808080808010"), token[1:]...), "unparseable_token"},
	}
	for _, c := range cases {
		r := VerifyTimestampProof(base64.StdEncoding.EncodeToString(c.token), digest, keys)
		if r.Verified != (c.want == "") || r.Reason != c.want {
			t.Errorf("%s: verified=%v reason=%q, want reason %q", c.name, r.Verified, r.Reason, c.want)
		}
	}

	// 2.25.<128-bit arc>, a valid signed attribute type, is decoded, not refused.
	node, err := tspReadTLV(unhex("06146983f09da7ebcfdee0c7a1a7b2c0948cc8f9d776"), 0)
	if err != nil {
		t.Fatal(err)
	}
	if oid, err := tspDecodeOID(node); err != nil || !strings.HasPrefix(oid, "2.25.") {
		t.Errorf("UUID-based OID: got %q, %v", oid, err)
	}
}

// RSA signatureAlgorithm OIDs. All but the first also name the digest.
const (
	tspTestRSAEncryption = "1.2.840.113549.1.1.1"
	tspTestSHA256WithRSA = "1.2.840.113549.1.1.11"
	tspTestSHA384WithRSA = "1.2.840.113549.1.1.12"
	tspTestSHA512WithRSA = "1.2.840.113549.1.1.13"
)

// tspTestToken mints a token over a digest of 32 zero octets, signed by key with
// hash. sigAlg is the signatureAlgorithm OID, which a CMS signature does not
// cover. extra is appended to the signed attributes, which it does cover.
func tspTestToken(t *testing.T, key crypto.Signer, hash crypto.Hash, sigAlg string, extra []byte) string {
	t.Helper()
	tlv := func(tag byte, parts ...[]byte) []byte {
		body := bytes.Join(parts, nil)
		out := append(tspDerSetHeader(len(body)), body...)
		out[0] = tag
		return out
	}
	oid := func(dotted string) []byte {
		var arcs asn1.ObjectIdentifier
		for _, arc := range strings.Split(dotted, ".") {
			n, err := strconv.Atoi(arc)
			if err != nil {
				t.Fatal(err)
			}
			arcs = append(arcs, n)
		}
		der, err := asn1.Marshal(arcs)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	sum := func(b []byte) []byte {
		h := hash.New()
		h.Write(b)
		return h.Sum(nil)
	}
	null := []byte{0x05, 0x00}
	digestAlg := tlv(0x30, oid(map[crypto.Hash]string{
		crypto.SHA256: tspOidSHA256, crypto.SHA384: tspOidSHA384, crypto.SHA512: tspOidSHA512,
	}[hash]), null)
	tstInfo := tlv(0x30,
		tlv(0x02, []byte{1}), // version
		oid("2.999"),         // policy
		tlv(0x30, tlv(0x30, oid(tspOidSHA256), null), tlv(0x04, make([]byte, 32))),
		tlv(0x02, []byte{1}), // serialNumber
		tlv(0x18, []byte("20260101000000Z")),
	)
	attributes := bytes.Join([][]byte{
		tlv(0x30, oid(tspOidContentType), tlv(0x31, oid(tspOidCtTSTInfo))),
		tlv(0x30, oid(tspOidMessageDigest), tlv(0x31, tlv(0x04, sum(tstInfo)))),
		extra,
	}, nil)
	signature, err := key.Sign(rand.Reader, sum(tlv(0x31, attributes)), hash)
	if err != nil {
		t.Fatal(err)
	}
	signerInfo := tlv(0x30,
		tlv(0x02, []byte{3}),        // version
		tlv(0x80, make([]byte, 20)), // sid: subjectKeyIdentifier
		digestAlg, tlv(0xa0, attributes), tlv(0x30, oid(sigAlg), null), tlv(0x04, signature),
	)
	return base64.StdEncoding.EncodeToString(tlv(0x30, oid(tspOidSignedData), tlv(0xa0, tlv(0x30,
		tlv(0x02, []byte{3}), // version
		tlv(0x31, digestAlg),
		tlv(0x30, oid(tspOidCtTSTInfo), tlv(0xa0, tlv(0x04, tstInfo))),
		tlv(0x31, signerInfo),
	))))
}

func tspTestRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// tspTestVerify verifies a tspTestToken with key's public half as the only pin.
func tspTestVerify(t *testing.T, token string, key crypto.Signer) TimestampProofResult {
	t.Helper()
	spki, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	return VerifyTimestampProof(token, repeatHex("0", 64), []string{base64.StdEncoding.EncodeToString(spki)})
}

// TestTimestampProofSignatureAlgorithm covers the signatureAlgorithm OIDs that
// each key type accepts. RFC 3370 section 3.2 lets an RSA signer name either
// rsaEncryption or an OID that also names the digest.
func TestTimestampProofSignatureAlgorithm(t *testing.T) {
	rsaKey, otherRSAKey := tspTestRSAKey(t), tspTestRSAKey(t)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name        string
		signer, pin crypto.Signer
		hash        crypto.Hash
		sigAlg      string
		want        string
	}{
		{"rsaEncryption", rsaKey, rsaKey, crypto.SHA256, tspTestRSAEncryption, ""},
		{"sha256WithRSAEncryption", rsaKey, rsaKey, crypto.SHA256, tspTestSHA256WithRSA, ""},
		{"sha384WithRSAEncryption", rsaKey, rsaKey, crypto.SHA384, tspTestSHA384WithRSA, ""},
		{"sha512WithRSAEncryption", rsaKey, rsaKey, crypto.SHA512, tspTestSHA512WithRSA, ""},
		// The OID is not signed, and digestAlgorithm alone selects the hash.
		{"sha512WithRSAEncryption, SHA-256 signature", rsaKey, rsaKey, crypto.SHA256, tspTestSHA512WithRSA, ""},
		{"unrecognized OID", rsaKey, rsaKey, crypto.SHA256, "2.999.1", ""},
		{"ecdsa-with-SHA256, RSA key", rsaKey, rsaKey, crypto.SHA256, tspOidECDSASHA256, "bad_signature"},
		{"sha256WithRSAEncryption, other RSA key pinned", rsaKey, otherRSAKey, crypto.SHA256, tspTestSHA256WithRSA, "bad_signature"},
		{"ecdsa-with-SHA256, EC key", ecKey, ecKey, crypto.SHA256, tspOidECDSASHA256, ""},
		{"sha256WithRSAEncryption, EC key", ecKey, ecKey, crypto.SHA256, tspTestSHA256WithRSA, "bad_signature"},
	}
	for _, c := range cases {
		r := tspTestVerify(t, tspTestToken(t, c.signer, c.hash, c.sigAlg, nil), c.pin)
		if r.Verified != (c.want == "") || r.Reason != c.want {
			t.Errorf("%s: verified=%v reason=%q, want reason %q", c.name, r.Verified, r.Reason, c.want)
		}
	}
}

// TestTimestampProofMalformedSignedAttribute appends one attribute to a token
// before the pinned key signs it, so only the attribute can cause a refusal.
func TestTimestampProofMalformedSignedAttribute(t *testing.T) {
	key := tspTestRSAKey(t)
	cases := []struct{ name, attribute, want string }{
		{"well formed", "3008" + "06028837" + "31020500", ""},
		{"type is NULL", "3006" + "0500" + "31020500", "unparseable_token"},
		{"type is an empty OID", "3006" + "0600" + "31020500", "unparseable_token"},
		{"child has an indefinite length", "3006" + "06028837" + "3180", "unparseable_token"},
		{"value has an indefinite length", "3008" + "06028837" + "31020580", "unparseable_token"},
		// Skipped, as in the JS and Python ports.
		{"only one child", "3004" + "06028837", ""},
		{"not a SEQUENCE", "31020500", ""},
	}
	for _, c := range cases {
		attribute, err := hex.DecodeString(c.attribute)
		if err != nil {
			t.Fatal(err)
		}
		r := tspTestVerify(t, tspTestToken(t, key, crypto.SHA256, tspTestRSAEncryption, attribute), key)
		if r.Verified != (c.want == "") || r.Reason != c.want {
			t.Errorf("%s: verified=%v reason=%q, want reason %q", c.name, r.Verified, r.Reason, c.want)
		}
	}
}

func repeatHex(c string, n int) string {
	out := make([]byte, n)
	for i := range out {
		out[i] = c[0]
	}
	return string(out)
}
