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
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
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

func repeatHex(c string, n int) string {
	out := make([]byte, n)
	for i := range out {
		out[i] = c[0]
	}
	return string(out)
}
