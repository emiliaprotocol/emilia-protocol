// SPDX-License-Identifier: Apache-2.0
package emiliaverify

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// timeTable is shared with the JavaScript and Python packages, which run the
// same test (packages/verify/instant.test.ts, tests/test_instant.py).
type timeTable struct {
	Cases []struct {
		Text string `json:"text"`
		Ms   *int64 `json:"ms"`
		Why  string `json:"why"`
	} `json:"cases"`
	NotText []any `json:"not_text"`
}

func loadTimeTable(t *testing.T) (table timeTable, readable, unreadable []string) {
	t.Helper()
	raw, err := os.ReadFile("../../conformance/vectors/time-text.v1.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &table); err != nil {
		t.Fatal(err)
	}
	for _, c := range table.Cases {
		if c.Ms != nil {
			readable = append(readable, c.Text)
		} else {
			unreadable = append(unreadable, c.Text)
		}
	}
	if len(readable) <= 10 || len(unreadable) <= 30 {
		t.Fatalf("table too small: %d readable, %d unreadable", len(readable), len(unreadable))
	}
	return table, readable, unreadable
}

func TestSharedTableOfTimeTexts(t *testing.T) {
	table, _, _ := loadTimeTable(t)
	for _, c := range table.Cases {
		ms, ok := parseMillis(c.Text)
		if ok != (c.Ms != nil) || (ok && ms != *c.Ms) {
			t.Errorf("%q (%s): got %d, %v", c.Text, c.Why, ms, ok)
		}
	}
	for _, value := range table.NotText {
		if _, ok := instantOf(value); ok {
			t.Errorf("%#v was read as time text", value)
		}
	}
}

// A date that cannot be read closes the window it bounds.
func TestUnreadableValidityDateNeverCountsAsNoLimit(t *testing.T) {
	table, _, unreadable := loadTimeTable(t)
	vector := loadTrustReceiptVector(t, "accept_valid_receipt")
	withPinnedKey := func(change map[string]any) bool {
		keys := map[string]any{}
		for id, raw := range getMap(vector.Verification["approver_keys"]) {
			entry := map[string]any{}
			for name, value := range getMap(raw) {
				entry[name] = value
			}
			for name, value := range change {
				entry[name] = value
			}
			keys[id] = entry
		}
		return VerifyTrustReceipt(vector.TrustReceipt, map[string]any{
			"approverKeys": keys, "logPublicKey": vector.Verification["log_public_key"],
		}).Valid
	}
	for _, change := range []map[string]any{
		nil, {"valid_from": nil, "valid_to": nil}, {"valid_to": "2036-01-01T00:00:00.0000000000Z"},
	} {
		if !withPinnedKey(change) {
			t.Errorf("ordinary window refused: %v", change)
		}
	}
	if withPinnedKey(map[string]any{"valid_to": "2020-01-01T00:00:00Z"}) {
		t.Error("a retired key was accepted")
	}
	for _, bound := range []string{"valid_from", "valid_to"} {
		for _, text := range unreadable {
			if withPinnedKey(map[string]any{bound: text}) {
				t.Errorf("%s %q counted as no limit", bound, text)
			}
		}
		for _, value := range table.NotText {
			if value != nil && withPinnedKey(map[string]any{bound: value}) {
				t.Errorf("%s %#v counted as no limit", bound, value)
			}
		}
	}
}

func TestTimeAttestationReadsItsTimeAndItsBounds(t *testing.T) {
	table, readable, unreadable := loadTimeTable(t)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	key := base64.RawURLEncoding.EncodeToString(spki)
	verify := func(at string, bounds map[string]any) CheckResult {
		attestation := map[string]any{
			"@version": TimeAttestationVersion, "hashed": strings.Repeat("a", 64), "time": at, "ts_authority_id": "tsa:one",
		}
		signature := ed25519.Sign(private, timeSignedPayload(attestation))
		attestation["proof"] = map[string]any{
			"algorithm": "Ed25519", "signature_b64u": base64.RawURLEncoding.EncodeToString(signature), "public_key": key,
		}
		opts := map[string]any{"tsaKeys": map[string]any{"tsa:one": map[string]any{"public_key": key}}}
		for name, value := range bounds {
			opts[name] = value
		}
		return VerifyTimeAttestation(attestation, opts)
	}

	for _, text := range readable {
		if !verify(text, nil).Valid {
			t.Errorf("%q: a genuine attestation was refused", text)
		}
	}
	for _, text := range unreadable {
		if got := verify(text, nil); got.Valid || got.Checks["time_present"] || !got.Checks["signature_valid"] {
			t.Errorf("%q: a genuine signature made an unreadable time readable: %v", text, got.Checks)
		}
	}

	const at = "2026-06-13T11:00:00Z"
	for _, bounds := range []map[string]any{
		{"notBefore": nil, "notAfter": nil}, {"notBefore": at, "notAfter": "2026-06-13T13:00:00.0009+02:00"},
	} {
		if !verify(at, bounds).Valid {
			t.Errorf("%v: a time inside its bounds was refused", bounds)
		}
	}
	for _, name := range []string{"notBefore", "notAfter"} {
		values := append([]any{}, table.NotText...)
		for _, text := range unreadable {
			values = append(values, text)
		}
		for _, value := range values {
			if value != nil && verify(at, map[string]any{name: value}).Checks["within_bounds"] {
				t.Errorf("%s %#v counted as no limit", name, value)
			}
		}
	}
	if verify(at, map[string]any{"notBefore": "2026-06-13T11:00:00.001Z"}).Valid ||
		verify(at, map[string]any{"notAfter": "2026-06-13T10:59:59.999Z"}).Valid {
		t.Error("a time outside its bounds was accepted")
	}
}

// The same cases run in packages/verify/time-attestation.test.ts and in
// test_receipt_shapes.py.
func TestExpectedHashIsComparedWithItsAlgorithm(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	pins := map[string]any{"tsa:one": map[string]any{"public_key": base64.RawURLEncoding.EncodeToString(spki)}}
	verdict := func(hashed string, expected any) bool {
		attestation := map[string]any{
			"@version": TimeAttestationVersion, "hashed": hashed, "time": "2026-06-13T11:00:00Z", "ts_authority_id": "tsa:one",
		}
		signature := ed25519.Sign(private, timeSignedPayload(attestation))
		attestation["proof"] = map[string]any{"algorithm": "Ed25519", "signature_b64u": base64.RawURLEncoding.EncodeToString(signature)}
		return VerifyTimeAttestation(attestation, map[string]any{"tsaKeys": pins, "expectedHash": expected}).Valid
	}
	for algorithm, length := range map[string]int{"sha384": 96, "sha512": 128} {
		covered, other := algorithm+":"+strings.Repeat("a", length), algorithm+":"+strings.Repeat("b", length)
		if !verdict(covered, covered) || verdict(covered, other) {
			t.Errorf("%s: only the covered digest may be accepted", algorithm)
		}
	}
	covered := "sha256:" + strings.Repeat("c", 64)
	if !verdict(covered, strings.Repeat("C", 64)) || !verdict(covered, nil) {
		t.Error("bare hex means SHA-256, and nil asks for nothing")
	}
	unreadable := []any{[]byte(strings.Repeat("\xcc", 32)), "", "sha256:", "cc", map[string]any{}, []any{covered}, float64(0), false}
	for _, expected := range unreadable {
		if verdict(covered, expected) {
			t.Errorf("%#v was taken as no expectation", expected)
		}
	}

	record := map[string]any{"@version": "EP-EVIDENCE-RECORD-v1", "protected_hash": covered, "archive_timestamps": []any{map[string]any{}}}
	for _, expected := range unreadable {
		if VerifyEvidenceRecord(record, map[string]any{"protectedHash": expected}).Checks["protected_bound"] {
			t.Errorf("%#v matched an evidence record", expected)
		}
	}
	for _, expected := range []any{covered, strings.Repeat("c", 64), nil} {
		if !VerifyEvidenceRecord(record, map[string]any{"protectedHash": expected}).Checks["protected_bound"] {
			t.Errorf("%#v is the protected hash, or no expectation", expected)
		}
	}
}
