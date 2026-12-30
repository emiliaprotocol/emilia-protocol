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

func TestTimeAttestationReadsItsTime(t *testing.T) {
	_, readable, unreadable := loadTimeTable(t)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	key := base64.RawURLEncoding.EncodeToString(spki)
	verify := func(at string) CheckResult {
		attestation := map[string]any{
			"@version": TimeAttestationVersion, "hashed": strings.Repeat("a", 64), "time": at, "ts_authority_id": "tsa:one",
		}
		signature := ed25519.Sign(private, timeSignedPayload(attestation))
		attestation["proof"] = map[string]any{
			"algorithm": "Ed25519", "signature_b64u": base64.RawURLEncoding.EncodeToString(signature), "public_key": key,
		}
		return VerifyTimeAttestation(attestation, map[string]any{
			"tsaKeys": map[string]any{"tsa:one": map[string]any{"public_key": key}},
		})
	}

	for _, text := range readable {
		if !verify(text).Valid {
			t.Errorf("%q: a genuine attestation was refused", text)
		}
	}
	for _, text := range unreadable {
		if got := verify(text); got.Valid || got.Checks["time_present"] || !got.Checks["signature_valid"] {
			t.Errorf("%q: a genuine signature made an unreadable time readable: %v", text, got.Checks)
		}
	}
}
