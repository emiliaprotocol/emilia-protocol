// SPDX-License-Identifier: Apache-2.0

package emiliaverify

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type trustReceiptVector struct {
	ID           string         `json:"id"`
	FailureClass string         `json:"failure_class"`
	TrustReceipt map[string]any `json:"trust_receipt"`
	Verification map[string]any `json:"verification"`
	VerifyOpts   map[string]any `json:"verify_opts"`
}

func loadTrustReceiptVectors(t *testing.T) []trustReceiptVector {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "conformance", "vectors", "trust-receipt.exec.v1.json"))
	if err != nil {
		t.Fatalf("read trust receipt vectors: %v", err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var corpus struct {
		Vectors []trustReceiptVector `json:"vectors"`
	}
	if err := dec.Decode(&corpus); err != nil {
		t.Fatalf("decode trust receipt vectors: %v", err)
	}
	return corpus.Vectors
}

func loadTrustReceiptVector(t *testing.T, vectorID string) trustReceiptVector {
	t.Helper()
	for _, vector := range loadTrustReceiptVectors(t) {
		if vector.ID == vectorID {
			return vector
		}
	}
	t.Fatalf("trust receipt vector %q not found", vectorID)
	return trustReceiptVector{}
}

func TestContextAuthorizesOnlyApprovedOrLegacyDecisions(t *testing.T) {
	if !contextAuthorizes(map[string]any{}) {
		t.Fatal("legacy context without a decision must remain compatible")
	}
	if !contextAuthorizes(map[string]any{"decision": "approved"}) {
		t.Fatal("approved decision must authorize")
	}
	for _, decision := range []any{"denied", "pending", nil, json.Number("1"), map[string]any{"outcome": "approved"}} {
		if contextAuthorizes(map[string]any{"decision": decision}) {
			t.Fatalf("non-approved decision %#v must not authorize", decision)
		}
	}
}

func TestCryptographicallyValidSignedDenialDoesNotAuthorize(t *testing.T) {
	vector := loadTrustReceiptVector(t, "reject_signed_denial_as_authorization")
	result := VerifyTrustReceipt(vector.TrustReceipt, map[string]any{
		"approverKeys": vector.Verification["approver_keys"],
		"logPublicKey": vector.Verification["log_public_key"],
	})

	if !result.Checks["context_commitments"] || !result.Checks["signoff_signatures"] || !result.Checks["windows"] {
		t.Fatalf("signed denial must remain valid decision evidence: %+v", result.Checks)
	}
	if result.Checks["sod"] || result.Valid {
		t.Fatalf("signed denial must not satisfy approval quorum or authorization: %+v", result.Checks)
	}
}

// A vector with a failure_class has to fail in that check and nowhere else. Only
// then does a verifier that lost the rule accept it, and the conformance run
// notices. Without a single valid signoff nothing is left to count or to date,
// so sod and windows follow.
func TestRuleVectorsBreakOneCheckAndNoOther(t *testing.T) {
	covered := map[string]bool{}
	for _, vector := range loadTrustReceiptVectors(t) {
		if vector.FailureClass == "" {
			continue
		}
		covered[vector.FailureClass] = true
		opts := map[string]any{
			"approverKeys": vector.Verification["approver_keys"],
			"logPublicKey": vector.Verification["log_public_key"],
		}
		for name, value := range vector.VerifyOpts {
			opts[name] = value
		}
		expected := map[string]bool{vector.FailureClass: true}
		if signoffs, _ := vector.TrustReceipt["signoffs"].([]any); vector.FailureClass == "signoff_signatures" && len(signoffs) == 1 {
			expected["sod"], expected["windows"] = true, true
		}
		result := VerifyTrustReceipt(vector.TrustReceipt, opts)
		if result.Valid {
			t.Errorf("%s: accepted", vector.ID)
		}
		for name, passed := range result.Checks {
			if passed == expected[name] {
				t.Errorf("%s: check %s is %v (all: %+v)", vector.ID, name, passed, result.Checks)
			}
		}
	}
	if len(covered) != 6 {
		t.Errorf("rule vectors cover %d checks, want 6: %v", len(covered), covered)
	}
}

// test_receipt_shapes.py runs the same table.
func TestTrustReceiptLeafHashIsReadOrRefused(t *testing.T) {
	const absent = "absent"
	for _, tc := range []struct {
		leafHash any
		valid    bool
	}{
		{absent, true}, {nil, true}, {"", true},
		{"x", false}, {"sha256:", false}, {json.Number("0"), false}, {false, false},
		{[]any{}, false}, {map[string]any{}, false}, {[]any{nil}, false},
	} {
		vector := loadTrustReceiptVector(t, "accept_valid_receipt")
		proof := vector.TrustReceipt["log_proof"].(map[string]any)
		delete(proof, "leaf_hash")
		if tc.leafHash != absent {
			proof["leaf_hash"] = tc.leafHash
		}
		opts := map[string]any{
			"approverKeys": vector.Verification["approver_keys"],
			"logPublicKey": vector.Verification["log_public_key"],
		}
		for key, value := range vector.VerifyOpts {
			opts[key] = value
		}
		if got := VerifyTrustReceipt(vector.TrustReceipt, opts); got.Valid != tc.valid {
			t.Errorf("leaf_hash %#v: valid = %v, want %v", tc.leafHash, got.Valid, tc.valid)
		}
	}
}
