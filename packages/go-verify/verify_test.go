// SPDX-License-Identifier: Apache-2.0

package emiliaverify

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// load returns the JS-signed receipt fixture and its base64url public key.
// These are byte-identical to packages/python-verify/tests/fixtures — the same
// receipt the Python verifier checks — so a pass here proves Go, JS, and
// Python agree on the canonical bytes.
func load(t *testing.T) ([]byte, string) {
	t.Helper()
	receipt, err := os.ReadFile(filepath.Join("testdata", "receipt.json"))
	if err != nil {
		t.Fatalf("read receipt fixture: %v", err)
	}
	pub, err := os.ReadFile(filepath.Join("testdata", "pubkey.txt"))
	if err != nil {
		t.Fatalf("read pubkey fixture: %v", err)
	}
	return receipt, strings.TrimSpace(string(pub))
}

func decodeT(t *testing.T, data []byte) map[string]any {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return doc
}

func randomPubKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(der)
}

// TestValidReceiptFromJS verifies a receipt signed on the JavaScript side.
func TestValidReceiptFromJS(t *testing.T) {
	data, pub := load(t)
	// Shared cross-language fixture carries an EP-MERKLE-v2 (domain-separated,
	// payload-bound) anchor, so it verifies by default — no legacy opt-in needed.
	r := VerifyReceiptJSON(data, pub)
	if !r.Valid {
		t.Fatalf("expected valid receipt, got %+v (err=%q)", r.Checks, r.Error)
	}
	if !r.Checks.Version || !r.Checks.Signature {
		t.Fatalf("version/signature failed: %+v", r.Checks)
	}
	if r.Checks.Anchor == nil || !*r.Checks.Anchor {
		t.Fatalf("anchor check failed: %+v", r.Checks)
	}
}

// TestAlgorithmLabelOtherThanEd25519Fails proves the unauthenticated
// signature.algorithm label must name Ed25519. It is not covered by the
// signature and was only checked for presence, so a receipt labelled
// "ML-DSA-65" or "none" carrying a valid Ed25519 signature verified.
func TestAlgorithmLabelOtherThanEd25519Fails(t *testing.T) {
	data, pub := load(t)
	if r := VerifyReceiptJSON(data, pub); !r.Valid {
		t.Fatalf("fixture must verify before mutation: %+v", r)
	}
	// Both shipped spellings of the ONE algorithm are accepted; the fixture
	// itself carries the lowercase spelling from the published spec text.
	upper := decodeT(t, data)
	upper["signature"].(map[string]any)["algorithm"] = "Ed25519"
	if r := VerifyReceipt(upper, pub); !r.Valid {
		t.Fatalf("Ed25519 spelling must verify: %+v", r)
	}

	for _, alg := range []string{"ML-DSA-65", "none", "ES256", "Ed448"} {
		doc := decodeT(t, data)
		doc["signature"].(map[string]any)["algorithm"] = alg
		r := VerifyReceipt(doc, pub)
		if r.Valid {
			t.Fatalf("algorithm %q must not verify", alg)
		}
		if r.Checks.Signature {
			t.Fatalf("algorithm %q: expected signature=false", alg)
		}
		if !strings.Contains(r.Error, "Unsupported signature algorithm") {
			t.Fatalf("algorithm %q: unexpected error %q", alg, r.Error)
		}
	}
}

// TestTamperedPayloadFails proves a single changed field breaks the signature.
func TestTamperedPayloadFails(t *testing.T) {
	data, pub := load(t)
	doc := decodeT(t, data)
	ctx := doc["payload"].(map[string]any)["claim"].(map[string]any)["context"].(map[string]any)
	ctx["amount"] = json.Number("1") // was 50000, changed after signing
	r := VerifyReceipt(doc, pub)
	if r.Valid {
		t.Fatal("expected invalid after payload tamper")
	}
	if r.Checks.Signature {
		t.Fatal("expected signature=false after payload tamper")
	}
}

// TestWrongKeyFails proves an unrelated key does not verify the signature.
func TestWrongKeyFails(t *testing.T) {
	data, _ := load(t)
	r := VerifyReceiptJSON(data, randomPubKey(t))
	if r.Valid {
		t.Fatal("expected invalid with wrong key")
	}
	if r.Checks.Signature {
		t.Fatal("expected signature=false with wrong key")
	}
}

// TestTamperedAnchorFails proves a broken Merkle root is rejected.
func TestTamperedAnchorFails(t *testing.T) {
	data, pub := load(t)
	doc := decodeT(t, data)
	doc["anchor"].(map[string]any)["merkle_root"] = strings.Repeat("0", 64)
	r := VerifyReceipt(doc, pub)
	if r.Valid {
		t.Fatal("expected invalid after anchor tamper")
	}
	if r.Checks.Anchor == nil || *r.Checks.Anchor {
		t.Fatalf("expected anchor=false after tamper: %+v", r.Checks)
	}
}

// TestReceiptAnchorShapes runs the anchor table that the Node, browser and
// Python suites also run: web.test.ts and test_receipt_shapes.py.
func TestReceiptAnchorShapes(t *testing.T) {
	data, pub := load(t)
	signed := decodeT(t, data)
	anchor := signed["anchor"].(map[string]any)
	with := func(member string, value any) map[string]any {
		changed := map[string]any{}
		for k, v := range anchor {
			changed[k] = v
		}
		changed[member] = value
		return changed
	}
	without := func(member string) map[string]any {
		changed := with(member, nil)
		delete(changed, member)
		return changed
	}
	yes, no := true, false

	type anchorCase struct {
		value any
		want  *bool // checks.anchor; nil means no anchor
		err   string
	}
	oneLeaf := with("merkle_proof", []any{})
	oneLeaf["merkle_root"] = anchor["leaf_hash"]
	cases := []anchorCase{
		{nil, nil, ""},
		{anchor, &yes, ""},
		{oneLeaf, &yes, ""},
	}
	one, zero, five := json.Number("1"), json.Number("0"), json.Number("5")
	refused := []any{
		"x", "", []any{one}, []any{}, one, zero, true, false,
		map[string]any{}, map[string]any{"alg": MerkleV2Alg},
		without("leaf_hash"), without("merkle_proof"), without("merkle_root"),
	}
	for _, v := range []any{nil, "", five, zero, false, []any{}, map[string]any{}} {
		refused = append(refused, with("leaf_hash", v), with("merkle_root", v))
	}
	for _, v := range []any{nil, "x", "", five, zero, false, map[string]any{}} {
		refused = append(refused, with("merkle_proof", v))
	}
	for _, v := range refused {
		cases = append(cases, anchorCase{v, &no, anchorIncomplete})
	}

	check := func(name string, r Result, c anchorCase) {
		t.Helper()
		if !r.Checks.Version || !r.Checks.Signature {
			t.Fatalf("%s: version and signature must pass: %+v", name, r)
		}
		if (r.Checks.Anchor == nil) != (c.want == nil) || (c.want != nil && *r.Checks.Anchor != *c.want) {
			t.Errorf("%s: unexpected checks.anchor: %+v", name, r.Checks)
		}
		if want := c.want == nil || *c.want; r.Valid != want {
			t.Errorf("%s: valid = %v, want %v", name, r.Valid, want)
		}
		if r.Error != c.err {
			t.Errorf("%s: error = %q, want %q", name, r.Error, c.err)
		}
	}
	verify := func(value any, opts ...Option) Result {
		t.Helper()
		signed["anchor"] = value
		raw, err := json.Marshal(signed)
		if err != nil {
			t.Fatal(err)
		}
		return VerifyReceiptJSON(raw, pub, opts...)
	}
	for _, c := range cases {
		name := "anchor " + Canonicalize(c.value)
		// With and without the legacy opt-in, the result is the same.
		check(name, verify(c.value), c)
		check(name+" (legacy opt-in)", verify(c.value, WithAllowLegacyMerkle()), c)
	}

	// A complete legacy anchor verifies only under the opt-in.
	step := anchor["merkle_proof"].([]any)[0].(map[string]any)
	pair := []string{anchor["leaf_hash"].(string), step["hash"].(string)}
	sort.Strings(pair)
	root := sha256.Sum256([]byte(pair[0] + pair[1]))
	legacy := without("alg")
	legacy["merkle_root"] = hex.EncodeToString(root[:])
	check("legacy anchor", verify(legacy), anchorCase{legacy, &no, ""})
	check("legacy anchor (legacy opt-in)", verify(legacy, WithAllowLegacyMerkle()), anchorCase{legacy, &yes, ""})

	delete(signed, "anchor")
	check("no anchor member", VerifyReceipt(signed, pub), cases[0])
}

// TestIncompleteAnchorFails proves that an anchor which is present but
// incomplete makes the receipt invalid instead of being skipped, and that an
// absent or null anchor is no anchor.
func TestIncompleteAnchorFails(t *testing.T) {
	data, pub := load(t)
	set := func(member string, value any) func(map[string]any) any {
		return func(a map[string]any) any { a[member] = value; return a }
	}
	without := func(member string) func(map[string]any) any {
		return func(a map[string]any) any { delete(a, member); return a }
	}
	fixed := func(value any) func(map[string]any) any {
		return func(map[string]any) any { return value }
	}
	cases := map[string]func(map[string]any) any{
		"empty object":      fixed(map[string]any{}),
		"no leaf_hash":      without("leaf_hash"),
		"no merkle_root":    without("merkle_root"),
		"no merkle_proof":   without("merkle_proof"),
		"empty leaf_hash":   set("leaf_hash", ""),
		"empty merkle_root": set("merkle_root", ""),
		"null leaf_hash":    set("leaf_hash", nil),
		"null merkle_proof": set("merkle_proof", nil),
		"object as proof":   set("merkle_proof", map[string]any{}),
		"number as root":    set("merkle_root", json.Number("7")),
		"string":            fixed("pending"),
		"list":              fixed([]any{}),
		"number":            fixed(json.Number("1")),
		"false":             fixed(false),
		"empty string":      fixed(""),
	}
	for name, change := range cases {
		doc := decodeT(t, data)
		doc["anchor"] = change(doc["anchor"].(map[string]any))
		for _, opts := range [][]Option{nil, {WithAllowLegacyMerkle()}} {
			r := VerifyReceipt(doc, pub, opts...)
			if r.Valid || !r.Checks.Signature {
				t.Fatalf("%s: expected an invalid receipt with a good signature: %+v", name, r)
			}
			if r.Checks.Anchor == nil || *r.Checks.Anchor || !strings.HasPrefix(r.Error, "anchor_incomplete: ") {
				t.Fatalf("%s: expected anchor=false with a named reason: %+v", name, r)
			}
		}
	}

	doc := decodeT(t, data)
	doc["anchor"] = nil
	if r := VerifyReceipt(doc, pub); !r.Valid || r.Checks.Anchor != nil {
		t.Fatalf("a null anchor is no anchor: %+v", r)
	}
	delete(doc, "anchor")
	if r := VerifyReceipt(doc, pub); !r.Valid || r.Checks.Anchor != nil {
		t.Fatalf("a receipt without an anchor is complete: %+v", r)
	}
}

// TestCanonicalizeVectors locks the canonical-JSON encoding (depth-first key
// sort, order-preserved arrays, JSON.stringify-compatible scalars).
func TestCanonicalizeVectors(t *testing.T) {
	cases := []struct{ in, want string }{
		{`{"z":[3,1,2],"a":{"y":true,"x":null},"s":"hi"}`, `{"a":{"x":null,"y":true},"s":"hi","z":[3,1,2]}`},
		{`{"amount":50000,"ok":false}`, `{"amount":50000,"ok":false}`},
		{`{"nested":{"b":1,"a":2}}`, `{"nested":{"a":2,"b":1}}`},
		{`{"@version":"EP-RECEIPT-v1","action":{"action_type":"payment.release","amount_usd":1.0,"risk_score":-0.0},"context":{"�":"replacement_char","🙂":"slight_smile"},"entity_id":"ep_entity_poc_test","signoffs":[]}`, `{"@version":"EP-RECEIPT-v1","action":{"action_type":"payment.release","amount_usd":1,"risk_score":0},"context":{"🙂":"slight_smile","�":"replacement_char"},"entity_id":"ep_entity_poc_test","signoffs":[]}`},
	}
	for _, c := range cases {
		got := Canonicalize(decodeT(t, []byte(c.in)))
		if got != c.want {
			t.Errorf("Canonicalize(%s)\n  got  %s\n  want %s", c.in, got, c.want)
		}
	}
	// String escaping matches JSON.stringify: quote, backslash, newline, tab.
	if got := encodeString("a\"b\\c\n\t"); got != `"a\"b\\c\n\t"` {
		t.Errorf("encodeString escaping wrong: %s", got)
	}
	edge := Canonicalize(decodeT(t, []byte(cases[3].in)))
	sum := sha256.Sum256([]byte(edge))
	if got := hex.EncodeToString(sum[:]); got != "49c642930186d4ed0324c6099f077c38a16cac19e327c2f58bb76f19a33351b2" {
		t.Fatalf("edge vector hash mismatch: %s", got)
	}
	if IsCanonicalizable(decodeT(t, []byte(`{"unsafe":1e20}`))) {
		t.Fatal("unsafe non-safe integer must be outside canonicalization profile")
	}
	if IsCanonicalizable(decodeT(t, []byte(`{"fractional":1.25}`))) {
		t.Fatal("fractional number must be outside canonicalization profile")
	}
}

// TestMerkleAnchorDirect exercises the proof folder independently of a receipt.
func TestMerkleAnchorDirect(t *testing.T) {
	// leaf folded with one right sibling: root = sha256(sorted(leaf+sib)).
	leaf := "778cca54937b133e6c71ed13ea953a2579588c641782e0e15ab3339a84560609"
	sib := "c91e40cb06ad90f0a4556fcc54d9489f7f59cca27494ae05ffe411ee9fdaaed7"
	root := "78be6a4b21e0e3280d6bf9f7d0aa2226ba9926f35cf4c298500c545e27ae5ead"
	proof := []any{map[string]any{"hash": sib, "position": "right"}}
	if !VerifyMerkleAnchor(leaf, proof, root) {
		t.Fatal("expected valid Merkle proof")
	}
	if VerifyMerkleAnchor(leaf, proof, strings.Repeat("f", 64)) {
		t.Fatal("expected invalid against wrong root")
	}
}
