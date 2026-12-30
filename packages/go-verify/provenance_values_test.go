// SPDX-License-Identifier: Apache-2.0
package emiliaverify

import (
	"encoding/json"
	"fmt"
	"math"
	"math/rand"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

// Provenance documents are written by whoever presents them. Scope containment
// is checked against its definition on generated scopes and stays fast on long
// ones; whatever a presenter puts into a member, the verifier answers with a
// verdict. Mirrors tests/provenance-scope-containment.test.ts,
// tests/provenance-hostile-values.test.ts and the Python test_provenance_values.py.

func scopeContains(parent, child any) bool {
	return provScopeContained(map[string]any{"scope": parent}, map[string]any{"scope": child})
}

var definedActionType = regexp.MustCompile(`^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$`)

func definedToken(token any) (string, bool) {
	text, isText := token.(string)
	return text, isText && (text == "*" || definedActionType.MatchString(strings.TrimSuffix(text, ".*")))
}

// containedByDefinition tests every child token against every parent token.
func containedByDefinition(parent, child []any) bool {
	for _, raw := range child {
		token, ok := definedToken(raw)
		if !ok {
			return false
		}
		permitted := false
		for _, rawGrant := range parent {
			grant, wellFormed := definedToken(rawGrant)
			if !wellFormed {
				continue
			}
			action := strings.TrimSuffix(token, ".*")
			switch {
			case token == "*":
				permitted = permitted || grant == "*"
			case grant == "*" || grant == action:
				permitted = true
			case strings.HasSuffix(grant, ".*"):
				permitted = permitted || strings.HasPrefix(action+".", strings.TrimSuffix(grant, "*"))
			}
		}
		if !permitted {
			return false
		}
	}
	return true
}

func TestScopeContainmentAgreesWithItsDefinition(t *testing.T) {
	pick := rand.New(rand.NewSource(7))
	segments := []string{"a", "b", "ab", "a-b", "c_1"}
	odd := []any{"*", "", ".*", "a..b", ".a", "a.", "a*", "a.*.b", float64(7), nil, []any{"a"}, "a\n"}
	scope := func() []any {
		tokens := []any{}
		for n := pick.Intn(7); n > 0; n-- {
			parts := []string{}
			for m := 1 + pick.Intn(4); m > 0; m-- {
				parts = append(parts, segments[pick.Intn(len(segments))])
			}
			path := strings.Join(parts, ".")
			tokens = append(tokens, []any{path, path, path + ".*", path + ".*", odd[pick.Intn(len(odd))]}[pick.Intn(5)])
		}
		return tokens
	}
	const runs = 20_000
	contained := 0
	for run := 0; run < runs; run++ {
		parent, child := scope(), scope()
		want := containedByDefinition(parent, child)
		if want {
			contained++
		}
		if got := scopeContains(parent, child); got != want {
			t.Fatalf("parent %q child %q: got %v, want %v", parent, child, got, want)
		}
	}
	if contained < runs/10 || contained > runs*9/10 {
		t.Fatalf("the generated scopes must exercise both answers: %d of %d contained", contained, runs)
	}
}

func TestScopeContainmentTimeFollowsTheLengthOfTheScopes(t *testing.T) {
	parent, child := []any{}, []any{}
	for i := 0; i < 20_000; i++ {
		parent = append(parent, fmt.Sprintf("area%d.desk%d.*", i, i))
		child = append(child, fmt.Sprintf("area%d.desk%d.release", i, i))
	}
	started := time.Now()
	if !scopeContains(parent, child) || scopeContains(parent, append(child, "area20000.desk20000.release")) {
		t.Fatal("wrong containment answer")
	}
	if elapsed := time.Since(started); elapsed > 5*time.Second {
		t.Fatalf("containment took %v", elapsed)
	}
}

func TestChildScopeThatIsNotAListIsAViolation(t *testing.T) {
	for _, child := range []any{"payment.release", map[string]any{"0": "payment.release"}, float64(7), true, ""} {
		if scopeContains([]any{"*"}, child) {
			t.Errorf("%#v counted as a contained scope", child)
		}
	}
	if !scopeContains([]any{"*"}, nil) {
		t.Error("a missing scope is judged at the leaf, not here")
	}
}

type provenanceVector struct {
	ID     string `json:"id"`
	Expect struct {
		Valid bool `json:"valid"`
	} `json:"expect"`
	Chain  map[string]any `json:"provenance_chain"`
	Keys   map[string]any `json:"delegation_keys"`
	Root   map[string]any `json:"root_verification"`
	Action map[string]any `json:"action_verification"`
	NowMs  float64        `json:"now_ms"`
}

// loadTwoLinkChain returns a fresh copy of a valid document with two delegations.
func loadTwoLinkChain(t *testing.T) provenanceVector {
	t.Helper()
	raw, err := os.ReadFile("../../conformance/vectors/provenance.exec.v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Vectors []provenanceVector `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	for _, vector := range corpus.Vectors {
		if links, _ := vector.Chain["delegation_chain"].([]any); vector.Expect.Valid && len(links) == 2 {
			return vector
		}
	}
	t.Fatal("no valid document with two delegations")
	return provenanceVector{}
}

func (v provenanceVector) verify() ProvenanceResult {
	return VerifyProvenanceOffline(v.Chain, map[string]any{
		"delegationKeys": v.Keys, "rootVerification": v.Root, "actionVerification": v.Action, "now": v.NowMs,
	})
}

// eachMember calls visit with a setter for every member of a decoded value.
func eachMember(value any, visit func(set func(any), current any)) {
	switch node := value.(type) {
	case map[string]any:
		for key, member := range node {
			visit(func(replacement any) { node[key] = replacement }, member)
			eachMember(member, visit)
		}
	case []any:
		for i, member := range node {
			visit(func(replacement any) { node[i] = replacement }, member)
			eachMember(member, visit)
		}
	}
}

func TestEveryMisplacedProvenanceValueGetsAVerdict(t *testing.T) {
	vector := loadTwoLinkChain(t)
	if !vector.verify().Valid {
		t.Fatal("the untouched document must verify")
	}
	hostile := map[string]any{"toString": float64(1)}
	eachMember(vector.Chain, func(set func(any), current any) {
		for _, value := range []any{hostile, []any{hostile}, []any{}, nil, float64(7), "\xff"} {
			set(value)
			vector.verify() // must return; a panic fails the test
		}
		set(current)
	})
	if !vector.verify().Valid {
		t.Fatal("the document was not restored")
	}
}

func TestDelegationChainMustBeAListOfLinks(t *testing.T) {
	for name, change := range map[string]func([]any) any{
		"a missing link":             func(links []any) any { return []any{links[0], nil} },
		"a list as a link":           func(links []any) any { return []any{links[0], []any{}} },
		"a chain that is not a list": func(links []any) any { return map[string]any{"0": links[0], "1": links[1]} },
		"a chain of text":            func([]any) any { return "none" },
		"an order that is not a number": func(links []any) any {
			links[1].(map[string]any)["sequence"] = "1"
			return links
		},
	} {
		vector := loadTwoLinkChain(t)
		vector.Chain["delegation_chain"] = change(vector.Chain["delegation_chain"].([]any))
		if got := vector.verify(); got.Valid || got.Checks["chain_links_bound"] {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestConstraintsWithoutNamedKeysMustBeRepeatedUnchanged(t *testing.T) {
	for _, tc := range []struct{ parent, child any }{
		{map[string]any{"max": float64(5)}, "max"}, {"eu-only", "anywhere"}, {[]any{"eu"}, []any{"us"}},
		{"eu-only", nil}, {float64(5), float64(6)},
	} {
		if constraintsMonotonic(tc.parent, tc.child) {
			t.Errorf("%#v relaxed to %#v", tc.parent, tc.child)
		}
		if !constraintsMonotonic(tc.parent, tc.parent) {
			t.Errorf("%#v repeated unchanged was refused", tc.parent)
		}
	}
	for _, nothing := range []any{nil, "", false, float64(0), []any{}, map[string]any{}} {
		if !constraintsMonotonic(nothing, map[string]any{"max": float64(5)}) {
			t.Errorf("%#v constrains nothing, so a child may add constraints", nothing)
		}
	}
}

func TestValueCapIsANumberOrPlainDecimalTextAndNeverNoCap(t *testing.T) {
	contained := func(parent, child any) bool {
		return provScopeContained(map[string]any{"max_value_usd": parent}, map[string]any{"max_value_usd": child})
	}
	for _, pair := range [][2]any{
		{1000, 500}, {"1000.50", "1000.50"}, {"1000.50", 1000}, {nil, 5000}, {1000, nil}, {json.Number("1000"), int64(1000)},
	} {
		if !contained(pair[0], pair[1]) {
			t.Errorf("parent %v child %v: an ordinary cap was refused", pair[0], pair[1])
		}
	}
	if contained("1000.50", 1001) {
		t.Error("a cap above its parent was contained")
	}
	for _, unreadable := range []any{
		"", " 500 ", "0x10", "1e2", "5_0", "+5", ".5", "5.", "1,000", "NaN", "Infinity", strings.Repeat("9", 400), "\u0665",
		true, []any{}, []any{float64(5)}, map[string]any{}, math.NaN(), math.Inf(1), json.Number("1e999"),
	} {
		if contained(nil, unreadable) || contained(1000, unreadable) {
			t.Errorf("%#v counted as no cap", unreadable)
		}
	}

	// A readable text cap binds every later delegation, also through a link without one.
	vector := loadTwoLinkChain(t)
	links := vector.Chain["delegation_chain"].([]any)
	first, second := links[0].(map[string]any), links[1].(map[string]any)
	first["max_value_usd"], second["max_value_usd"] = "1000.50", float64(5000)
	if vector.verify().Checks["scope_containment"] {
		t.Error("a later delegation exceeded a text cap")
	}
}

func TestClockThatIsNotAFiniteNumberIsRefused(t *testing.T) {
	vector := loadTwoLinkChain(t)
	run := func(now any) ProvenanceResult {
		return VerifyProvenanceOffline(vector.Chain, map[string]any{
			"delegationKeys": vector.Keys, "rootVerification": vector.Root, "actionVerification": vector.Action, "now": now,
		})
	}
	for _, now := range []any{vector.NowMs, int64(vector.NowMs), int(vector.NowMs), json.Number(fmt.Sprintf("%.0f", vector.NowMs))} {
		if !run(now).Valid {
			t.Errorf("now %T: an ordinary clock was refused", now)
		}
	}
	for _, now := range []any{math.NaN(), math.Inf(1), math.Inf(-1), "2026-06-13T12:00:00Z", true, []any{}} {
		if got := run(now); got.Valid || got.Checks["delegations_not_expired"] {
			t.Errorf("now %#v: %+v", now, got)
		}
	}
}

func TestNobodyContinuesADelegationThatNamesNobody(t *testing.T) {
	for _, delegatee := range []any{nil, "", float64(7), []any{"ep:agent:A"}} {
		for _, claimed := range []any{delegatee, "ep:agent:stranger"} {
			vector := loadTwoLinkChain(t)
			links := vector.Chain["delegation_chain"].([]any)
			links[0].(map[string]any)["delegatee"] = delegatee
			second := links[1].(map[string]any)
			second["delegator"], second["parent_ref"] = claimed, claimed
			if vector.verify().Checks["chain_links_bound"] {
				t.Errorf("%#v was continued by %#v", delegatee, claimed)
			}
		}
	}
}
