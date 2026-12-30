// SPDX-License-Identifier: Apache-2.0
// EP-PROVENANCE-CHAIN-v1 offline verifier — Go parity with packages/verify/
// provenance.js and python-verify verify_provenance_offline. Composes
// VerifyTrustReceipt + delegation-chain / scope-containment checks. Fail-closed.
package emiliaverify

import (
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const ProvenanceVersion = "EP-PROVENANCE-CHAIN-v1"

var provenanceProofFields = []string{"delegation_id", "delegator", "delegatee", "scope", "max_value_usd", "expires_at", "constraints"}
var provenanceActionTypePattern = regexp.MustCompile(`^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*$`)

func validProvenanceVerificationProfile(profile map[string]any) ([]string, bool) {
	if profile == nil || getMap(profile["approver_keys"]) == nil || getStr(profile, "log_public_key") == "" || getStr(profile, "rp_id") == "" {
		return nil, false
	}
	origins, ok := stringSliceOption(profile, "allowed_origins")
	if !ok || len(origins) == 0 {
		return nil, false
	}
	for _, origin := range origins {
		if origin == "" {
			return nil, false
		}
	}
	return origins, true
}

// ProvenanceResult mirrors the JS { valid, checks } shape (advisory blocks omitted).
type ProvenanceResult struct {
	Valid  bool            `json:"valid"`
	Checks map[string]bool `json:"checks"`
}

// provApproval is one signoff that approves, with the context it signed.
type provApproval struct{ signoff, context map[string]any }

// provReceiptApprovals returns the signoffs of a receipt that approve. A receipt
// can verify while it carries a signed denial beside enough approvals, or a
// context nobody signed. Neither one authorizes anything here.
func provReceiptApprovals(receipt map[string]any) []provApproval {
	contexts := map[string]map[string]any{}
	ctxs, _ := receipt["contexts"].([]any)
	for _, c := range ctxs {
		if ctx := getMap(c); contextAuthorizes(ctx) {
			contexts[sha256HexOf(ctx)] = ctx
		}
	}
	approvals := []provApproval{}
	sos, _ := receipt["signoffs"].([]any)
	for _, so := range sos {
		signoff := getMap(so)
		if ctx, signed := contexts[hexStrip(signoff["context_hash"])]; signed {
			approvals = append(approvals, provApproval{signoff, ctx})
		}
	}
	return approvals
}

func provHasHumanSignoff(receipt map[string]any, humanClasses map[string]bool) bool {
	for _, approval := range provReceiptApprovals(receipt) {
		if humanClasses[getStr(approval.signoff, "key_class")] {
			return true
		}
	}
	return false
}

func provReceiptApprovers(receipt map[string]any) map[string]bool {
	ids := map[string]bool{}
	for _, approval := range provReceiptApprovals(receipt) {
		if a := getStr(approval.context, "approver"); a != "" {
			ids[a] = true
		}
		if a := getStr(approval.signoff, "approver_key_id"); a != "" {
			ids[a] = true
		}
	}
	return ids
}

// provLatestApprovalExpiry is the latest expiry among the approvals, as signed:
// the root's own time limit for the chain. It is empty when none is readable.
func provLatestApprovalExpiry(receipt map[string]any) string {
	latest := ""
	for _, approval := range provReceiptApprovals(receipt) {
		text := getStr(approval.context, "expires_at")
		if t, ok := parseMillis(text); ok {
			if previous, set := parseMillis(latest); !set || t > previous {
				latest = text
			}
		}
	}
	return latest
}

func provWellFormedScopeToken(token string) bool {
	if token == "*" {
		return true
	}
	candidate := token
	if strings.HasSuffix(candidate, ".*") {
		candidate = candidate[:len(candidate)-2]
	}
	return provenanceActionTypePattern.MatchString(candidate)
}

// provScopeIndex holds the well-formed grants of a scope and the lengths of its
// glob prefixes. A scope is presenter input. Indexing it once makes a containment
// check cost the size of the token being checked, not the size of the scope it is
// checked against. The answer is the same as testing the token against every grant.
type provScopeIndex struct {
	tokens            map[string]bool
	globPrefixLengths map[int]bool
}

func provIndexScope(scope any) provScopeIndex {
	index := provScopeIndex{tokens: map[string]bool{}, globPrefixLengths: map[int]bool{}}
	grants, _ := scope.([]any)
	for _, raw := range grants {
		grant, isText := raw.(string)
		if !isText || !provWellFormedScopeToken(grant) {
			continue
		}
		index.tokens[grant] = true
		if strings.HasSuffix(grant, ".*") {
			index.globPrefixLengths[len(grant)-2] = true
		}
	}
	return index
}

// permits reports whether the scope permits one action type: by the exact token,
// by "*", or by a "prefix.*" glob.
func (scope provScopeIndex) permits(actionType string) bool {
	if !provenanceActionTypePattern.MatchString(actionType) {
		return false
	}
	if scope.tokens["*"] || scope.tokens[actionType] {
		return true
	}
	for length := range scope.globPrefixLengths {
		if length <= len(actionType) && (length == len(actionType) || actionType[length] == '.') &&
			scope.tokens[actionType[:length]+".*"] {
			return true
		}
	}
	return false
}

func provScopeContained(parent, child map[string]any) bool {
	childScope, isList := child["scope"].([]any)
	if child["scope"] != nil && !isList {
		return false
	}
	parentScope := provIndexScope(parent["scope"])
	for _, token := range childScope {
		probe, isText := token.(string)
		if !isText || !provWellFormedScopeToken(probe) {
			return false
		}
		// A child glob is contained exactly when its prefix is permitted.
		contained := parentScope.tokens["*"]
		if probe != "*" {
			contained = parentScope.permits(strings.TrimSuffix(probe, ".*"))
		}
		if !contained {
			return false
		}
	}
	// Cap containment. A child without a cap inherits its parent's. A cap that is
	// there but cannot be read is a violation, also below a parent without one: it
	// must never turn into "no cap".
	if rawCap := child["max_value_usd"]; rawCap != nil {
		childCap, readable := provCap(rawCap)
		if !readable {
			return false
		}
		if parentCap, capped := provCap(parent["max_value_usd"]); capped && childCap > parentCap {
			return false
		}
	}
	if pExp, ok := parseMillis(getStr(parent, "expires_at")); ok {
		if cExp, ok2 := parseMillis(getStr(child, "expires_at")); ok2 && cExp > pExp {
			return false
		}
	}
	return true
}

// constraintsMonotonic mirrors packages/verify/provenance.js: a child may add
// constraints but never relax one its parent set (numeric ceilings tighten-only,
// array allow-lists subset-only, other types unchanged, no dropping a key).
func constraintsMonotonic(parent, child any) bool {
	if provConstrainsNothing(parent) {
		return true
	}
	parentC, childC := getMap(parent), getMap(child)
	if parentC == nil || childC == nil {
		// Without named keys there is nothing to compare one by one: the child
		// repeats the parent's constraints unchanged.
		return Canonicalize(parent) == Canonicalize(child)
	}
	for k, pv := range parentC {
		cv, ok := childC[k]
		if !ok {
			return false
		}
		pf, pn := toFloat(pv)
		cf, cn := toFloat(cv)
		pArr, pa := pv.([]any)
		cArr, ca := cv.([]any)
		if pn && cn {
			if cf > pf {
				return false
			}
		} else if pa && ca {
			pset := map[string]bool{}
			for _, x := range pArr {
				pset[Canonicalize(x)] = true
			}
			for _, x := range cArr {
				if !pset[Canonicalize(x)] {
					return false
				}
			}
		} else if Canonicalize(pv) != Canonicalize(cv) {
			return false
		}
	}
	return true
}

// provConstrainsNothing reports whether constraints are absent or empty.
func provConstrainsNothing(constraints any) bool {
	switch value := constraints.(type) {
	case nil:
		return true
	case bool:
		return !value
	case string:
		return value == ""
	case []any:
		return len(value) == 0
	case map[string]any:
		return len(value) == 0
	default:
		number, isNumber := toFloat(value)
		return isNumber && number == 0
	}
}

var provDecimalText = regexp.MustCompile(`^-?[0-9]+(\.[0-9]+)?$`)

// provCap reads a value cap: a number, or a plain decimal number as text.
func provCap(v any) (float64, bool) {
	amount, readable := toFloat(v)
	if text, isText := v.(string); isText && provDecimalText.MatchString(text) {
		parsed, err := strconv.ParseFloat(text, 64)
		amount, readable = parsed, err == nil
	}
	return amount, readable && !math.IsNaN(amount) && !math.IsInf(amount, 0)
}

func toFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case interface{ Float64() (float64, error) }: // json.Number from the package's UseNumber decode path
		f, err := n.Float64()
		return f, err == nil
	default:
		return 0, false
	}
}

func provVerifyDetached(att map[string]any) bool {
	if att == nil {
		return false
	}
	sp := getStr(att, "signed_payload_b64u")
	sig := getStr(att, "signature_b64u")
	pub := getStr(att, "public_key")
	if sp == "" || sig == "" || pub == "" {
		return false
	}
	if alg := getStr(att, "algorithm"); alg != "" && alg != "Ed25519" {
		return false
	}
	data, err := b64urlDecode(sp)
	if err != nil {
		return false
	}
	return ed25519VerifyBytes(data, pub, sig)
}

func provDelegationProofBytes(link map[string]any) string {
	subset := map[string]any{}
	for _, f := range provenanceProofFields {
		subset[f] = link[f]
	}
	return Canonicalize(subset)
}

// provDelegationLinks returns the delegation links in the order they name. The
// chain is not well formed unless it is a list of objects whose sequence is a
// number or missing.
func provDelegationLinks(presented any) ([]map[string]any, bool) {
	entries, isList := presented.([]any)
	if presented != nil && !isList {
		return nil, false
	}
	chain := make([]map[string]any, 0, len(entries))
	for _, entry := range entries {
		link := getMap(entry)
		if link == nil {
			return nil, false
		}
		if _, isNumber := toFloat(link["sequence"]); link["sequence"] != nil && !isNumber {
			return nil, false
		}
		chain = append(chain, link)
	}
	sort.SliceStable(chain, func(i, j int) bool {
		first, _ := toFloat(chain[i]["sequence"])
		second, _ := toFloat(chain[j]["sequence"])
		return first < second
	})
	return chain, true
}

// VerifyProvenanceOffline verifies an EP-PROVENANCE-CHAIN-v1 document. opts keys:
// humanKeyClasses ([]any), delegationKeys (map), rootVerification (map),
// actionVerification (map), now (milliseconds), allowUnsignedDelegations
// (bool), requireActionApprovalAlways (bool). Verification profiles are
// relying-party inputs; keys carried inside the document are never trust roots.
func VerifyProvenanceOffline(doc map[string]any, opts map[string]any) ProvenanceResult {
	checks := map[string]bool{
		"version": false, "root_receipt_valid": false, "root_human_signoff": false,
		"per_action_required": true, "action_receipt_valid": true, "action_human_signoff": true,
		"execution_binding": true, "chain_anchored": true, "chain_links_bound": true,
		"delegations_signed": true, "proof_key_bound": true, "delegations_not_expired": true,
		"scope_containment": true, "constraints_monotonic": true, "leaf_permits_action": true, "temporal_containment": true,
	}
	fail := func(k string) { checks[k] = false }

	// Parity with JS (opts.now ?? Date.now()) and Python: when the caller omits
	// `now`, expiry is enforced against wall-clock, never skipped. A clock that was
	// given but is not a finite number refuses. toFloat also accepts json.Number
	// from the UseNumber decode path, so the expiry gate is never silently disabled
	// just because `now` arrived as json.Number (the fail-open class of 0623bf8).
	now := float64(time.Now().UnixMilli())
	if given := opts["now"]; given != nil {
		nowMs, isNumber := toFloat(given)
		if !isNumber || math.IsNaN(nowMs) || math.IsInf(nowMs, 0) {
			fail("delegations_not_expired")
			return ProvenanceResult{false, checks}
		}
		now = nowMs
	}

	if doc == nil || getStr(doc, "@version") != ProvenanceVersion {
		return ProvenanceResult{false, checks}
	}
	checks["version"] = true

	humanClasses := map[string]bool{"A": true}
	if hc, ok := opts["humanKeyClasses"].([]any); ok && len(hc) > 0 {
		humanClasses = map[string]bool{}
		for _, c := range hc {
			if s, ok := c.(string); ok {
				humanClasses[s] = true
			}
		}
	}
	allowUnsigned, _ := opts["allowUnsignedDelegations"].(bool)
	requireAlways, _ := opts["requireActionApprovalAlways"].(bool)

	root := getMap(doc["root_signoff"])
	rootVerification := getMap(opts["rootVerification"])
	if rootVerification == nil {
		rootVerification = getMap(opts["root_verification"])
	}
	if root == nil || getMap(root["receipt"]) == nil {
		fail("root_receipt_valid")
	} else if _, ok := validProvenanceVerificationProfile(rootVerification); !ok {
		fail("root_receipt_valid")
	} else {
		rootOrigins, _ := validProvenanceVerificationProfile(rootVerification)
		r0 := VerifyTrustReceipt(getMap(root["receipt"]), map[string]any{
			"approverKeys":   rootVerification["approver_keys"],
			"logPublicKey":   rootVerification["log_public_key"],
			"rpId":           rootVerification["rp_id"],
			"allowedOrigins": rootOrigins,
		})
		checks["root_receipt_valid"] = r0.Valid
		checks["root_human_signoff"] = provHasHumanSignoff(getMap(root["receipt"]), humanClasses)
	}

	exec := getMap(doc["execution"])
	// opts.reversibilityAsserted is a predicate (not serializable); absent here,
	// so reversibility is never asserted and approval is required by default.
	reversibilityAsserted := false
	needApproval := requireAlways || !reversibilityAsserted
	approval := getMap(doc["action_approval"])
	actionVerification := getMap(opts["actionVerification"])
	if actionVerification == nil {
		actionVerification = getMap(opts["action_verification"])
	}
	if needApproval && getMap(approval["receipt"]) == nil {
		fail("per_action_required")
	}
	if ar := getMap(approval["receipt"]); ar != nil {
		if _, ok := validProvenanceVerificationProfile(actionVerification); !ok {
			fail("action_receipt_valid")
		} else {
			actionOrigins, _ := validProvenanceVerificationProfile(actionVerification)
			ra := VerifyTrustReceipt(ar, map[string]any{
				"approverKeys":   actionVerification["approver_keys"],
				"logPublicKey":   actionVerification["log_public_key"],
				"rpId":           actionVerification["rp_id"],
				"allowedOrigins": actionOrigins,
			})
			checks["action_receipt_valid"] = ra.Valid
		}
		if irr, _ := exec["irreversible"].(bool); irr {
			checks["action_human_signoff"] = provHasHumanSignoff(ar, humanClasses)
		}
		checks["execution_binding"] = hexStrip(exec["action_hash"]) == hexStrip(ar["action_hash"])
	}

	chain, wellFormed := provDelegationLinks(doc["delegation_chain"])
	if !wellFormed {
		fail("chain_links_bound")
		return ProvenanceResult{false, checks}
	}
	delegationKeys := getMap(opts["delegationKeys"])
	rootApprovers := provReceiptApprovers(getMap(root["receipt"]))
	rootScope := []any{}
	if at := getStr(getMap(getMap(root["receipt"])["action"]), "action_type"); at != "" {
		rootScope = []any{at}
	}
	parent := map[string]any{"scope": rootScope, "max_value_usd": nil}
	if expiry := provLatestApprovalExpiry(getMap(root["receipt"])); expiry != "" {
		parent["expires_at"] = expiry
	}

	if len(chain) > 0 {
		head := chain[0]
		// Anchor ONLY on the SIGNED delegator. parent_ref is not in
		// provenanceProofFields (unsigned, attacker-controlled).
		checks["chain_anchored"] = rootApprovers[getStr(head, "delegator")]
	}

	prevDelegatee := ""
	for position, link := range chain {
		// Every link after the head continues from the one its predecessor names. A
		// predecessor that names nobody is continued by nobody.
		if position > 0 && (prevDelegatee == "" ||
			getStr(link, "parent_ref") != prevDelegatee || getStr(link, "delegator") != prevDelegatee) {
			fail("chain_links_bound")
		}
		if exp, ok := parseMillis(getStr(link, "expires_at")); !ok || float64(exp) < now {
			fail("delegations_not_expired")
		}
		if proof := getMap(link["proof"]); proof != nil {
			sigOK := provVerifyDetached(proof)
			presented, _ := b64urlDecode(getStr(proof, "signed_payload_b64u"))
			if !sigOK || string(presented) != provDelegationProofBytes(link) {
				fail("delegations_signed")
			}
			boundKey := getStr(getMap(delegationKeys[getStr(link, "delegator")]), "public_key")
			if boundKey == "" {
				fail("proof_key_bound")
			} else if boundKey != getStr(proof, "public_key") {
				fail("proof_key_bound")
			}
		} else if !allowUnsigned {
			fail("delegations_signed")
		}
		if !provScopeContained(parent, link) {
			fail("scope_containment")
		}
		if !constraintsMonotonic(parent["constraints"], link["constraints"]) {
			fail("constraints_monotonic")
		}
		// narrow effective cap forward
		eff := parent["max_value_usd"]
		if linkCap, readable := provCap(link["max_value_usd"]); readable {
			if parentCap, capped := provCap(eff); !capped || linkCap < parentCap {
				eff = linkCap
			}
		}
		next := map[string]any{}
		for k, v := range link {
			next[k] = v
		}
		next["max_value_usd"] = eff
		parent = next
		prevDelegatee = getStr(link, "delegatee")
	}

	actionType := getStr(getMap(getMap(approval["receipt"])["action"]), "action_type")
	if actionType == "" {
		fail("leaf_permits_action")
	} else if !provIndexScope(parent["scope"]).permits(actionType) {
		fail("leaf_permits_action")
	}

	if ar := getMap(approval["receipt"]); ar != nil {
		if commit, ok := parseMillis(getStr(getMap(ar["consumption"]), "committed_at")); ok {
			if leafExp, ok2 := parseMillis(getStr(parent, "expires_at")); ok2 && commit > leafExp {
				fail("temporal_containment")
			}
		}
	}

	return ProvenanceResult{allTrue(checks), checks}
}
