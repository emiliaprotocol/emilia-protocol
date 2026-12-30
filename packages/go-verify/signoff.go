// SPDX-License-Identifier: Apache-2.0
// EP-SIGNOFF-v1 (WebAuthn ECDSA P-256 device signoff) + EP-QUORUM-v1 (multi-party
// M-of-N / ordered approval). Cross-language parity with packages/verify
// (quorum.js) and python-verify — same canonicalization, same fail-closed
// predicates, so the SAME conformance vectors verify identically in all three.
package emiliaverify

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

const flagUP = 0x01
const flagUV = 0x04

// SignoffResult mirrors the JS verifyWebAuthnSignoff return.
type SignoffResult struct {
	Valid  bool            `json:"valid"`
	Checks map[string]bool `json:"checks"`
}

func getMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}
func getStr(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}

// VerifyWebAuthnSignoff preserves the v2 fixed-arity API. rpID "" skips the
// audience check (matches JS opts.rpId absent). Call
// VerifyWebAuthnSignoffWithOrigins when the relying party pins origins.
func VerifyWebAuthnSignoff(signoff map[string]any, approverPubKeyB64u string, rpID string) SignoffResult {
	return verifyWebAuthnSignoff(signoff, approverPubKeyB64u, rpID)
}

// VerifyWebAuthnSignoffWithOrigins verifies the same Class-A ceremony and also
// requires clientDataJSON.origin to equal one relying-party-pinned origin.
func VerifyWebAuthnSignoffWithOrigins(signoff map[string]any, approverPubKeyB64u string, rpID string, allowedOrigins []string) SignoffResult {
	return verifyWebAuthnSignoff(signoff, approverPubKeyB64u, rpID, allowedOrigins)
}

func verifyWebAuthnSignoff(signoff map[string]any, approverPubKeyB64u string, rpID string, allowedOrigins ...[]string) SignoffResult {
	checks := map[string]bool{
		"challenge_binding": false, "client_data_type": false, "user_present": false,
		"user_verified": false, "signature": false,
	}
	rpChecked := false
	rpOK := true
	if signoff == nil {
		return SignoffResult{false, checks}
	}
	ctx := signoff["context"]
	wa := getMap(signoff["webauthn"])
	if ctx == nil || wa == nil {
		return SignoffResult{false, checks}
	}
	adB64, cdB64, sigB64 := getStr(wa, "authenticator_data"), getStr(wa, "client_data_json"), getStr(wa, "signature")
	if adB64 == "" || cdB64 == "" || sigB64 == "" {
		return SignoffResult{false, checks}
	}
	cdBytes, err := b64urlDecode(cdB64)
	if err != nil {
		return SignoffResult{false, checks}
	}
	client, err := decodeStrictJSONObject(cdBytes)
	if err != nil {
		return SignoffResult{false, checks}
	}
	sum := sha256.Sum256([]byte(Canonicalize(ctx)))
	expected := base64.RawURLEncoding.EncodeToString(sum[:])
	checks["challenge_binding"] = getStr(client, "challenge") == expected
	checks["client_data_type"] = getStr(client, "type") == "webauthn.get"
	originOK := true
	if len(allowedOrigins) > 0 {
		originOK = false
		origin := getStr(client, "origin")
		for _, allowed := range allowedOrigins[0] {
			if origin == allowed {
				originOK = true
				break
			}
		}
		if crossOrigin, ok := client["crossOrigin"].(bool); ok && crossOrigin {
			originOK = false
		}
		checks["origin"] = originOK
	}

	ad, err := b64urlDecode(adB64)
	if err != nil || len(ad) < 37 {
		return SignoffResult{false, checks}
	}
	flags := ad[32]
	checks["user_present"] = flags&flagUP == flagUP
	checks["user_verified"] = flags&flagUV == flagUV
	if rpID != "" {
		h := sha256.Sum256([]byte(rpID))
		rpOK = subtle.ConstantTimeCompare(h[:], ad[:32]) == 1
		rpChecked = true
		checks["rp_id_hash"] = rpOK
	}
	signed := append(append([]byte{}, ad...), func() []byte { s := sha256.Sum256(cdBytes); return s[:] }()...)
	der, err := b64urlDecode(approverPubKeyB64u)
	if err == nil {
		if pubAny, e := x509.ParsePKIXPublicKey(der); e == nil {
			if pub, ok := pubAny.(*ecdsa.PublicKey); ok {
				sig, e2 := b64urlDecode(sigB64)
				if e2 == nil {
					h := sha256.Sum256(signed)
					checks["signature"] = ecdsa.VerifyASN1(pub, h[:], sig)
				}
			}
		}
	}
	valid := checks["challenge_binding"] && checks["client_data_type"] && checks["user_present"] &&
		checks["user_verified"] && checks["signature"] && (!rpChecked || rpOK) && originOK
	return SignoffResult{valid, checks}
}

// QuorumResult mirrors the JS verifyQuorum return.
type QuorumResult struct {
	Valid  bool            `json:"valid"`
	Checks map[string]bool `json:"checks"`
	// Reason names a refusal the checks alone do not explain (mirrors quorum.ts `reason`).
	Reason string `json:"reason,omitempty"`
}

// sharedByAllContexts reports whether no context carries field, or all of them
// carry one non-empty string.
func sharedByAllContexts(contexts []map[string]any, field string) bool {
	carried := []any{}
	for _, context := range contexts {
		if value, present := context[field]; present {
			carried = append(carried, value)
		}
	}
	if len(carried) == 0 {
		return true
	}
	first, _ := carried[0].(string)
	for _, value := range carried {
		if text, isString := value.(string); !isString || text != first {
			return false
		}
	}
	return first != "" && len(carried) == len(contexts)
}

// VerifyQuorum preserves the v2 fixed-arity API and verifies an EP-QUORUM-v1
// document. Call VerifyQuorumWithOrigins when the relying party pins origins.
func VerifyQuorum(quorum map[string]any, rpID string) QuorumResult {
	return verifyQuorum(quorum, rpID)
}

// VerifyQuorumWithOrigins verifies every member ceremony against the same
// relying-party-pinned origin set in addition to the quorum predicates.
func VerifyQuorumWithOrigins(quorum map[string]any, rpID string, allowedOrigins []string) QuorumResult {
	return verifyQuorum(quorum, rpID, allowedOrigins)
}

// VerifyQuorumWithPolicy additionally pins the complete relying-party policy.
// The unpinned APIs verify internal consistency, not an externally required floor.
func VerifyQuorumWithPolicy(quorum map[string]any, rpID string, allowedOrigins []string, expectedPolicy map[string]any) QuorumResult {
	expected := Canonicalize(expectedPolicy)
	actual := Canonicalize(getMap(quorum["policy"]))
	if expectedPolicy == nil || expected != actual {
		result := verifyQuorum(nil, rpID, allowedOrigins)
		result.Reason = "quorum_policy_mismatch"
		return result
	}
	return verifyQuorum(quorum, rpID, allowedOrigins)
}

func verifyQuorum(quorum map[string]any, rpID string, allowedOrigins ...[]string) QuorumResult {
	checks := map[string]bool{
		"all_signatures_valid": false, "action_binding": false, "decisions_approved": false,
		"authorization_instance_shared": false, "audience_shared": false, "distinct_humans": false,
		"distinct_keys": false, "initiator_excluded": false, "roles_admitted": false,
		"threshold_met": false, "order_satisfied": false, "chain_linked": false,
		"within_window": false, "required_algorithms_satisfied": false,
	}
	if quorum == nil {
		return QuorumResult{Valid: false, Checks: checks}
	}
	policy := getMap(quorum["policy"])
	membersAny, _ := quorum["members"].([]any)
	actionHash := getStr(quorum, "action_hash")
	if policy == nil || len(membersAny) == 0 || actionHash == "" {
		return QuorumResult{Valid: false, Checks: checks}
	}
	members := make([]map[string]any, len(membersAny))
	for i, m := range membersAny {
		members[i] = getMap(m)
	}
	mode := getStr(policy, "mode")
	if mode != "threshold" && mode != "ordered" {
		return QuorumResult{Valid: false, Checks: checks}
	}
	distinctHumans := true
	if v, ok := policy["distinct_humans"].(bool); ok {
		distinctHumans = v
	}
	windowSec := 900.0
	if v, ok := toFloat(policy["window_sec"]); ok {
		windowSec = v
	}
	eligAny, _ := policy["approvers"].([]any)
	eligible := make([]map[string]any, len(eligAny))
	for i, e := range eligAny {
		eligible[i] = getMap(e)
	}
	var required int
	if v, ok := toFloat(policy["required"]); ok && v == float64(int(v)) && int(v) > 0 {
		// Integrality guard (mirrors trust_receipt.go and coerceRequiredApprovals):
		// a fractional threshold like 2.5 must NOT be truncated to 2, and a bool
		// (toFloat has no bool case, so ok=false) must NOT be read as 1.
		required = int(v)
	}
	if required <= 0 || len(eligible) == 0 || required > len(eligible) {
		return QuorumResult{Valid: false, Checks: checks}
	}

	// Hybrid coverage policy (mirrors quorum.ts parseRequiredAlgorithms). A
	// present-but-unparseable requirement is a named refusal, never a no-op.
	var requiredAlgorithms []string
	if raw, present := policy["required_algorithms"]; present && raw != nil {
		list, ok := raw.([]any)
		if !ok || len(list) == 0 {
			return QuorumResult{Valid: false, Checks: checks, Reason: "required_algorithms_malformed"}
		}
		seenAlg := map[string]bool{}
		for _, a := range list {
			name, isStr := a.(string)
			if !isStr || (name != "ES256" && name != "ML-DSA-65") {
				return QuorumResult{Valid: false, Checks: checks, Reason: "required_algorithms_unknown:" + fmt.Sprint(a)}
			}
			if seenAlg[name] {
				return QuorumResult{Valid: false, Checks: checks, Reason: "required_algorithms_duplicate:" + name}
			}
			seenAlg[name] = true
			requiredAlgorithms = append(requiredAlgorithms, name)
		}
		if mode == "ordered" {
			return QuorumResult{Valid: false, Checks: checks, Reason: "required_algorithms_ordered_unsupported"}
		}
	}

	ctxOf := func(m map[string]any) map[string]any { return getMap(getMap(m["signoff"])["context"]) }
	allSigs, allBound := true, true
	issued := make([]int64, len(members))
	issuedOK := make([]bool, len(members))
	memberValid := make([]bool, len(members))
	memberAlg := make([]string, len(members)) // "" = no recognized algorithm
	for i, m := range members {
		r := verifyWebAuthnSignoff(getMap(m["signoff"]), getStr(m, "approver_public_key"), rpID, allowedOrigins...)
		memberValid[i] = r.Valid
		memberAlg[i] = credentialAlgorithm(getStr(m, "approver_public_key"))
		if !r.Valid {
			allSigs = false
		}
		if getStr(ctxOf(m), "action_hash") != actionHash {
			allBound = false
		}
		issued[i], issuedOK[i] = parseMillis(getStr(ctxOf(m), "issued_at"))
	}
	checks["all_signatures_valid"] = allSigs
	checks["action_binding"] = allBound

	// What the members signed: every one an approval, and all of the same
	// ceremony and for the same relying party wherever one of them names it.
	contexts := make([]map[string]any, len(members))
	allApproved := true
	for i, m := range members {
		contexts[i] = ctxOf(m)
		if !contextAuthorizes(contexts[i]) {
			allApproved = false
		}
	}
	checks["decisions_approved"] = allApproved
	checks["authorization_instance_shared"] = sharedByAllContexts(contexts, "authorization_instance")
	checks["audience_shared"] = sharedByAllContexts(contexts, "audience")
	reason := ""
	switch {
	case !checks["decisions_approved"]:
		reason = "quorum_decision_not_approved"
	case !checks["authorization_instance_shared"]:
		reason = "quorum_authorization_instance_mismatch"
	case !checks["audience_shared"]:
		reason = "quorum_audience_mismatch"
	}

	type idxMember struct {
		i int
		m map[string]any
	}
	counted := []idxMember{}
	for i, m := range members {
		if memberValid[i] && contextAuthorizes(contexts[i]) && getStr(contexts[i], "action_hash") == actionHash {
			counted = append(counted, idxMember{i, m})
		}
	}
	seen := map[string]int{}
	for _, c := range counted {
		seen[getStr(ctxOf(c.m), "approver")]++
	}
	dh := len(seen) == len(counted)
	checks["distinct_humans"] = !distinctHumans || dh

	// Distinct device keys: no single public key may fill two counted slots.
	// Key-uniqueness is a cryptographic floor, NOT a separation-of-duties
	// preference: it holds UNCONDITIONALLY, even when distinct_humans is disabled.
	// One key in two counted seats is one signer, never a quorum. Mirrors quorum.js.
	countedKeys := map[string]int{}
	for _, c := range counted {
		countedKeys[getStr(c.m, "approver_public_key")]++
	}
	checks["distinct_keys"] = len(countedKeys) == len(counted)

	// Initiator excluded (separation of duties): the human/agent that INITIATED
	// the action must never also approve it. Require context.initiator to be
	// present, the SAME across all counted members, and to differ from every
	// counted member's own approver identity. Mirrors quorum.js and
	// verifyTrustReceipt's initiator SoD check.
	initiatorExcluded := len(counted) > 0
	quorumInitiator := ""
	if len(counted) > 0 {
		quorumInitiator = getStr(ctxOf(counted[0].m), "initiator")
	}
	if quorumInitiator == "" {
		initiatorExcluded = false
	}
	for _, c := range counted {
		if getStr(ctxOf(c.m), "initiator") != quorumInitiator {
			initiatorExcluded = false
		}
		if getStr(ctxOf(c.m), "approver") == quorumInitiator {
			initiatorExcluded = false
		}
	}
	checks["initiator_excluded"] = initiatorExcluded

	// A seat is a role and a person. Written with only a blank between them,
	// "Smith" as "cfo John" would sit in the seat of "John Smith", the cfo.
	seat := func(role, approver any) string { return Canonicalize([]any{role, approver}) }
	eligibleSet := map[string]bool{}
	for _, e := range eligible {
		eligibleSet[seat(e["role"], e["approver"])] = true
	}
	rolesOK := len(counted) > 0
	for _, c := range counted {
		if !eligibleSet[seat(c.m["role"], ctxOf(c.m)["approver"])] {
			rolesOK = false
		}
	}
	checks["roles_admitted"] = rolesOK

	distinctElig := map[string]bool{}
	for _, c := range counted {
		if eligibleSet[seat(c.m["role"], ctxOf(c.m)["approver"])] {
			distinctElig[getStr(ctxOf(c.m), "approver")] = true
		}
	}
	checks["threshold_met"] = len(distinctElig) >= required

	if mode == "ordered" {
		seqOK := len(members) <= len(eligible)
		for idx, member := range members {
			if idx >= len(eligible) || getStr(member, "role") != getStr(eligible[idx], "role") ||
				getStr(ctxOf(member), "approver") != getStr(eligible[idx], "approver") {
				seqOK = false
			}
		}
		timesOK := true
		for idx := 0; idx < len(members); idx++ {
			if !issuedOK[idx] || (idx > 0 && !(issued[idx] > issued[idx-1])) {
				timesOK = false
			}
		}
		checks["order_satisfied"] = len(members) >= required && seqOK && timesOK
	} else {
		checks["order_satisfied"] = true
	}

	orderedChain, _ := policy["ordered_chain"].(bool)
	if mode == "ordered" && orderedChain {
		linked := getStr(policy, "ordered_chain_profile") == "EP-QUORUM-SIGNOFF-CHAIN-v1" && len(members) >= required && len(members) <= len(eligible)
		for idx := 0; idx < len(members); idx++ {
			context := ctxOf(members[idx])
			prev := getStr(context, "prev_signoff_hash")
			if _, legacy := context["prev_context_hash"]; legacy {
				linked = false
			}
			if idx == 0 {
				if _, present := context["prev_signoff_hash"]; present {
					linked = false
				}
			} else {
				sum := sha256.Sum256([]byte("EP-QUORUM-SIGNOFF-CHAIN-v1\x00" + Canonicalize(members[idx-1]["signoff"])))
				if prev != hex.EncodeToString(sum[:]) {
					linked = false
				}
			}
		}
		checks["chain_linked"] = linked
	} else {
		checks["chain_linked"] = true
	}

	if len(counted) > 0 {
		var mn, mx int64
		first := true
		ok := true
		for _, c := range counted {
			if !issuedOK[c.i] {
				ok = false
				break
			}
			if first {
				mn, mx, first = issued[c.i], issued[c.i], false
			}
			if issued[c.i] < mn {
				mn = issued[c.i]
			}
			if issued[c.i] > mx {
				mx = issued[c.i]
			}
		}
		checks["within_window"] = ok && float64(mx-mn) <= windowSec*1000
	}

	if requiredAlgorithms == nil {
		checks["required_algorithms_satisfied"] = true // policy absent: not applicable
	} else {
		order := []string{}
		algsByApprover := map[string]map[string]bool{}
		unrecognized := false
		for _, c := range counted {
			alg := memberAlg[c.i]
			if alg == "" {
				unrecognized = true
				continue
			}
			keyBytes, _ := json.Marshal(getStr(ctxOf(c.m), "approver"))
			key := string(keyBytes)
			if _, ok := algsByApprover[key]; !ok {
				algsByApprover[key] = map[string]bool{}
				order = append(order, key)
			}
			algsByApprover[key][alg] = true
		}
		missing := []string{}
		for _, key := range order {
			for _, alg := range requiredAlgorithms {
				if !algsByApprover[key][alg] {
					missing = append(missing, key+":"+alg)
				}
			}
		}
		checks["required_algorithms_satisfied"] = len(counted) > 0 && len(algsByApprover) > 0 && len(missing) == 0 && !unrecognized
		if !checks["required_algorithms_satisfied"] && reason == "" {
			switch {
			case unrecognized:
				reason = "required_algorithms_unrecognized_credential"
			case len(missing) > 0:
				reason = "required_algorithms_missing:" + strings.Join(missing, ",")
			default:
				reason = "required_algorithms_no_counted_members"
			}
		}
	}

	valid := checks["all_signatures_valid"] && checks["action_binding"] && checks["decisions_approved"] &&
		checks["authorization_instance_shared"] && checks["audience_shared"] && checks["distinct_humans"] &&
		checks["distinct_keys"] && checks["initiator_excluded"] && checks["roles_admitted"] &&
		checks["threshold_met"] && checks["order_satisfied"] && checks["chain_linked"] &&
		checks["within_window"] && checks["required_algorithms_satisfied"]
	return QuorumResult{Valid: valid, Checks: checks, Reason: reason}
}

// credentialAlgorithm names the signature algorithm an enrolled Class A
// credential is for, read from the KEY itself (canonical base64url SPKI DER),
// never from a caller-supplied label. This runtime verifies ES256 only; any
// other key, or a non-canonical encoding, is "" (no recognized algorithm).
func credentialAlgorithm(spkiB64u string) string {
	der, err := b64urlDecode(spkiB64u)
	if err != nil {
		return ""
	}
	pubAny, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return ""
	}
	if pub, ok := pubAny.(*ecdsa.PublicKey); ok && pub.Curve == elliptic.P256() {
		return "ES256"
	}
	return ""
}
