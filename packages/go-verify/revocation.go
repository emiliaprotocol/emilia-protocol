// SPDX-License-Identifier: Apache-2.0
// EP-REVOCATION-v1 + EP-TIME-ATTESTATION-v1 — Go parity with packages/verify
// (revocation.js, time-attestation.js) and python-verify. Same canonicalization,
// same Ed25519 (asymmetric, key-pinned), same fail-closed predicates, so the
// SAME conformance vectors verify identically in all three languages.
package emiliaverify

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"math"
	"regexp"
	"strings"
	"time"
)

const RevocationVersion = "EP-REVOCATION-v1"
const TimeAttestationVersion = "EP-TIME-ATTESTATION-v1"

var revocationTargetTypes = map[string]bool{"receipt": true, "commit": true, "delegation": true}
var revocationStatementKeys = map[string]bool{
	"@version": true, "target_type": true, "target_id": true, "action_hash": true,
	"revoker_id": true, "revoked_at": true, "reason": true, "proof": true,
}
var revocationProofKeys = map[string]bool{
	"algorithm": true, "revoker_key_id": true, "signature_b64u": true, "public_key": true,
}

// CheckResult mirrors the JS { valid, checks } shape for the portable statements.
type CheckResult struct {
	Valid  bool            `json:"valid"`
	Checks map[string]bool `json:"checks"`
}

var digestText = regexp.MustCompile(`^(?:(sha256|sha384|sha512):)?([0-9a-fA-F]+)$`)

// readDigest reads a digest as "<algorithm>:<hex>"; bare hex means SHA-256. Anything
// else is "".
func readDigest(value any) string {
	text, _ := value.(string)
	read := digestText.FindStringSubmatch(text)
	if read == nil {
		return ""
	}
	algorithm := read[1]
	if algorithm == "" {
		algorithm = "sha256"
	}
	if len(read[2]) != map[string]int{"sha256": 64, "sha384": 96, "sha512": 128}[algorithm] {
		return ""
	}
	return algorithm + ":" + strings.ToLower(read[2])
}

func hexStrip(h any) string {
	s, ok := h.(string)
	if !ok {
		return ""
	}
	s = strings.ToLower(strings.TrimPrefix(s, "sha256:"))
	if len(s) != 64 {
		return ""
	}
	if _, err := hex.DecodeString(s); err != nil {
		return ""
	}
	return s
}

func ed25519VerifyBytes(data []byte, pubB64u, sigB64u string) bool {
	if len(data) == 0 || pubB64u == "" || sigB64u == "" {
		return false
	}
	der, err := b64urlDecode(pubB64u)
	if err != nil {
		return false
	}
	pubAny, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return false
	}
	pub, ok := pubAny.(ed25519.PublicKey)
	if !ok {
		return false
	}
	sig, err := b64urlDecode(sigB64u)
	if err != nil {
		return false
	}
	return ed25519.Verify(pub, data, sig)
}

func allTrue(checks map[string]bool) bool {
	for _, v := range checks {
		if !v {
			return false
		}
	}
	return true
}

func exactMapKeys(value map[string]any, allowed map[string]bool) bool {
	if len(value) != len(allowed) {
		return false
	}
	for key := range value {
		if !allowed[key] {
			return false
		}
	}
	return true
}

func revokerKeyID(publicKeyB64u string) string {
	der, err := b64urlDecode(publicKeyB64u)
	if err != nil || len(der) == 0 {
		return ""
	}
	pubAny, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return ""
	}
	if _, ok := pubAny.(ed25519.PublicKey); !ok {
		return ""
	}
	digest := sha256.Sum256(der)
	return "ep:revoker-key:sha256:" + hex.EncodeToString(digest[:])
}

func fullRevokerKeyID(value string) bool {
	const prefix = "ep:revoker-key:sha256:"
	if !strings.HasPrefix(value, prefix) || len(value) != len(prefix)+64 {
		return false
	}
	_, err := hex.DecodeString(value[len(prefix):])
	return err == nil && value == strings.ToLower(value)
}

func legacyRevokerKeyID(value string) bool {
	if value == "" || len(value) > 128 || strings.HasPrefix(value, "ep:revoker-key:sha256:") {
		return false
	}
	for _, char := range value {
		if !((char >= 'a' && char <= 'z') ||
			(char >= 'A' && char <= 'Z') ||
			(char >= '0' && char <= '9') ||
			strings.ContainsRune("._:#-", char)) {
			return false
		}
	}
	return true
}

func revocationSignedPayload(stmt map[string]any) []byte {
	return []byte(Canonicalize(map[string]any{
		"@version":    RevocationVersion,
		"action_hash": stmt["action_hash"],
		"reason":      stmt["reason"],
		"revoked_at":  stmt["revoked_at"],
		"revoker_id":  stmt["revoker_id"],
		"target_id":   stmt["target_id"],
		"target_type": stmt["target_type"],
	}))
}

// VerifyRevocation mirrors packages/verify/revocation.js. opts keys: revokerKeys
// (map of revoker_id -> {public_key}) and now (RFC3339). maxAgeSeconds is
// accepted for API compatibility but ignored: terminal revocations do not age out.
func VerifyRevocation(target, statement, opts map[string]any) CheckResult {
	checks := map[string]bool{
		"version": true, "structure": true, "target_bound": true,
		"revoker_key_pinned": true, "revoker_key_bound": true,
		"revoked_at_present": true, "revoker_signature_valid": true,
		"effective_at_or_before_T": true, "signature_binds_statement": true,
	}
	fail := func(k string) { checks[k] = false }
	revokerKeys := getMap(opts["revokerKeys"])

	if statement == nil {
		checks["signature_binds_statement"] = false
		checks["revoker_signature_valid"] = false
		return CheckResult{false, checks}
	}
	if getStr(statement, "@version") != RevocationVersion {
		fail("version")
	}
	proof := getMap(statement["proof"])
	if !exactMapKeys(statement, revocationStatementKeys) || !exactMapKeys(proof, revocationProofKeys) {
		fail("structure")
	}
	if target == nil {
		fail("target_bound")
	} else {
		tt := getStr(target, "target_type")
		targetID := getStr(target, "target_id")
		heldHash := hexStrip(target["action_hash"])
		statementType := getStr(statement, "target_type")
		statementID := getStr(statement, "target_id")
		statementHash := hexStrip(statement["action_hash"])
		if !revocationTargetTypes[tt] || targetID == "" || heldHash == "" {
			fail("target_bound")
		}
		if !revocationTargetTypes[statementType] || statementID == "" || statementHash == "" {
			fail("target_bound")
		} else if statementType != tt {
			fail("target_bound")
		} else if statementID != targetID {
			fail("target_bound")
		} else if statementHash != heldHash {
			fail("target_bound")
		}
	}

	revokerID := getStr(statement, "revoker_id")
	pin := map[string]any{}
	if revokerID != "" {
		pin = getMap(revokerKeys[revokerID])
	}
	pinned := getStr(pin, "public_key")
	presented := getStr(proof, "public_key")
	if revokerID == "" || pinned == "" {
		fail("revoker_key_pinned")
	} else if presented == "" || pinned != presented {
		fail("revoker_key_pinned")
	}
	derivedKeyID := revokerKeyID(presented)
	proofKeyID := getStr(proof, "revoker_key_id")
	rawPinKeyID, pinKeyIDPresent := pin["key_id"]
	pinKeyID := getStr(pin, "key_id")
	fullProfile := fullRevokerKeyID(proofKeyID) && proofKeyID == derivedKeyID
	if pinKeyIDPresent {
		fullProfile = fullProfile && rawPinKeyID != nil && pinKeyID == derivedKeyID
	}
	legacyProfile := legacyRevokerKeyID(proofKeyID) && presented != "" && pinned == presented
	if pinKeyIDPresent {
		legacyProfile = legacyProfile && rawPinKeyID != nil && pinKeyID == proofKeyID
	}
	if derivedKeyID == "" || (!fullProfile && !legacyProfile) {
		fail("revoker_key_bound")
	}
	if getStr(proof, "algorithm") != "Ed25519" {
		fail("revoker_signature_valid")
	}
	if reason, present := statement["reason"]; present && reason != nil {
		if _, ok := reason.(string); !ok {
			fail("signature_binds_statement")
		}
	}

	revokedMs, revokedOK := instantOf(statement["revoked_at"])
	if !revokedOK {
		fail("revoked_at_present")
	}
	nowMs := time.Now().UnixMilli()
	nowOK := true
	if rawNow, present := opts["now"]; present {
		switch value := rawNow.(type) {
		case string:
			nowMs, nowOK = parseMillis(value)
		case float64:
			if math.IsNaN(value) || math.IsInf(value, 0) {
				nowOK = false
			} else {
				nowMs = int64(value)
			}
		case int:
			nowMs = int64(value)
		case int64:
			nowMs = value
		default:
			nowOK = false
		}
	}
	if !revokedOK || !nowOK || revokedMs > nowMs {
		fail("effective_at_or_before_T")
	}

	recomputed := revocationSignedPayload(statement)
	sig := getStr(proof, "signature_b64u")
	if !(pinned != "" && ed25519VerifyBytes(recomputed, pinned, sig)) {
		verifyKey := pinned
		if verifyKey == "" {
			verifyKey = presented
		}
		sigOverRecomputed := verifyKey != "" && ed25519VerifyBytes(recomputed, verifyKey, sig)
		if sig == "" || verifyKey == "" {
			fail("revoker_signature_valid")
		} else if !sigOverRecomputed {
			fail("signature_binds_statement")
			fail("revoker_signature_valid")
		}
	}

	return CheckResult{allTrue(checks), checks}
}

// IsRevoked reports whether any presented statement validly revokes target.
func IsRevoked(target map[string]any, statements []map[string]any, opts map[string]any) bool {
	for _, s := range statements {
		if VerifyRevocation(target, s, opts).Valid {
			return true
		}
	}
	return false
}

func timeSignedPayload(att map[string]any) []byte {
	return []byte(Canonicalize(map[string]any{
		"@version":        TimeAttestationVersion,
		"hashed":          att["hashed"],
		"time":            att["time"],
		"ts_authority_id": att["ts_authority_id"],
	}))
}

// VerifyTimeAttestation mirrors packages/verify/time-attestation.js. opts keys:
// tsaKeys, expectedHash (string), notBefore/notAfter (RFC3339 strings). A bound
// that is missing or nil does not limit; one that is there but cannot be read
// refuses the attestation.
func VerifyTimeAttestation(att, opts map[string]any) CheckResult {
	checks := map[string]bool{
		"version": true, "tsa_key_pinned": true, "time_present": true,
		"signature_valid": true, "hash_bound": true, "within_bounds": true,
	}
	fail := func(k string) { checks[k] = false }
	if att == nil {
		checks["signature_valid"] = false
		return CheckResult{false, checks}
	}
	if getStr(att, "@version") != TimeAttestationVersion {
		fail("version")
	}
	tsaKeys := getMap(opts["tsaKeys"])
	proof := getMap(att["proof"])
	pinned := getStr(getMap(tsaKeys[getStr(att, "ts_authority_id")]), "public_key")
	presented := getStr(proof, "public_key")
	if pinned == "" {
		fail("tsa_key_pinned")
	} else if presented != "" && pinned != presented {
		fail("tsa_key_pinned")
	}
	ms, msOK := parseMillis(getStr(att, "time"))
	if !msOK {
		fail("time_present")
	}
	if !(pinned != "" && ed25519VerifyBytes(timeSignedPayload(att), pinned, getStr(proof, "signature_b64u"))) {
		fail("signature_valid")
	}
	// The artifact the relying party holds. Not given (nil) it asks for nothing.
	// Given, it has to be met, so one that cannot be read refuses the attestation.
	if given := opts["expectedHash"]; given != nil {
		if expected := readDigest(given); expected == "" || readDigest(att["hashed"]) != expected {
			fail("hash_bound")
		}
	}
	if from := opts["notBefore"]; from != nil {
		if bound, ok := instantOf(from); !ok || (msOK && ms < bound) {
			fail("within_bounds")
		}
	}
	if to := opts["notAfter"]; to != nil {
		if bound, ok := instantOf(to); !ok || (msOK && ms > bound) {
			fail("within_bounds")
		}
	}
	return CheckResult{allTrue(checks), checks}
}
