// SPDX-License-Identifier: Apache-2.0
package emiliaverify

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"testing"
)

const (
	decisionRPID   = "emiliaprotocol.ai"
	decisionOrigin = "https://www.emiliaprotocol.ai"
)

var decisionAction = map[string]any{"action_type": "wire.release", "amount": "25000.00", "currency": "USD"}

// signedMember is one seat: a distinct person on a distinct device who signed
// extra as part of the context. The signature is genuine whatever extra says.
func signedMember(t *testing.T, seat int, extra map[string]any) map[string]any {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	context := map[string]any{
		"ep_version": "1.0", "context_type": "ep.signoff.v1", "action_hash": "sha256:" + ActionDigest(decisionAction),
		"policy": "policy:wires", "nonce": fmt.Sprintf("n%d", seat), "approver": fmt.Sprintf("ep:approver:p%d", seat),
		"initiator": "ep:agent:7", "issued_at": fmt.Sprintf("2026-06-11T00:0%d:00.000Z", seat),
		"expires_at": "2026-06-11T01:00:00.000Z",
	}
	for name, value := range extra {
		context[name] = value
	}
	b64u := base64.RawURLEncoding.EncodeToString
	contextHash := sha256.Sum256([]byte(Canonicalize(context)))
	client, _ := json.Marshal(map[string]any{
		"type": "webauthn.get", "challenge": b64u(contextHash[:]), "origin": decisionOrigin, "crossOrigin": false,
	})
	rpHash := sha256.Sum256([]byte(decisionRPID))
	auth := append(rpHash[:], 5, 0, 0, 0, 1)
	clientHash := sha256.Sum256(client)
	signedHash := sha256.Sum256(append(append([]byte{}, auth...), clientHash[:]...))
	signature, err := ecdsa.SignASN1(rand.Reader, key, signedHash[:])
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{
		"role": fmt.Sprintf("r%d", seat), "approver_public_key": b64u(spki),
		"signoff": map[string]any{"@type": "ep.signoff", "context": context, "webauthn": map[string]any{
			"authenticator_data": b64u(auth), "client_data_json": b64u(client), "signature": b64u(signature),
		}},
	}
}

func signedQuorum(t *testing.T, extras ...map[string]any) map[string]any {
	t.Helper()
	members, approvers := []any{}, []any{}
	for i, extra := range extras {
		member := signedMember(t, i+1, extra)
		members = append(members, member)
		approvers = append(approvers, map[string]any{
			"role": member["role"], "approver": getMap(getMap(member["signoff"])["context"])["approver"],
		})
	}
	return map[string]any{
		"@type": "ep.quorum", "action_hash": "sha256:" + ActionDigest(decisionAction), "members": members,
		"policy": map[string]any{"mode": "threshold", "required": float64(2), "distinct_humans": true,
			"window_sec": float64(900), "approvers": approvers},
	}
}

// judge returns the verdict, the names of the failing checks and the reason.
func judge(t *testing.T, extras ...map[string]any) []any {
	t.Helper()
	result := VerifyQuorumWithOrigins(signedQuorum(t, extras...), decisionRPID, []string{decisionOrigin})
	failing := []string{}
	for name, ok := range result.Checks {
		if !ok {
			failing = append(failing, name)
		}
	}
	sort.Strings(failing)
	return []any{result.Valid, failing, result.Reason}
}

func TestQuorumMembersMustApprove(t *testing.T) {
	approved := map[string]any{"decision": "approved"}
	for _, pair := range [][]map[string]any{{approved, approved}, {nil, nil}, {approved, nil}} {
		if got := judge(t, pair...); !reflect.DeepEqual(got, []any{true, []string{}, ""}) {
			t.Errorf("%v: ordinary approvals refused: %v", pair, got)
		}
	}

	// Two genuine refusals: every signature verifies, and no seat is filled.
	denied := map[string]any{"decision": "denied"}
	refused := VerifyQuorumWithOrigins(signedQuorum(t, denied, denied), decisionRPID, []string{decisionOrigin})
	if refused.Valid || refused.Reason != "quorum_decision_not_approved" || refused.Checks["decisions_approved"] ||
		refused.Checks["threshold_met"] || !refused.Checks["all_signatures_valid"] {
		t.Errorf("two signed refusals: %#v", refused)
	}

	// One member that did not approve invalidates a document with enough approvals.
	for _, decision := range []any{"denied", "rejected", "Approved", "approved ", "", nil, true, float64(1), []any{"approved"}} {
		want := []any{false, []string{"decisions_approved"}, "quorum_decision_not_approved"}
		if got := judge(t, approved, approved, map[string]any{"decision": decision}); !reflect.DeepEqual(got, want) {
			t.Errorf("third member answered %#v: got %v", decision, got)
		}
	}
}

func TestQuorumMemberWithUnreadableIssuedAtIsInsideNoWindow(t *testing.T) {
	if got := judge(t, nil, map[string]any{"issued_at": "2026-06-11T02:02:00.0000000001+02:00"}); !reflect.DeepEqual(got, []any{true, []string{}, ""}) {
		t.Errorf("a readable issued_at was refused: %v", got)
	}
	for _, issuedAt := range []any{"2026-06-11", "2026-06-11T00:02:00", "2026-06-11 00:02:00Z", "2026-06-11t00:02:00z", float64(1781136120000), nil} {
		if got := judge(t, nil, map[string]any{"issued_at": issuedAt}); !reflect.DeepEqual(got, []any{false, []string{"within_window"}, ""}) {
			t.Errorf("issued_at %#v: got %v", issuedAt, got)
		}
	}
}

func TestQuorumMembersShareOneInstanceAndOneAudience(t *testing.T) {
	for field, name := range map[string][2]string{
		"authorization_instance": {"authorization_instance_shared", "quorum_authorization_instance_mismatch"},
		"audience":               {"audience_shared", "quorum_audience_mismatch"},
	} {
		one := map[string]any{field: "one"}
		if got := judge(t, one, map[string]any{field: "one"}); !reflect.DeepEqual(got, []any{true, []string{}, ""}) {
			t.Errorf("%s: members of one %s refused: %v", field, field, got)
		}
		for _, pair := range [][]map[string]any{
			{one, {field: "two"}}, {one, nil}, {nil, one}, {{field: ""}, {field: ""}},
			{{field: nil}, {field: nil}}, {{field: []any{"one"}}, {field: []any{"one"}}},
		} {
			if got := judge(t, pair...); !reflect.DeepEqual(got, []any{false, []string{name[0]}, name[1]}) {
				t.Errorf("%s: %v: got %v", field, pair, got)
			}
		}
	}
}

func TestEvidenceChainQuorumLegReadsTheDecisions(t *testing.T) {
	for _, tc := range []struct {
		first, second string
		satisfied     bool
	}{{"approved", "approved", true}, {"denied", "denied", false}, {"approved", "rejected", false}} {
		quorum := signedQuorum(t, map[string]any{"decision": tc.first}, map[string]any{"decision": tc.second})
		approvers := map[string]any{}
		for _, raw := range quorum["members"].([]any) {
			member := getMap(raw)
			key := getStr(member, "approver_public_key")
			approvers[key] = map[string]any{
				"approver_id": getMap(getMap(member["signoff"])["context"])["approver"], "public_key": key,
				"roles": []any{member["role"]}, "status": "active",
				"valid_from": "2026-01-01T00:00:00Z", "valid_to": "2027-01-01T00:00:00Z",
			}
		}
		result := VerifyAuthorizationChainWithOptions(map[string]any{
			"@version": "EP-AEC-v1", "action": decisionAction,
			"components": []any{map[string]any{"type": "ep-quorum", "evidence": quorum}},
		}, nil, nil, AECOptions{
			Requirement: "ep-quorum", ExpectedActionDigest: ActionDigest(decisionAction), VerificationTime: "2026-06-11T00:05:00Z",
			PoliciesByType: map[string]any{"ep-quorum": map[string]any{
				"policy": quorum["policy"], "rp_id": decisionRPID, "allowed_origins": []any{decisionOrigin},
				"context_policy": "policy:wires", "max_age_sec": float64(900), "registry_checked_at": "2026-06-11T00:04:00Z",
				"max_registry_age_sec": float64(900), "approvers": approvers,
			}},
		})
		if result.Satisfied != tc.satisfied {
			t.Errorf("%s and %s: satisfied = %v", tc.first, tc.second, result.Satisfied)
		}
	}
}

// A valid receipt can carry a signed denial, or a context nobody signed. Neither
// person approved the root of a delegation chain.
func TestProvenanceRootCountsOnlySignedApprovals(t *testing.T) {
	root := func(answer map[string]any) map[string]any {
		person := map[string]any{"approver": "person", "expires_at": "2026-06-13T18:00:00Z"}
		for name, value := range answer {
			person[name] = value
		}
		service := map[string]any{"approver": "service", "expires_at": "2026-06-13T14:00:00Z", "decision": "approved"}
		return map[string]any{
			"contexts": []any{person, service, map[string]any{"approver": "never-signed", "expires_at": "2036-06-13T14:00:00Z"}},
			"signoffs": []any{
				map[string]any{"context_hash": "sha256:" + sha256HexOf(person), "approver_key_id": "key:person", "key_class": "A"},
				map[string]any{"context_hash": "sha256:" + sha256HexOf(service), "approver_key_id": "key:service", "key_class": "B"},
			},
		}
	}
	human := map[string]bool{"A": true}
	everyone := map[string]bool{"person": true, "key:person": true, "service": true, "key:service": true}
	serviceOnly := map[string]bool{"service": true, "key:service": true}
	for _, tc := range []struct {
		answer    map[string]any
		approvers map[string]bool
		person    bool
		expiry    string
	}{
		{map[string]any{"decision": "approved"}, everyone, true, "2026-06-13T18:00:00Z"},
		{nil, everyone, true, "2026-06-13T18:00:00Z"},
		{map[string]any{"decision": "denied"}, serviceOnly, false, "2026-06-13T14:00:00Z"},
		{map[string]any{"decision": "later"}, serviceOnly, false, "2026-06-13T14:00:00Z"},
		{map[string]any{"decision": nil}, serviceOnly, false, "2026-06-13T14:00:00Z"},
	} {
		receipt := root(tc.answer)
		if got := provReceiptApprovers(receipt); !reflect.DeepEqual(got, tc.approvers) {
			t.Errorf("%v: approvers = %v", tc.answer, got)
		}
		if got := provHasHumanSignoff(receipt, human); got != tc.person {
			t.Errorf("%v: human signoff = %v", tc.answer, got)
		}
		if got := provLatestApprovalExpiry(receipt); got != tc.expiry {
			t.Errorf("%v: expiry = %s", tc.answer, got)
		}
	}
}

// Smith signs as "cfo John". The seat belongs to John Smith, the cfo.
func TestQuorumSeatIsNotSplitAtAnotherBlank(t *testing.T) {
	verdict := func(quorum map[string]any) QuorumResult {
		return VerifyQuorumWithOrigins(quorum, decisionRPID, []string{decisionOrigin})
	}
	approved := map[string]any{"decision": "approved"}
	seats := func(quorum map[string]any) (member, listed map[string]any) {
		return getMap(quorum["members"].([]any)[0]), getMap(getMap(quorum["policy"])["approvers"].([]any)[0])
	}

	quorum := signedQuorum(t, map[string]any{"decision": "approved", "approver": "Smith"}, approved)
	member, listed := seats(quorum)
	member["role"], listed["role"], listed["approver"] = "cfo John", "cfo", "John Smith"
	if got := verdict(quorum); got.Valid || got.Checks["roles_admitted"] || got.Checks["threshold_met"] {
		t.Errorf("Smith took the seat of John Smith: %+v", got)
	}

	quorum = signedQuorum(t, map[string]any{"decision": "approved", "approver": "John Smith"}, approved)
	member, listed = seats(quorum)
	member["role"], listed["role"] = "cfo of the group", "cfo of the group"
	if got := verdict(quorum); !got.Valid {
		t.Errorf("names with blanks are ordinary names: %+v", got)
	}
}
