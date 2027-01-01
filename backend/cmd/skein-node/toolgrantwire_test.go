package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"testing"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/grant"
)

func TestG5ToolGrantWire_BuildsGrantIssue(t *testing.T) {
	st := fold.NewState()
	if st.Credentials == nil {
		st.Credentials = map[string]*fold.Credential{}
	}
	st.Credentials["cred-1"] = &fold.Credential{Principal: "owner-1", Status: fold.CredActive}
	b := &nodeToolGrantBuilder{state: func() *fold.State { return st }, clock: func() int64 { return 1000 }, envelopes: g530Envelopes{}, nodeKey: g530Key}
	prep, err := b.BuildToolGrantEntry(api.ToolGrantEntryRequest{
		Approver: "owner-1",
		Proposal: api.ToolGrantProposalRecord{
			ID: "prop-1", Tool: "git", Agent: "ws:agent-1", Root: "/repo",
			Argv: []string{"status"}, Room: "room-1",
		},
		Option:  "time",
		Minutes: 5,
		Calls:   20,
		Scope:   g530Scope(t),
	})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if prep.Credential != "cred-1" {
		t.Fatalf("credential: got %q, want cred-1", prep.Credential)
	}
	if prep.Entry.Kind != fold.KindGrantIssue {
		t.Fatalf("kind: got %q, want grant.issue", prep.Entry.Kind)
	}
	if prep.Hash == "" {
		t.Fatal("no entry hash")
	}
	var body fold.GrantIssueBody
	if err := json.Unmarshal(prep.Entry.Body, &body); err != nil {
		t.Fatal(err)
	}
	// G5-30: a grant acts for the approving person; the scope names the agent.
	if body.ActingFor != "owner-1" {
		t.Fatalf("acting for: got %q, want owner-1", body.ActingFor)
	}
	var sc grant.Scope
	if err := json.Unmarshal(body.Scope, &sc); err != nil || sc.ToolCall == nil || sc.ToolCall.Agent != "ws:agent-1" || sc.ExpiresAtMs != body.ExpiresAtMs {
		t.Fatalf("scope %s: %v", body.Scope, err)
	}
	if prep.Entry.V != 1 || prep.Entry.Household != "hh-test" || prep.Entry.SignerSeq != 7 || len(prep.Entry.Parents) != 1 {
		t.Fatalf("envelope not filled: %+v", prep.Entry)
	}
	if body.ExpiresAtMs != 1000+5*60*1000 {
		t.Fatalf("expiry: got %d, want %d", body.ExpiresAtMs, 1000+5*60*1000)
	}
	if body.ClaimedMs != 1000 {
		t.Fatalf("claimed: got %d, want 1000", body.ClaimedMs)
	}
}

func TestG5ToolGrantWire_NoCredentialRefused(t *testing.T) {
	st := fold.NewState()
	b := &nodeToolGrantBuilder{state: func() *fold.State { return st }, clock: func() int64 { return 1000 }}
	_, err := b.BuildToolGrantEntry(api.ToolGrantEntryRequest{
		Approver: "owner-1",
		Proposal: api.ToolGrantProposalRecord{ID: "prop-1", Agent: "ws:agent-1"},
		Option:   "once",
		Calls:    1,
		Scope:    json.RawMessage(`{"tool":"git"}`),
	})
	if err == nil {
		t.Fatal("expected refusal for an approver with no active credential")
	}
}

func TestG5ToolGrantWire_RegisterNeedsAPI(t *testing.T) {
	if err := registerToolGrant(nil, nil); err == nil {
		t.Fatal("expected refusal with no node")
	}
	if err := registerToolGrant(&nodeProc{}, nil); err == nil {
		t.Fatal("expected refusal with no API")
	}
}

type g530Envelopes struct{}

func (g530Envelopes) NextEnvelope(entry.Signer) (authlog.Envelope, error) {
	return authlog.Envelope{Household: "hh-test", SignerSeq: 7, Parents: []string{"head-1"}}, nil
}

func g530Scope(t *testing.T) json.RawMessage {
	t.Helper()
	raw, err := grant.Scope{ExpiresAtMs: 1, MaxCalls: 20, ToolCall: &grant.ToolScope{Tool: "git", Argv: []string{"status"}, Agent: "ws:agent-1", Root: "/repo", Option: "time"}}.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// G5-30: a once grant lives for the plan's cap, so it is live when it folds.
func TestG530Builder_OnceLivesFifteenMinutes(t *testing.T) {
	st := fold.NewState()
	st.Credentials["cred-1"] = &fold.Credential{Principal: "owner-1", Status: fold.CredActive}
	b := &nodeToolGrantBuilder{state: func() *fold.State { return st }, clock: func() int64 { return 1000 }, envelopes: g530Envelopes{}, nodeKey: g530Key}
	prep, err := b.BuildToolGrantEntry(api.ToolGrantEntryRequest{Approver: "owner-1", Proposal: api.ToolGrantProposalRecord{ID: "p"}, Option: "once", Calls: 1, Scope: g530Scope(t)})
	if err != nil {
		t.Fatal(err)
	}
	var body fold.GrantIssueBody
	_ = json.Unmarshal(prep.Entry.Body, &body)
	if body.ExpiresAtMs != 1000+15*60*1000 {
		t.Fatalf("once expiry %d", body.ExpiresAtMs)
	}
}

func TestG530Builder_NoLogRefused(t *testing.T) {
	st := fold.NewState()
	st.Credentials["cred-1"] = &fold.Credential{Principal: "owner-1", Status: fold.CredActive}
	b := &nodeToolGrantBuilder{state: func() *fold.State { return st }, clock: func() int64 { return 1000 }}
	if _, err := b.BuildToolGrantEntry(api.ToolGrantEntryRequest{Approver: "owner-1", Option: "once", Calls: 1, Scope: g530Scope(t)}); err == nil {
		t.Fatal("built an entry with no log")
	}
}

var g530Key = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x35}, 32))

func TestG530Builder_ClientRecordCountersigned(t *testing.T) {
	st := fold.NewState()
	st.Credentials["cred-1"] = &fold.Credential{Principal: "owner-1", Status: fold.CredActive}
	b := &nodeToolGrantBuilder{state: func() *fold.State { return st }, clock: func() int64 { return 1000 }, envelopes: g530Envelopes{}, nodeKey: g530Key}
	prep, err := b.BuildToolGrantEntry(api.ToolGrantEntryRequest{Approver: "owner-1", Proposal: api.ToolGrantProposalRecord{ID: "p"}, Option: "once", Calls: 1, Scope: g530Scope(t)})
	if err != nil {
		t.Fatal(err)
	}
	if len(prep.Entry.Signatures) != 1 || prep.Entry.Signatures[0].Signer.Kind != entry.SignerNode {
		t.Fatalf("no node countersignature: %+v", prep.Entry.Signatures)
	}
	b.nodeKey = nil
	if _, err := b.BuildToolGrantEntry(api.ToolGrantEntryRequest{Approver: "owner-1", Proposal: api.ToolGrantProposalRecord{ID: "p"}, Option: "once", Calls: 1, Scope: g530Scope(t)}); err == nil {
		t.Fatal("built a grant with no node key")
	}
}
