package api

import (
	"testing"

	"skeinworks/shim/internal/node/fold"
)

// soloPendingService is a household of one person whose own new passkey waits for approval.
func soloPendingService() *fakePending {
	st := fold.NewState()
	st.Household = "household-1"
	st.Principals["owner-1"] = &fold.Principal{ID: "owner-1", AccountType: fold.AccountHuman, Rank: fold.RankOwner}
	st.Credentials["cred-owner-1"] = &fold.Credential{ID: "cred-owner-1", Principal: "owner-1", Status: fold.CredActive}
	st.Pending["entry-own"] = &fold.PendingChange{Entry: "entry-own", Kind: fold.KindCredentialAdd, Author: "owner-1",
		Subject: "cred-new", Status: fold.PendingOpen}
	return &fakePending{
		state:     st,
		notices:   map[string][]PendingNotice{},
		principal: map[string]string{"session-owner": "owner-1"},
		tier:      map[string]string{"session-owner": fold.TierTrusted},
	}
}

// With no eligible peer the author's own passkey approves its own change, so the list must show it: prepare
// accepts exactly this case, and a list that hid it left a one-person household nothing to approve.
func TestG4Pending_SoloAuthorSeesItsOwnChange(t *testing.T) {
	svc := soloPendingService()
	got := decodePending(t, pendingRequest(t, svc, "session-owner")).Changes
	if len(got) != 1 || got[0].Entry != "entry-own" {
		t.Fatalf("the author's own change is not listed: %+v", got)
	}
}

// With an eligible peer the author does not approve its own change, and the list does not offer it.
func TestG4Pending_AuthorDoesNotSeeItsChangeWhenAPeerCanApprove(t *testing.T) {
	svc := soloPendingService()
	prev := prepareEligible
	prepareEligible = func(_ *fold.View, approver string, _ *fold.PendingChange) (bool, string) {
		return approver == "peer-1", ""
	}
	defer func() { prepareEligible = prev }()
	svc.state.Principals["peer-1"] = &fold.Principal{ID: "peer-1", AccountType: fold.AccountHuman, Rank: fold.RankOwner}
	if got := decodePending(t, pendingRequest(t, svc, "session-owner")).Changes; len(got) != 0 {
		t.Fatalf("the author is offered its own change although a peer can approve: %+v", got)
	}
}
