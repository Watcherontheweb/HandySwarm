package exittest3

import (
	"testing"

	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/netsim"
)

// Synthetic principal ids. They are ids only: no key, seed or credential
// material lives here, and a slice that needs a real synthetic assertion adds
// its own helper in a file it owns.
const (
	OwnerID   = "owner-1"
	CoOwnerID = "coowner-1"
	AdultID   = "adult-1"
)

// SyntheticPrincipal is one synthetic account of a fixture household.
type SyntheticPrincipal struct {
	ID          string
	Rank        string
	AccountType string
}

// SyntheticPrincipals are the accounts the Gate 3 exit fixtures use: the owner
// of a solo household, and the co-owner and adult of a multi-user household.
var SyntheticPrincipals = []SyntheticPrincipal{
	{ID: OwnerID, Rank: fold.RankOwner, AccountType: fold.AccountHuman},
	{ID: CoOwnerID, Rank: fold.RankCoOwner, AccountType: fold.AccountHuman},
	{ID: AdultID, Rank: fold.RankAdult, AccountType: fold.AccountHuman},
}

// SyntheticCredentialIDs lists the credential ids of the synthetic accounts,
// in the order of SyntheticPrincipals.
func SyntheticCredentialIDs() []string {
	out := make([]string, 0, len(SyntheticPrincipals))
	for _, p := range SyntheticPrincipals {
		out = append(out, p.ID+"-cred-1")
	}
	return out
}

// ThreeNodeSolo runs build against the three-node solo household fixture and
// checks that the nodes converge: netsim.ThreeNode drives shuffled arrivals and
// a rebuild, and every run must land on the same state.
func ThreeNodeSolo(t *testing.T, build func(*netsim.Net)) {
	t.Helper()
	netsim.ThreeNode(t, build)
}

// TestG3ExitHelpers_ThreeNodeSolo checks that the solo fixture builds, that
// every node enrols and delivers, and that the three nodes converge.
//
// Convergence is read inside one run: after a full delivery every awake node
// holds the same state hash. A run that netsim leaves with items still in
// flight, or with a node asleep, is not a converged state by construction, so
// the check is skipped for that run and left to the slice that owns the
// scenario. Comparing hashes across runs is not done here: an enrolment entry
// carries a fresh admission nonce, so two runs of the same fixture are not
// byte-identical, and the exit list needs the fixture to build and to agree
// between its own nodes, not to be reproducible across runs.
func TestG3ExitHelpers_ThreeNodeSolo(t *testing.T) {
	runs := 0
	checked := 0
	ThreeNodeSolo(t, func(n *netsim.Net) {
		runs++
		ids := n.IDs()
		if len(ids) != 3 {
			t.Fatalf("the solo fixture has %d nodes, want 3", len(ids))
		}
		for _, id := range ids {
			if _, err := n.Enrol(id); err != nil {
				t.Fatalf("enrol %s: %v", id, err)
			}
		}
		if err := n.DeliverAll(); err != nil {
			t.Fatalf("deliver: %v", err)
		}
		hashes := map[string]string{}
		for _, id := range ids {
			nd, err := n.Node(id)
			if err != nil {
				t.Fatalf("node %s: %v", id, err)
			}
			h, err := nd.Hash()
			if err != nil {
				t.Fatalf("hash %s: %v", id, err)
			}
			if h == "" {
				t.Fatalf("node %s holds no state", id)
			}
			hashes[id] = h
		}
		if n.Pending() != 0 {
			return
		}
		for _, id := range ids {
			nd, err := n.Node(id)
			if err != nil {
				t.Fatalf("node %s: %v", id, err)
			}
			if nd.Sleeping() {
				return
			}
		}
		for _, id := range ids[1:] {
			if hashes[id] != hashes[ids[0]] {
				t.Fatalf("nodes %s and %s hold different state after a full delivery", ids[0], id)
			}
		}
		checked++
	})
	if runs == 0 {
		t.Fatal("the solo fixture never ran")
	}
	if checked == 0 {
		t.Fatal("no fully delivered run to check convergence on")
	}
}

// TestG3ExitHelpers_SyntheticCredentials checks the synthetic accounts the
// fixtures share.
func TestG3ExitHelpers_SyntheticCredentials(t *testing.T) {
	ids := SyntheticCredentialIDs()
	if len(ids) != len(SyntheticPrincipals) {
		t.Fatalf("got %d credential ids for %d principals", len(ids), len(SyntheticPrincipals))
	}
	want := []string{OwnerID, CoOwnerID, AdultID}
	for i, p := range SyntheticPrincipals {
		if p.ID != want[i] {
			t.Fatalf("principal %d is %q, want %q", i, p.ID, want[i])
		}
		if p.AccountType != fold.AccountHuman {
			t.Fatalf("principal %s is %q, want a human", p.ID, p.AccountType)
		}
		if ids[i] == "" {
			t.Fatalf("principal %s has no credential id", p.ID)
		}
	}
}
