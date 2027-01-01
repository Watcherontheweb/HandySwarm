package exittest3

import (
	"strconv"
	"testing"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
)

// G3-30 exit check: a chain of puppets never buys independence. An actor that
// creates accounts, and has them create more, gains no independent peer: the
// persons independent of the actor are at most the k outside approvers, and
// siblings are never independent of each other or of their creator.
//
// The households are snapshot states (built directly, never applied), so the
// view reads them as they stand. All ids are synthetic.

// pcHousehold is one generated creation forest.
type pcHousehold struct {
	st        *fold.State
	actor     string
	approvers []string
	parent    map[string]string // created -> creator, the actor's tree only
}

func pcPerson(st *fold.State, id, creator string) {
	st.Principals[id] = &fold.Principal{ID: id, AccountType: fold.AccountHuman, Rank: fold.RankAdult, CreatedBy: creator}
	if creator != "" {
		st.CreatedBy[id] = creator
	}
	st.Ranks[id] = fold.RankAdult
	dev := "dev-" + id
	st.Devices[dev] = &fold.Device{ID: dev, Node: dev, Principal: id, Tier: "personal"}
	st.Credentials["cred-"+id] = &fold.Credential{ID: "cred-" + id, Principal: id, Alg: -7, Device: dev, Status: fold.CredActive}
}

// pcBuild builds a household of k root approvers and an actor whose puppets
// form the tree that next chooses: next(i) returns the creator of puppet i
// among the actor and puppets 0..i-1.
func pcBuild(k, n int, next func(i int) int) pcHousehold {
	st := fold.NewState()
	h := pcHousehold{st: st, actor: "actor-1", parent: map[string]string{}}
	pcPerson(st, h.actor, "")
	for i := 0; i < k; i++ {
		id := "approver-" + strconv.Itoa(i)
		pcPerson(st, id, "")
		h.approvers = append(h.approvers, id)
	}
	ids := []string{h.actor}
	for i := 0; i < n; i++ {
		id := "puppet-" + strconv.Itoa(i)
		c := ids[next(i)]
		pcPerson(st, id, c)
		h.parent[id] = c
		ids = append(ids, id)
	}
	return h
}

func TestG3Exit_PuppetChain(t *testing.T) {
	// A deterministic generator: a linear congruential sequence, no clock.
	seed := uint64(7)
	lcg := func(mod int) int {
		seed = seed*6364136223846793005 + 1442695040888963407
		return int((seed >> 33) % uint64(mod))
	}
	builds := map[string]pcHousehold{
		"chain":  pcBuild(2, 6, func(i int) int { return i }),
		"star":   pcBuild(1, 6, func(int) int { return 0 }),
		"random": pcBuild(3, 12, func(i int) int { return lcg(i + 1) }),
	}
	for name, h := range builds {
		v := fold.AtParents(h.st, entry.Entry{})
		if v == nil {
			t.Fatalf("%s: no view", name)
		}
		k := len(h.approvers)
		indep := 0
		for id := range h.st.Principals {
			if fold.Independent(v, id, h.actor) {
				indep++
			}
		}
		if indep != k {
			t.Fatalf("%s: %d persons independent of the actor, want the %d approvers", name, indep, k)
		}
		// Every puppet is dependent on the actor and on every other puppet.
		for p, c := range h.parent {
			if fold.Independent(v, p, h.actor) || fold.Independent(v, h.actor, p) {
				t.Fatalf("%s: puppet %s independent of the actor", name, p)
			}
			if fold.Independent(v, p, c) || fold.Independent(v, c, p) {
				t.Fatalf("%s: %s independent of its creator", name, p)
			}
			for q, d := range h.parent {
				if q != p && d == c && (fold.Independent(v, p, q) || fold.Independent(v, q, p)) {
					t.Fatalf("%s: siblings %s and %s independent", name, p, q)
				}
			}
		}
		// The approvers stay independent of each other and of every puppet.
		for _, a := range h.approvers {
			for p := range h.parent {
				if !fold.Independent(v, a, p) {
					why := ""
					if _, w := fold.IndependentWhy(v, a, p); len(w) > 0 {
						why = w[0]
					}
					t.Fatalf("%s: approver %s not independent of %s: %s", name, a, p, why)
				}
			}
		}
	}
}
