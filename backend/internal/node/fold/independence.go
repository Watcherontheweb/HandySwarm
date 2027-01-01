package fold

import (
	"fmt"
	"sort"

	"skeinworks/shim/internal/node/entry"
)

// G3-30: dependence components and the independent-peer test (plan 4.2,
// 3.4). Independent is the one function every peer rule uses (S11).
// Dependence is the undirected connected component of unreleased creation
// links; no approval cuts a link, and only the sheet-retiring entry releases
// one (Release, called by G3-32). Everything is evaluated at a view (the
// causal position) and nothing reads a clock.

// CreatorOf returns the principal p counts as created by at the view: its
// creator, or, for an imported account whose first credential was activated
// by one other person's approval, that person. Empty for none.
func CreatorOf(v *View, p string) string {
	pr, ok := v.Principal(p)
	if !ok {
		return ""
	}
	if pr.Imported {
		if a := importActivator(v, p); a != "" {
			return a
		}
	}
	return pr.CreatedBy
}

// importActivator returns the person whose credential.approve activated p's
// first credential (in fold order), or empty when that activation was not a
// single other person's approval.
func importActivator(v *View, p string) string {
	st := v.State()
	if st == nil {
		return ""
	}
	first, firstIdx := "", -1
	for id := range st.Credentials {
		c, ok := v.Credential(id)
		if !ok || c.Principal != p || c.ActivatedBy == "" {
			continue
		}
		i, placed := st.idx[c.ActivatedBy]
		if !placed && c.ActivatedBy != st.Genesis {
			continue
		}
		if firstIdx < 0 || i < firstIdx || (i == firstIdx && c.ActivatedBy < first) {
			first, firstIdx = c.ActivatedBy, i
		}
	}
	if first == "" {
		return ""
	}
	e, ok := track(st).byHash[first]
	if !ok || e.Kind != KindCredentialApprove || e.Signer.Kind != entry.SignerCredential {
		return ""
	}
	c, ok := v.Credential(e.Signer.ID)
	if !ok || c.Principal == p {
		return ""
	}
	return c.Principal
}

// released reports whether p's own creation link is released at the view. A
// state that never went through Apply is read as it stands.
func released(v *View, p string) bool {
	st := v.State()
	if st == nil {
		return false
	}
	h, ok := st.Released[p]
	return ok && (snapshotOnly(st) || v.InPast(h))
}

// snapshotOnly reports whether st never went through Apply, so a view of it
// reads the state as it stands.
func snapshotOnly(st *State) bool {
	return st.side.facts == nil
}

// Component returns, sorted, the principals in p's dependence component at
// the view (p included), or nil when p did not exist there.
func Component(v *View, p string) []string {
	st := v.State()
	if st == nil {
		return nil
	}
	if _, ok := v.Principal(p); !ok {
		return nil
	}
	adj := map[string][]string{}
	for id := range st.Principals {
		if _, ok := v.Principal(id); !ok || released(v, id) {
			continue
		}
		c := CreatorOf(v, id)
		if c == "" {
			continue
		}
		if _, ok := v.Principal(c); !ok {
			continue
		}
		adj[id] = append(adj[id], c)
		adj[c] = append(adj[c], id)
	}
	seen := map[string]bool{p: true}
	queue := []string{p}
	for len(queue) > 0 {
		x := queue[0]
		queue = queue[1:]
		for _, y := range adj[x] {
			if !seen[y] {
				seen[y] = true
				queue = append(queue, y)
			}
		}
	}
	out := make([]string, 0, len(seen))
	for x := range seen {
		out = append(out, x)
	}
	sort.Strings(out)
	return out
}

// Dependent reports whether a and b are in one dependence component.
func Dependent(v *View, a, b string) bool {
	for _, x := range Component(v, a) {
		if x == b {
			return true
		}
	}
	return false
}

// Independent reports whether p is an independent peer of u at the view.
func Independent(v *View, p, u string) bool {
	ok, _ := IndependentWhy(v, p, u)
	return ok
}

// IndependentWhy is Independent with the reasons it fails, for diagnostics.
// p is independent of u when: p and u are distinct registered principals and
// p is a person; p's rank is equal or above u's and p holds a capability
// superset of u's; p has an active, non-pending credential on a registered
// personal device not registered to u; and they are not dependent.
func IndependentWhy(v *View, p, u string) (bool, []string) {
	var why []string
	pp, okp := v.Principal(p)
	_, oku := v.Principal(u)
	if !okp || !oku || p == u {
		return false, []string{"not two distinct registered principals"}
	}
	if pp.AccountType != AccountHuman {
		why = append(why, "not a person")
	}
	if !RankAtLeast(RankOf(v, p), RankOf(v, u)) {
		why = append(why, "rank below")
	}
	if !CapabilitySuperset(v, p, u) {
		why = append(why, "no capability superset")
	}
	if !personalCredential(v, p, u) {
		why = append(why, "no active credential on a personal device of its own")
	}
	if Dependent(v, p, u) {
		why = append(why, "dependent")
	}
	return len(why) == 0, why
}

// personalCredential reports whether p has an active credential on an active
// personal device registered to p (so not to u).
func personalCredential(v *View, p, u string) bool {
	st := v.State()
	if st == nil {
		return false
	}
	for id := range st.Credentials {
		c, ok := v.Credential(id)
		if !ok || c.Principal != p || c.Status != CredActive || c.Device == "" {
			continue
		}
		d := st.Devices[c.Device]
		if d == nil || d.Tier != devTierPersonal || d.Status != "" || d.Principal != p || d.Principal == u {
			continue
		}
		if d.RegisteredIn != "" && d.RegisteredIn != st.Genesis && !snapshotOnly(st) && !v.InPast(d.RegisteredIn) {
			continue
		}
		return true
	}
	return false
}

// CreatorOverride reports whether actor created target and outranks it
// strictly: such a creator may approve for and recover its creation.
func CreatorOverride(v *View, actor, target string) bool {
	if _, ok := v.Principal(actor); !ok {
		return false
	}
	if CreatorOf(v, target) != actor || released(v, target) {
		return false
	}
	la, oka := rankLevel[RankOf(v, actor)]
	lt, okt := rankLevel[RankOf(v, target)]
	return oka && okt && la > lt
}

// Release ends created's own creation link at byEntry. Only the
// sheet-retiring entry calls it (G3-32): holder to co-owner, and a promoted
// principal's own link; the links of its own creations stay.
func Release(st *State, created, byEntry string) error {
	if st.Principals[created] == nil || byEntry == "" {
		return fmt.Errorf("%w: unknown principal or entry", ErrInvalidBody)
	}
	if _, done := st.Released[created]; done {
		return fmt.Errorf("%w: link already released", ErrConflict)
	}
	st.Released[created] = byEntry
	return nil
}
