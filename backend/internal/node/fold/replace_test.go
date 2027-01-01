package fold

import (
	"errors"
	"os"
	"sort"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
)

// G3-24 tests: node.replace by the sheet, removals checked by liveness at the
// first covering checkpoint of an independent quorum member.

// rpCP is a stored checkpoint of the fake source and the entries it covers.
type rpCP struct {
	LivenessCheckpoint
	covers map[string]bool
}

type rpSrc struct{ cps map[string][]rpCP }

func (s *rpSrc) Checkpoints(node string) []LivenessCheckpoint {
	var out []LivenessCheckpoint
	for _, c := range s.cps[node] {
		out = append(out, c.LivenessCheckpoint)
	}
	return out
}

func (s *rpSrc) FirstCovering(node, h string) (LivenessCheckpoint, bool) {
	var best *rpCP
	for i := range s.cps[node] {
		c := s.cps[node][i]
		if c.covers[h] && (best == nil || c.Seq < best.Seq) {
			best = &c
		}
	}
	if best == nil {
		return LivenessCheckpoint{}, false
	}
	return best.LivenessCheckpoint, true
}

// add stores a checkpoint of node; cites maps member names to checkpoint hashes.
func (s *rpSrc) add(t *testing.T, node string, seq uint64, heads []string, covers []string, cites map[string]string, nonce string) string {
	if s.cps == nil {
		s.cps = map[string][]rpCP{}
	}
	key := gtHexKey(t, node)
	h := node + "-cp-" + string(rune('0'+seq))
	c := map[string]string{}
	for n, ch := range cites {
		c[gtHexKey(t, n)] = ch
	}
	cov := map[string]bool{}
	for _, x := range covers {
		cov[x] = true
	}
	s.cps[key] = append(s.cps[key], rpCP{LivenessCheckpoint{Node: key, Seq: seq, Hash: h, Heads: heads, Nonce: nonce, Cites: c}, cov})
	return h
}

// rpCoverAll covers every entry at a checkpoint whose heads are its parents.
func rpCoverAll(e entry.Entry) ([]string, bool) { return depsOf(e), true }

// rpApply folds entries in canonical order with the cover hook and src bound.
func rpApply(t *testing.T, src ReplaceSource, entries ...entry.Entry) *State {
	t.Helper()
	known := map[string]entry.Entry{}
	for _, e := range entries {
		known[gtHash(t, e)] = e
	}
	order, waiting := canonicalOrder(known)
	if waiting != 0 {
		t.Fatalf("%d entries miss parents", waiting)
	}
	st := NewState()
	bindCover(st, rpCoverAll)
	bindReplace(st, src)
	for _, h := range order {
		_, _ = Apply(st, known[h], allowAllVerifier{})
	}
	return st
}

func rpKeys(t *testing.T, names ...string) []string {
	var out []string
	for _, n := range names {
		out = append(out, gtHexKey(t, n))
	}
	sort.Strings(out)
	return out
}

// rpBase is genesis (quorum node-a) plus trusted nodes b and c joined to the
// quorum by a quorum change acked by all three.
func rpBase(t *testing.T) []entry.Entry {
	g := gtGenesis(t)
	eb := rvE(t, "cred-owner", 2, KindNodeEnrol, NodeEnrolBody{Key: gtHexKey(t, "node-b"), Tier: TierTrusted}, g)
	ec := rvE(t, "cred-owner", 3, KindNodeEnrol, NodeEnrolBody{Key: gtHexKey(t, "node-c"), Tier: TierTrusted}, eb)
	ch := rvE(t, "cred-owner", 4, KindQuorumChange, QuorumChangeBody{Old: rpKeys(t, gtNodeA), New: rpKeys(t, gtNodeA, "node-b", "node-c")}, ec)
	aa := rvNode(t, gtNodeA, 1, KindQuorumAck, QuorumAckBody{Change: gtHash(t, ch)}, ch)
	ab := rvNode(t, "node-b", 1, KindQuorumAck, QuorumAckBody{Change: gtHash(t, ch)}, ch)
	ac := rvNode(t, "node-c", 1, KindQuorumAck, QuorumAckBody{Change: gtHash(t, ch)}, aa, ab) // switches
	return []entry.Entry{g, eb, ec, ch, aa, ab, ac}
}

func rpTips(base []entry.Entry) []entry.Entry { return base[len(base)-1:] }

// rpReplace is a sheet-signed node.replace admitted by admit (marker: the
// self_admission marker).
func rpReplace(t *testing.T, seq uint64, newNode string, remove []string, admit string, marker bool, parents ...entry.Entry) entry.Entry {
	var keys []string
	for _, r := range remove {
		keys = append(keys, gtHexKey(t, r))
	}
	b := NodeReplaceBody{NewNode: newNode, NewNodePub: gtHexKey(t, newNode), Tier: TierTrusted, Remove: keys, SelfAdmission: marker}
	e := rvSheet(t, rvE(t, "", seq, KindNodeReplace, b, parents...))
	e.Admission = &entry.Admission{Node: gtHexKey(t, admit), Parents: e.Parents, CheckpointSeq: 1, Nonce: "r-" + newNode}
	return e
}

func rpInQuorum(t *testing.T, st *State, name string) bool {
	k := gtHexKey(t, name)
	for _, q := range st.Quorum {
		if q == k {
			return true
		}
	}
	return false
}

func rpVoids(st *State, hash string) []string {
	var out []string
	for _, a := range st.Annotations {
		if a.Kind == AnnotationRemovalVoid && a.Entry == hash {
			out = append(out, a.Subject)
		}
	}
	return out
}

func TestG3Replace_EnrolsAndAddsAtOnce(t *testing.T) {
	base := rpBase(t)
	st := rpApply(t, nil, base...)
	if len(st.Quorum) != 3 || len(st.Rejected) != 0 {
		t.Fatalf("base quorum %v rejected %v", st.Quorum, st.Rejected)
	}
	r := rpReplace(t, 1, "node-n", nil, gtNodeA, false, rpTips(base)...)
	st = rpApply(t, nil, append(base, r)...)
	if why, bad := st.Rejected[gtHash(t, r)]; bad {
		t.Fatalf("replace refused: %s", why)
	}
	n := st.Nodes[gtHexKey(t, "node-n")]
	if n == nil || n.Tier != TierTrusted || n.Status != "" || n.EnrolledIn != gtHash(t, r) || !rpInQuorum(t, st, "node-n") || len(st.Quorum) != 4 {
		t.Fatalf("enrolment: %+v quorum %v", n, st.Quorum)
	}
	if h := st.QuorumHistory[len(st.QuorumHistory)-1]; len(h.Set) != 4 {
		t.Fatalf("history: %+v", st.QuorumHistory)
	}
	tips := rpTips(base)
	owner := rvE(t, "cred-owner", 5, KindNodeReplace, NodeReplaceBody{NewNode: "node-n", NewNodePub: gtHexKey(t, "node-n"), Tier: TierTrusted}, tips...)
	stale := rpReplace(t, 1, "node-n", nil, gtNodeA, false, tips...)
	stale.Signer.ID = "00" + stale.Signer.ID[2:]
	stale.Signatures[0].Signer = stale.Signer
	shared := rvSheet(t, rvE(t, "", 1, KindNodeReplace, NodeReplaceBody{NewNode: "node-n", NewNodePub: gtHexKey(t, "node-n"), Tier: TierShared}, tips...))
	badKey := rvSheet(t, rvE(t, "", 1, KindNodeReplace, NodeReplaceBody{NewNode: "node-n", NewNodePub: "xyz", Tier: TierTrusted}, tips...))
	again := rpReplace(t, 1, "node-b", nil, gtNodeA, false, tips...)
	nonMember := rpReplace(t, 1, "node-n", []string{"node-z"}, gtNodeA, false, tips...)
	dup := rpReplace(t, 1, "node-n", []string{"node-c", "node-c"}, gtNodeA, false, tips...)
	self := rpReplace(t, 1, "node-n", []string{"node-n"}, gtNodeA, false, tips...)
	total := rvSheet(t, rvE(t, "", 1, KindNodeReplace, NodeReplaceBody{NewNode: "node-n", NewNodePub: gtHexKey(t, "node-n"), Tier: TierTrusted, TotalLoss: true}, tips...))
	for name, c := range map[string]struct {
		e    entry.Entry
		want error
	}{
		"owner passkey":      {owner, ErrNotAuthorized},
		"unknown sheet":      {stale, ErrNotAuthorized},
		"shared tier":        {shared, ErrInvalidBody},
		"bad key":            {badKey, ErrInvalidBody},
		"enrolled key":       {again, ErrConflict},
		"remove non-member":  {nonMember, ErrInvalidBody},
		"remove twice":       {dup, ErrInvalidBody},
		"remove the new one": {self, ErrInvalidBody},
		"total loss without the typed confirmation (G3-25)": {total, ErrInvalidBody},
	} {
		st := rpApply(t, nil, base...)
		if _, err := Apply(st, c.e, allowAllVerifier{}); !errors.Is(err, c.want) {
			t.Errorf("%s: want %v, got %v", name, c.want, err)
		}
	}
}

// rpLiveScenario: r removes node-b and node-c. node-a (genesis node,
// independent) covers r and cites b's and c's latest checkpoints. b's covers
// x, an entry concurrent with r; c's covers only r's past.
func rpLiveScenario(t *testing.T) ([]entry.Entry, entry.Entry, *rpSrc) {
	base := rpBase(t)
	tips := rpTips(base)
	x := rvCreate(t, "cred-owner", 5, "agent-x", tips...)
	r := rpReplace(t, 1, "node-n", []string{"node-b", "node-c"}, gtNodeA, false, tips...)
	src := &rpSrc{}
	cb := src.add(t, "node-b", 1, []string{gtHash(t, x)}, nil, nil, "")
	cc := src.add(t, "node-c", 1, rvHashes(t, tips...), nil, nil, "")
	src.add(t, gtNodeA, 1, []string{gtHash(t, r)}, []string{gtHash(t, r)}, map[string]string{"node-b": cb, "node-c": cc}, "")
	return append(base, x, r), r, src
}

func TestG3Replace_LiveMemberRemovalVoidRestStands(t *testing.T) {
	log, r, src := rpLiveScenario(t)
	st := rpApply(t, src, log...)
	if why, bad := st.Rejected[gtHash(t, r)]; bad {
		t.Fatalf("replace refused: %s", why)
	}
	if !rpInQuorum(t, st, "node-b") || rpInQuorum(t, st, "node-c") || !rpInQuorum(t, st, "node-n") || !rpInQuorum(t, st, gtNodeA) {
		t.Fatalf("quorum %v", st.Quorum)
	}
	if v := rpVoids(st, gtHash(t, r)); len(v) != 1 || v[0] != gtHexKey(t, "node-b") {
		t.Fatalf("void annotations: %v", v)
	}
	// Same answer without the concurrent entry stored: an unknown head is not
	// in the replacing entry's past either.
	noX := append([]entry.Entry{}, log[:len(log)-2]...)
	st = rpApply(t, src, append(noX, r)...)
	if !rpInQuorum(t, st, "node-b") || rpInQuorum(t, st, "node-c") {
		t.Fatalf("without x: quorum %v", st.Quorum)
	}
}

func TestG3Replace_DeadMemberRemoved(t *testing.T) {
	base := rpBase(t)
	tips := rpTips(base)
	r := rpReplace(t, 1, "node-n", []string{"node-c"}, gtNodeA, false, tips...)
	src := &rpSrc{}
	cc := src.add(t, "node-c", 1, rvHashes(t, tips...), nil, nil, "")
	src.add(t, gtNodeA, 1, []string{gtHash(t, r)}, []string{gtHash(t, r)}, map[string]string{"node-c": cc}, "")
	st := rpApply(t, src, append(base, r)...)
	if rpInQuorum(t, st, "node-c") || len(rpVoids(st, gtHash(t, r))) != 0 || len(st.Quorum) != 3 {
		t.Fatalf("dead member: quorum %v", st.Quorum)
	}
	if n := st.Nodes[gtHexKey(t, "node-c")]; n == nil {
		t.Fatal("removal from the quorum dropped the enrolment")
	}
	// Not cited by the covering checkpoint: nothing about it counts (dead).
	src2 := &rpSrc{}
	src2.add(t, "node-c", 1, []string{"unknown-head"}, nil, nil, "")
	src2.add(t, gtNodeA, 1, []string{gtHash(t, r)}, []string{gtHash(t, r)}, nil, "")
	if st := rpApply(t, src2, append(base, r)...); rpInQuorum(t, st, "node-c") {
		t.Fatal("an uncited checkpoint kept the member")
	}
}

func TestG3Replace_ReplacementCannotCoverOwnEntry(t *testing.T) {
	base := rpBase(t)
	tips := rpTips(base)
	r := rpReplace(t, 1, "node-n", []string{"node-c"}, "node-n", true, tips...)
	src := &rpSrc{}
	src.add(t, "node-n", 1, []string{gtHash(t, r)}, []string{gtHash(t, r)}, nil, "")
	st := rpApply(t, nil, base...)
	bindReplace(st, src)
	if _, err := Apply(st, r, allowAllVerifier{}); !errors.Is(err, ErrNoIndependentCover) {
		t.Fatalf("covered only by itself: %v", err)
	}
	// In a Folder it waits, and applies once an independent member covers it.
	f := NewFolder(allowAllVerifier{})
	f.SetCoverHook(rpCoverAll)
	f.SetReplaceSource(src)
	for _, e := range append(base, r) {
		_, _ = f.Add(e)
	}
	if f.Waiting() != 1 || f.State().Rejected[gtHash(t, r)] != "" {
		t.Fatalf("waiting %d rejected %q", f.Waiting(), f.State().Rejected[gtHash(t, r)])
	}
	src.add(t, gtNodeA, 1, []string{gtHash(t, r)}, []string{gtHash(t, r)}, nil, "")
	_, _ = f.Add(rvCreate(t, "cred-owner", 5, "agent-y", tips...))
	if f.Waiting() != 0 || rpInQuorum(t, f.State(), "node-c") || !rpInQuorum(t, f.State(), "node-n") {
		t.Fatalf("after an independent cover: waiting %d quorum %v", f.Waiting(), f.State().Quorum)
	}
	// Self-admitted: tracked as an unverified sheet entry, covered at apply.
	if rec := f.State().UnverifiedSheet[gtHash(t, r)]; rec == nil || !rec.SelfAdmitted || !rec.Covered {
		t.Fatalf("unverified record: %+v", rec)
	}
	// No removals: nothing to evaluate, no wait.
	plain := rpReplace(t, 1, "node-n", nil, "node-n", true, tips...)
	st = rpApply(t, &rpSrc{}, append(base, plain)...)
	if !rpInQuorum(t, st, "node-n") {
		t.Fatal("a replacement without removals waited")
	}
}

func TestG3Replace_NodeEnrolledByReplacementCannotCover(t *testing.T) {
	base := rpBase(t)
	tips := rpTips(base)
	r1 := rpReplace(t, 1, "node-n", nil, "node-n", true, tips...)           // self-admitted
	r2 := rpReplace(t, 2, "node-m", nil, gtNodeA, false, r1)                // enrols m after r1
	r3 := rpReplace(t, 3, "node-o", []string{"node-c"}, gtNodeA, false, r2) // m (and n) cover it
	src := &rpSrc{}
	for i, n := range []string{"node-n", "node-m"} {
		src.add(t, n, uint64(i+1), []string{gtHash(t, r3)}, []string{gtHash(t, r3)}, nil, "")
	}
	st := rpApply(t, src, append(base, r1, r2, r3)...)
	if why := st.Rejected[gtHash(t, r3)]; why == "" || !rpInQuorum(t, st, "node-m") {
		t.Fatalf("covered only by nodes descending from a self-admitted sheet entry: %q", why)
	}
	src.add(t, "node-b", 1, []string{gtHash(t, r3)}, []string{gtHash(t, r3)}, nil, "")
	st = rpApply(t, src, append(base, r1, r2, r3)...)
	if why, bad := st.Rejected[gtHash(t, r3)]; bad || rpInQuorum(t, st, "node-c") {
		t.Fatalf("independent cover by node-b: %q quorum %v", why, st.Quorum)
	}
}

func TestG3Replace_OldCopyCannotRemoveLiveMembers(t *testing.T) {
	// The sheet entry is made on an old copy: its parents predate node-b's
	// and node-c's later work, which their cited checkpoints show.
	base := rpBase(t)
	tips := rpTips(base)
	later := rvCreate(t, "cred-owner", 5, "agent-later", tips...)
	r := rpReplace(t, 1, "node-n", []string{"node-b", "node-c"}, "node-n", true, tips...) // the copy without later
	src := &rpSrc{}
	cb := src.add(t, "node-b", 1, []string{gtHash(t, later)}, nil, nil, "")
	// node-c answers the challenge instead.
	cc := src.add(t, "node-c", 1, []string{gtHash(t, base[3])}, nil, nil, ChallengeNonce(gtHexKey(t, gtNodeA), gtHash(t, r)))
	src.add(t, gtNodeA, 1, []string{gtHash(t, r)}, []string{gtHash(t, r)}, map[string]string{"node-b": cb, "node-c": cc}, "")
	st := rpApply(t, src, append(base, later, r)...)
	if why, bad := st.Rejected[gtHash(t, r)]; bad {
		t.Fatalf("replace refused: %s", why)
	}
	if !rpInQuorum(t, st, "node-b") || !rpInQuorum(t, st, "node-c") || len(rpVoids(st, gtHash(t, r))) != 2 {
		t.Fatalf("live members removed: quorum %v voids %v", st.Quorum, rpVoids(st, gtHash(t, r)))
	}
	// A nonce for another entry does not count.
	src2 := &rpSrc{}
	cc2 := src2.add(t, "node-c", 1, []string{gtHash(t, base[3])}, nil, nil, ChallengeNonce(gtHexKey(t, gtNodeA), "other-entry"))
	src2.add(t, gtNodeA, 1, []string{gtHash(t, r)}, []string{gtHash(t, r)}, map[string]string{"node-c": cc2}, "")
	if st := rpApply(t, src2, append(base, later, r)...); rpInQuorum(t, st, "node-c") {
		t.Fatal("a nonce for another entry kept the member")
	}
}

func TestG3Replace_NewNodeCountersignOnlyForThisKind(t *testing.T) {
	// node-c answers a challenge issued (countersigned) by the new node key
	// this replacement enrols: for node.replace that keeps it live.
	base := rpBase(t)
	tips := rpTips(base)
	r := rpReplace(t, 1, "node-n", []string{"node-c"}, gtNodeA, false, tips...)
	src := &rpSrc{}
	cc := src.add(t, "node-c", 1, rvHashes(t, tips...), nil, nil, ChallengeNonce(gtHexKey(t, "node-n"), gtHash(t, r)))
	cov := src.add(t, gtNodeA, 1, []string{gtHash(t, r)}, []string{gtHash(t, r)}, map[string]string{"node-c": cc}, "")
	st := rpApply(t, src, append(base, r)...)
	if !rpInQuorum(t, st, "node-c") || len(rpVoids(st, gtHash(t, r))) != 1 {
		t.Fatalf("new-node challenge answer ignored: quorum %v", st.Quorum)
	}
	// Only for this kind: G3-10's Live, which every other rule uses, does not
	// accept it.
	covering, _ := src.FirstCovering(gtHexKey(t, gtNodeA), gtHash(t, r))
	if covering.Hash != cov || Live(st, src, gtHexKey(t, "node-c"), gtHash(t, r), covering) {
		t.Fatal("Live accepted a challenge from the new node")
	}
	// A challenge from any other key does not count.
	src2 := &rpSrc{}
	cc2 := src2.add(t, "node-c", 1, rvHashes(t, tips...), nil, nil, ChallengeNonce(gtHexKey(t, "node-q"), gtHash(t, r)))
	src2.add(t, gtNodeA, 1, []string{gtHash(t, r)}, []string{gtHash(t, r)}, map[string]string{"node-c": cc2}, "")
	if st := rpApply(t, src2, append(base, r)...); rpInQuorum(t, st, "node-c") {
		t.Fatal("a challenge from another key kept the member")
	}
}

func TestG3Replace_ThreeNode(t *testing.T) {
	log, r, src := rpLiveScenario(t)
	r2 := rpReplace(t, 2, "node-m", nil, "node-m", true, r)
	log = append(log, r2)
	n := len(log)
	rev := make([]entry.Entry, n)
	for i, e := range log {
		rev[n-1-i] = e
	}
	var odd, even []entry.Entry
	for i, e := range log {
		if i%2 == 0 {
			even = append(even, e)
		} else {
			odd = append(odd, e)
		}
	}
	want, err := rpApply(t, src, log...).Hash()
	if err != nil {
		t.Fatal(err)
	}
	for k, order := range [][]entry.Entry{log, rev, append(even, odd...)} {
		f := NewFolder(allowAllVerifier{})
		f.SetCoverHook(rpCoverAll)
		f.SetReplaceSource(src)
		for _, e := range order {
			if _, err := f.Add(e); err != nil {
				t.Fatal(err)
			}
		}
		got, _ := f.State().Hash()
		rb, _ := f.Rebuild().Hash()
		if got != want || rb != want {
			t.Fatalf("node %d: fold state hash differs (rebuild same: %v)", k, rb == got)
		}
		if !rpInQuorum(t, f.State(), "node-b") || rpInQuorum(t, f.State(), "node-c") || !rpInQuorum(t, f.State(), "node-m") {
			t.Fatalf("node %d: quorum %v", k, f.State().Quorum)
		}
	}
	// The removal outcome survives a G3-22 refold.
	st := rpApply(t, src, log...)
	rvRefold(st, "probe", nil)
	if got, _ := st.Hash(); got != want {
		t.Fatal("refold changed the state")
	}
}

func TestG3Replace_NoClockRead(t *testing.T) {
	src, err := os.ReadFile("replace.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"\"time\"", "time.", "rand."} {
		if strings.Contains(string(src), bad) {
			t.Errorf("replace.go uses %s", bad)
		}
	}
}
