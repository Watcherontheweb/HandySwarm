package fold_test

import (
	"os"
	"regexp"
	"testing"

	"skeinworks/shim/internal/node/entry"
	. "skeinworks/shim/internal/node/fold"
)

// G3-10 tests: quorum member liveness by causal past or by a logged
// challenge answer, evaluated at a covering checkpoint, never by a clock.

// lvSource is the test liveness source: stored checkpoint chains per node.
type lvSource map[string][]LivenessCheckpoint

func (s lvSource) Checkpoints(node string) []LivenessCheckpoint { return s[node] }

func lvCP(tag byte, seq uint64, hash, nonce string, heads ...entry.Entry) LivenessCheckpoint {
	return LivenessCheckpoint{Node: keyHex(tag), Seq: seq, Hash: hash, Nonce: nonce, Heads: headHashes(heads)}
}

func headHashes(es []entry.Entry) []string {
	out := []string{}
	for _, e := range es {
		h, _ := entry.Hash(e)
		out = append(out, h)
	}
	return out
}

// lvLog: genesis, nodes b and c; then a removing entry R on one branch and a
// concurrent entry X on another; Y descends from R.
func lvLog(t *testing.T) (log []entry.Entry, r, x, y entry.Entry) {
	t.Helper()
	base := quorumBase(t)
	r = create(t, 5, "agent-r", AccountAgent, RankAgent, base[3])
	x = create(t, 6, "agent-x", AccountAgent, RankAgent, base[3])
	y = create(t, 7, "agent-y", AccountAgent, RankAgent, r)
	log = append(append([]entry.Entry{}, base...), r, x, y)
	return log, r, x, y
}

// covering is node-a's checkpoint citing member checkpoint hash cite.
func covering(t *testing.T, member byte, cite string, heads ...entry.Entry) LivenessCheckpoint {
	c := lvCP(qa, 9, "cov-a-9", "", heads...)
	c.Cites = map[string]string{keyHex(member): cite}
	return c
}

func TestG3Liveness_ByCheckpointOutsideCausalPast(t *testing.T) {
	log, r, x, y := lvLog(t)
	st := foldAll(t, log)
	rh := h(t, r)
	base := log[:4]
	old := lvCP(qb, 1, "b-1", "", base[3]) // heads all in R's causal past
	conc := lvCP(qb, 2, "b-2", "", x)      // a head concurrent with R
	after := lvCP(qb, 3, "b-3", "", y)     // a head after R
	cases := []struct {
		name  string
		chain []LivenessCheckpoint
		cite  string
		want  bool
	}{
		{"only checkpoints in the causal past", []LivenessCheckpoint{old}, "b-1", false},
		{"concurrent head", []LivenessCheckpoint{old, conc}, "b-2", true},
		{"head after the removing entry", []LivenessCheckpoint{old, conc, after}, "b-3", true},
		{"newer checkpoint not cited by the covering checkpoint", []LivenessCheckpoint{old, conc}, "b-1", false},
		{"covering checkpoint does not cite the member", []LivenessCheckpoint{old, conc}, "", false},
		{"no stored checkpoints", nil, "b-2", false},
	}
	for _, c := range cases {
		src := lvSource{keyHex(qb): c.chain}
		cov := covering(t, qb, c.cite, y)
		if c.cite == "" {
			cov.Cites = map[string]string{}
		}
		if got := Live(st, src, keyHex(qb), rh, cov); got != c.want {
			t.Errorf("%s: Live = %v, want %v", c.name, got, c.want)
		}
	}
	// A head the state does not know never makes a member live.
	unknown := LivenessCheckpoint{Node: keyHex(qb), Seq: 1, Hash: "b-1", Heads: []string{"not-folded"}}
	if Live(st, lvSource{keyHex(qb): {unknown}}, keyHex(qb), rh, covering(t, qb, "b-1", y)) {
		t.Error("unknown head counted")
	}
	// The covering node itself is bounded by the covering checkpoint.
	self := lvCP(qa, 9, "cov-a-9", "", x)
	if !Live(st, lvSource{keyHex(qa): {self}}, keyHex(qa), rh, self) {
		t.Error("covering node's own covering checkpoint not counted")
	}
	// An unknown removing entry is never evaluated as live.
	if Live(st, lvSource{keyHex(qb): {conc}}, keyHex(qb), "not-folded", covering(t, qb, "b-2", y)) {
		t.Error("live against an unknown removing entry")
	}
}

func TestG3Liveness_ByLoggedChallenge(t *testing.T) {
	log, r, _, y := lvLog(t)
	st := foldAll(t, log)
	rh := h(t, r)
	base := log[:4]
	n := ChallengeNonce(keyHex(qa), rh)
	if n == "" || n != ChallengeNonce(keyHex(qa), rh) {
		t.Fatal("nonce not deterministic")
	}
	if n == ChallengeNonce(keyHex(qc), rh) || n == ChallengeNonce(keyHex(qa), h(t, y)) {
		t.Fatal("nonce does not bind the covering node and the removing entry")
	}
	// The answer's heads are all in R's causal past: only the nonce makes it live.
	answer := lvCP(qb, 2, "b-2", n, base[3])
	src := lvSource{keyHex(qb): {lvCP(qb, 1, "b-1", "", base[3]), answer}}
	if !Live(st, src, keyHex(qb), rh, covering(t, qb, "b-2", y)) {
		t.Fatal("logged challenge answer not counted")
	}
	// A nonce issued by another node, or for another entry, does not answer.
	for name, other := range map[string]string{
		"other node":  ChallengeNonce(keyHex(qc), rh),
		"other entry": ChallengeNonce(keyHex(qa), h(t, y)),
	} {
		wrong := lvCP(qb, 2, "b-2", other, base[3])
		if Live(st, lvSource{keyHex(qb): {wrong}}, keyHex(qb), rh, covering(t, qb, "b-2", y)) {
			t.Errorf("%s nonce counted", name)
		}
	}
}

func TestG3Liveness_UnloggedAnswerIgnored(t *testing.T) {
	log, r, _, y := lvLog(t)
	st := foldAll(t, log)
	rh := h(t, r)
	base := log[:4]
	n := ChallengeNonce(keyHex(qa), rh)
	answer := lvCP(qb, 2, "b-2", n, base[3])
	// The covering checkpoint cites the answer but it is not stored.
	src := lvSource{keyHex(qb): {lvCP(qb, 1, "b-1", "", base[3])}}
	if Live(st, src, keyHex(qb), rh, covering(t, qb, "b-2", y)) {
		t.Fatal("answer that is not stored counted")
	}
	// Stored, but after what the covering checkpoint cites: not at evaluation.
	src = lvSource{keyHex(qb): {lvCP(qb, 1, "b-1", "", base[3]), answer}}
	if Live(st, src, keyHex(qb), rh, covering(t, qb, "b-1", y)) {
		t.Fatal("answer beyond the covering checkpoint counted")
	}
	// A checkpoint stored under another node's chain does not answer for b.
	src = lvSource{keyHex(qc): {lvCP(qc, 2, "b-2", n, base[3])}}
	if Live(st, src, keyHex(qb), rh, covering(t, qb, "b-2", y)) {
		t.Fatal("another node's checkpoint counted")
	}
}

func TestG3Liveness_NoClockRead(t *testing.T) {
	src, err := os.ReadFile("liveness.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, pat := range []string{`"time"`, `time\.`, `Sleep`, `Ticker`, `Timer`, `go func`} {
		if regexp.MustCompile(pat).Match(src) {
			t.Errorf("liveness.go matches %s: no clock, timer or goroutine", pat)
		}
	}
}

func TestG3Liveness_ThreeNodeSameAnswer(t *testing.T) {
	// D12: three nodes fold the log in shuffled orders and store the member's
	// chain to different lengths; evaluated at the same covering checkpoint
	// they give the same answer.
	log, r, x, y := lvLog(t)
	base := log[:4]
	orders := [][]entry.Entry{
		log,
		{log[0], log[1], log[2], log[3], x, r, y},
		{log[0], log[1], log[2], log[3], r, y, x},
	}
	b1 := lvCP(qb, 1, "b-1", "", base[3])
	b2 := lvCP(qb, 2, "b-2", "", x)
	b3 := lvCP(qb, 3, "b-3", "", y)
	chains := [][]LivenessCheckpoint{{b1, b2}, {b1, b2, b3}, {b2, b3, b1}}
	for _, cite := range []string{"b-1", "b-2"} {
		var answers []bool
		for i, order := range orders {
			st := foldAll(t, order)
			src := lvSource{keyHex(qb): chains[i]}
			answers = append(answers, Live(st, src, keyHex(qb), h(t, r), covering(t, qb, cite, y)))
		}
		if answers[0] != answers[1] || answers[1] != answers[2] {
			t.Fatalf("cite %s: nodes disagree: %v", cite, answers)
		}
		if want := cite == "b-2"; answers[0] != want {
			t.Fatalf("cite %s: live %v, want %v", cite, answers[0], want)
		}
	}
}
