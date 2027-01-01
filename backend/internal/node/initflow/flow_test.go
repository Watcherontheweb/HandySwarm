package initflow

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/keystore"
	"skeinworks/shim/internal/node/term"
)

const wantConfirmText = "This sheet is the master key to your account, like a cryptocurrency private key. Whoever holds it owns everything here, instantly, and nothing can undo that. Store it somewhere serious, like a safe or a fire box, sealed in a tamper-evident envelope, where no child can reach it. If you lose every passkey and this sheet, there is no way back: you will have to start over with a new install."

var happyOrder = []string{"Up", "Show", "ReadBack", "Register", "Build", "SignPasskey", "SignSheet", "Commit", "Confirm"}

func TestG2Init_HappyPathRunsTheStepsInOrder(t *testing.T) {
	e := newEnv(t)
	res, err := Run(e.deps())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !reflect.DeepEqual(e.c.log, happyOrder) {
		t.Errorf("call order = %v, want %v", e.c.log, happyOrder)
	}
	if res.AlreadyInitialised || res.NotConfirmed || res.Notice != "" {
		t.Errorf("result = %+v", res)
	}
	if len(e.gen.credPubs) != 1 || string(e.gen.credPubs[0]) != "credential-public-key-1" {
		t.Errorf("Build was given %q, want the credential Register returned", e.gen.credPubs)
	}
	if !bytes.Equal(e.gen.seedBytes[0], seedN(0)) {
		t.Error("Build was not given the seed from the random source")
	}
	if len(e.disp.shown) != 1 || !reflect.DeepEqual(e.disp.shown[0], wordsOf(t, 0, e.householdMarker())) {
		t.Error("the words shown are not the 34 words of that seed")
	}
	if len(e.disp.shown[0]) != 34 {
		t.Errorf("%d words shown, want 34", len(e.disp.shown[0]))
	}
	for _, m := range []string{"embedded.id", "sheet.shown", "genesis.committed"} {
		if !e.has(m) {
			t.Errorf("marker %s is missing after a finished run", m)
		}
	}
	if _, err := e.store.LoadNodeKey(); err != nil {
		t.Errorf("node key: %v", err)
	}
	if string(res.GenesisHash) != string(e.gen.hashes[0]) {
		t.Error("Result.GenesisHash is not the genesis hash")
	}
	if !seedIsZero(e.gen.seeds[0]) {
		t.Error("the seed was not zeroed after step 6")
	}
	e.noSecrets(0)
}

func TestG2Init_ConfirmTextIsExact(t *testing.T) {
	if ConfirmText != wantConfirmText {
		t.Fatalf("ConfirmText differs from the brief:\n%s", ConfirmText)
	}
	e := newEnv(t)
	if _, err := Run(e.deps()); err != nil {
		t.Fatal(err)
	}
	if len(e.conf.texts) != 1 || e.conf.texts[0] != wantConfirmText {
		t.Errorf("Confirm was shown %q", e.conf.texts)
	}
}

func TestG2Init_ConfirmIsAskedAfterTheGenesisIsCommitted(t *testing.T) {
	e := newEnv(t)
	e.conf.answer = false
	res, err := Run(e.deps())
	if !errors.Is(err, ErrNotConfirmed) {
		t.Fatalf("Run with Confirm false = %v, want ErrNotConfirmed", err)
	}
	if !res.NotConfirmed {
		t.Error("Result.NotConfirmed is false")
	}
	if e.c.count("Commit") != 1 || !e.has("genesis.committed") {
		t.Error("with Confirm false the genesis is committed (step 6 already ran) and must stay committed")
	}
	if e.c.log[len(e.c.log)-1] != "Confirm" {
		t.Errorf("Confirm was not the last step: %v", e.c.log)
	}
	// a rerun reports the household initialised and does nothing
	before := len(e.c.log)
	res, err = Run(e.deps())
	if err != nil || !res.AlreadyInitialised || len(e.c.log) != before {
		t.Errorf("rerun = %+v, %v, %d new calls", res, err, len(e.c.log)-before)
	}
}

func TestG2Init_NotConfirmedIsNotSetWhenAStepFails(t *testing.T) {
	e := newEnv(t)
	e.conf.answer = false
	e.crashAt(PointBeforeStep6)
	res, err := Run(e.deps())
	if !errors.Is(err, errCrash) || res.NotConfirmed || e.c.count("Confirm") != 0 {
		t.Errorf("crash before step 6: %+v, %v, confirm asked %d times", res, err, e.c.count("Confirm"))
	}
	if e.has("genesis.committed") {
		t.Error("genesis.committed exists after a crash before step 6")
	}
}

func TestG2Init_PointsCoverEveryStepAndTheGapBetween5aAnd5c(t *testing.T) {
	want := []Point{PointBeforeStep1, PointAfterNodeKey, PointAfterUp, PointAfterStep1, PointBeforeStep2, PointAfterStep2, PointAfterHousehold,
		PointBeforeStep3, PointAfterMarker3, PointAfterStep3, PointBeforeStep4, PointAfterStep4, PointBeforeStep5a, PointAfterStep5a,
		PointBeforeStep5b, PointAfterStep5b, PointBeforeStep5c, PointBetween5c, PointAfterStep5c, PointBeforeStep6, PointAfterMarker6,
		PointAfterCommit, PointAfterStep6}
	if !reflect.DeepEqual(Points, want) {
		t.Fatalf("Points = %v", Points)
	}
	// a fault hook sees the points in this order on a clean run, each exactly once
	e := newEnv(t)
	var seen []Point
	e.fault = func(p Point) error { seen = append(seen, p); return nil }
	if _, err := Run(e.deps()); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(seen, want) {
		t.Errorf("fault hook saw %v", seen)
	}
}

// position of a point in the run: what exists on disk when the process dies there.
func idx(p Point) int {
	for i, q := range Points {
		if q == p {
			return i
		}
	}
	return -1
}

func TestG2Init_CrashAtEveryPointLeavesNoSecretAndRestartsSafely(t *testing.T) {
	for _, p := range Points {
		p := p
		t.Run(string(p), func(t *testing.T) {
			e := newEnv(t)
			e.crashAt(p)
			res, err := Run(e.deps())
			if !errors.Is(err, errCrash) {
				t.Fatalf("first run: %v, want the injected crash", err)
			}
			if res.AlreadyInitialised {
				t.Error("a crashing first run reported already initialised")
			}
			e.noSecrets(0) // nothing secret on disk at the moment of the crash

			i := idx(p)
			seedMade := i >= idx(PointAfterStep2)
			shown := i >= idx(PointAfterMarker3)
			committing := i >= idx(PointAfterMarker6)
			committed := p == PointAfterStep6
			failIf(t, e.has("embedded.id") != (i >= idx(PointAfterStep1)), "embedded.id present = %v at %s", e.has("embedded.id"), p)
			failIf(t, e.has("sheet.shown") != shown, "sheet.shown present = %v at %s", e.has("sheet.shown"), p)
			failIf(t, e.has("pending.cred") != (i >= idx(PointAfterStep5a)), "pending.cred present = %v at %s", e.has("pending.cred"), p)
			failIf(t, e.has("genesis.committed") != committed, "genesis.committed present = %v at %s", e.has("genesis.committed"), p)
			_, keyErr := e.store.LoadNodeKey()
			failIf(t, (keyErr == nil) != (i >= idx(PointAfterNodeKey)), "node key present = %v at %s", keyErr == nil, p)

			// restart with no fault
			e.fault = nil
			callsBefore := len(e.c.log)
			seedsBefore := e.random.n
			res, err = Run(e.deps())
			e.noSecrets(1)
			switch {
			case committed:
				if err != nil || !res.AlreadyInitialised {
					t.Errorf("restart after a committed genesis = %+v, %v, want already initialised", res, err)
				}
				if len(e.c.log) != callsBefore || e.random.n != seedsBefore {
					t.Errorf("restart after commit did something: %v, seeds read %d", e.c.log[callsBefore:], e.random.n-seedsBefore)
				}
			case committing:
				// the commit may or may not have happened: nothing is voided and nothing is redone
				if !errors.Is(err, ErrCommitUncertain) || res.Notice != "" {
					t.Errorf("restart with an unresolved commit = %+v, %v, want ErrCommitUncertain and no void notice", res, err)
				}
				if len(e.c.log) != callsBefore || e.random.n != seedsBefore {
					t.Errorf("restart with an unresolved commit did something: %v", e.c.log[callsBefore:])
				}
			default:
				if err != nil {
					t.Fatalf("restart: %v", err)
				}
				if (res.Notice != "") != shown {
					t.Errorf("notice = %q, shown earlier = %v", res.Notice, shown)
				}
				wantSeed := 0
				if seedMade {
					wantSeed = 1
				}
				if len(e.gen.seedBytes) == 0 || !bytes.Equal(e.gen.seedBytes[len(e.gen.seedBytes)-1], seedN(wantSeed)) {
					t.Errorf("the finishing run did not use seed number %d", wantSeed)
				}
				if got := e.disp.shown[len(e.disp.shown)-1]; !reflect.DeepEqual(got, wordsOf(t, wantSeed, e.householdMarker())) {
					t.Errorf("the finishing run showed words other than those of seed %d", wantSeed)
				}
				if !e.has("genesis.committed") {
					t.Error("the restart did not finish the genesis")
				}
				if e.emb.prompts != 1 {
					t.Errorf("the auth key was asked for %d times over the crash and the restart, want 1", e.emb.prompts)
				}
			}
		})
	}
}

func TestG2Init_RestartAfterStep1AsksForNoAuthKey(t *testing.T) {
	for _, p := range []Point{PointAfterStep1, PointAfterUp, PointBeforeStep2, PointAfterStep2} {
		e := newEnv(t)
		e.crashAt(p)
		if _, err := Run(e.deps()); !errors.Is(err, errCrash) {
			t.Fatalf("%s: %v", p, err)
		}
		if e.emb.prompts != 1 {
			t.Fatalf("%s: first run prompted %d times", p, e.emb.prompts)
		}
		key1, _ := e.store.LoadNodeKey()
		e.fault = nil
		if _, err := Run(e.deps()); err != nil {
			t.Fatalf("%s restart: %v", p, err)
		}
		if e.emb.prompts != 1 || e.c.count("Up") != 1 {
			t.Errorf("%s: restart asked for an auth key again (prompts %d, Up calls %d)", p, e.emb.prompts, e.c.count("Up"))
		}
		key2, _ := e.store.LoadNodeKey()
		if !bytes.Equal(key1, key2) {
			t.Errorf("%s: the node key changed across the restart", p)
		}
	}
}

func TestG2Init_CrashBetween5aAnd6RestartsWithANewSeedAndAVoidNotice(t *testing.T) {
	for _, p := range []Point{PointAfterStep5a, PointBeforeStep5b, PointAfterStep5b, PointBeforeStep5c, PointBetween5c, PointAfterStep5c, PointBeforeStep6} {
		e := newEnv(t)
		e.crashAt(p)
		if _, err := Run(e.deps()); !errors.Is(err, errCrash) {
			t.Fatalf("%s: %v", p, err)
		}
		if !e.has("pending.cred") || !e.has("sheet.shown") {
			t.Fatalf("%s: expected pending.cred and sheet.shown on disk", p)
		}
		embeddedBefore, _ := os.ReadFile(filepath.Join(e.initDir(), "embedded.id"))
		// the restart is stopped right after the restart rules ran, before step 2
		e.crashAt(PointBeforeStep2)
		res, err := Run(e.deps())
		if !errors.Is(err, errCrash) {
			t.Fatalf("%s: restart: %v", p, err)
		}
		low := strings.ToLower(res.Notice)
		if !strings.Contains(low, "void") || !strings.Contains(low, "destroy") {
			t.Errorf("%s: notice %q does not say plainly that the earlier sheet is void and must be destroyed", p, res.Notice)
		}
		if e.has("pending.cred") {
			t.Errorf("%s: pending.cred survived the restart (that credential is in no log)", p)
		}
		if !e.has("embedded.id") {
			t.Errorf("%s: embedded.id was removed", p)
		}
		if after, _ := os.ReadFile(filepath.Join(e.initDir(), "embedded.id")); !bytes.Equal(after, embeddedBefore) {
			t.Errorf("%s: embedded.id changed", p)
		}
		// finish: a different seed, different words, a second credential
		e.fault = nil
		res, err = Run(e.deps())
		if err != nil || res.Notice == "" {
			t.Fatalf("%s: finishing run: %+v, %v", p, res, err)
		}
		last := len(e.gen.seedBytes) - 1
		if bytes.Equal(e.gen.seedBytes[last], seedN(0)) || !bytes.Equal(e.gen.seedBytes[last], seedN(1)) {
			t.Errorf("%s: the restart reused the old seed", p)
		}
		if string(e.gen.credPubs[last]) == "credential-public-key-1" {
			t.Errorf("%s: the restart reused the pending credential", p)
		}
		e.noSecrets(1)
	}
}

func TestG2Init_CrashAfterStep6ResumesWithoutANewSeed(t *testing.T) {
	e := newEnv(t)
	e.crashAt(PointAfterStep6)
	if _, err := Run(e.deps()); !errors.Is(err, errCrash) {
		t.Fatal(err)
	}
	e.fault = nil
	res, err := Run(e.deps())
	if err != nil || !res.AlreadyInitialised {
		t.Fatalf("restart = %+v, %v", res, err)
	}
	if e.random.n != 1 {
		t.Errorf("%d seeds were drawn in total, want 1", e.random.n)
	}
	if e.c.count("Show") != 1 || e.c.count("Register") != 1 || e.c.count("Commit") != 1 {
		t.Errorf("the restart repeated work: %v", e.c.log)
	}
	if res.Notice != "" {
		t.Errorf("notice on a clean already-initialised restart: %q", res.Notice)
	}
}

func TestG2Init_AlreadyInitialisedDoesNothingAtAll(t *testing.T) {
	e := newEnv(t)
	if _, err := Run(e.deps()); err != nil {
		t.Fatal(err)
	}
	before := append([]string(nil), e.c.log...)
	seeds := e.random.n
	files := dirListing(t, e.dir)
	res, err := Run(e.deps())
	if err != nil || !res.AlreadyInitialised {
		t.Fatalf("second run = %+v, %v", res, err)
	}
	if !reflect.DeepEqual(e.c.log, before) || e.random.n != seeds {
		t.Error("a second run touched the fakes or the random source")
	}
	if !reflect.DeepEqual(dirListing(t, e.dir), files) {
		t.Error("a second run changed the state directory")
	}
}

func dirListing(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() {
			b, _ := os.ReadFile(p)
			out[p] = string(b)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestG2Init_SheetShownMarkerIsOnDiskBeforeShow(t *testing.T) {
	e := newEnv(t)
	sawMarker := false
	e.disp.onShow = func() { sawMarker = e.has("sheet.shown") }
	if _, err := Run(e.deps()); err != nil {
		t.Fatal(err)
	}
	if !sawMarker {
		t.Error("sheet.shown was not written before Display.Show ran")
	}
}

func TestG2Init_WrongReadBackStopsEverything(t *testing.T) {
	e := newEnv(t)
	mismatch := errors.New("answer at position 4 does not match")
	e.disp.readErr = mismatch
	res, err := Run(e.deps())
	if !errors.Is(err, mismatch) {
		t.Fatalf("Run = %v, want the read-back error", err)
	}
	for _, later := range []string{"Register", "Build", "SignPasskey", "SignSheet", "Commit", "Confirm"} {
		if e.c.count(later) != 0 {
			t.Errorf("%s ran after a wrong read-back", later)
		}
	}
	if e.has("pending.cred") || e.has("genesis.committed") {
		t.Error("a later marker was written after a wrong read-back")
	}
	if !e.has("sheet.shown") || res.NotConfirmed {
		t.Error("sheet.shown must stay (the sheet was shown) and NotConfirmed must not be set")
	}
	e.noSecrets(0)
	// the restart treats the shown sheet as void
	e.disp.readErr = nil
	res, err = Run(e.deps())
	if err != nil || res.Notice == "" {
		t.Errorf("restart after a wrong read-back = %+v, %v, want a void notice and success", res, err)
	}
}

func TestG2Init_ShowRefusedStopsBeforeStep4(t *testing.T) {
	e := newEnv(t)
	e.disp.showErr = term.ErrNotTerminal
	_, err := Run(e.deps())
	if !errors.Is(err, term.ErrNotTerminal) {
		t.Fatalf("Run = %v, want term.ErrNotTerminal", err)
	}
	for _, later := range []string{"ReadBack", "Register", "Build", "Commit", "Confirm"} {
		if e.c.count(later) != 0 {
			t.Errorf("%s ran after Show was refused", later)
		}
	}
	if len(e.disp.positions) != 0 {
		t.Error("read-back positions were drawn although nothing was shown")
	}
	e.noSecrets(0)
}

func TestG2Init_ReadBackPositionsAreThreeDistinctAndDifferBetweenRuns(t *testing.T) {
	run := func(posSeed uint64) []int {
		e := newEnv(t)
		e.posSeed = posSeed
		if _, err := Run(e.deps()); err != nil {
			t.Fatal(err)
		}
		return e.disp.positions[0]
	}
	a, b, a2 := run(1), run(2), run(1)
	for _, p := range [][]int{a, b} {
		if len(p) != 3 || !sortedInts(p) || p[0] == p[1] || p[1] == p[2] || p[0] < 0 || p[2] >= 34 {
			t.Errorf("positions %v: want 3 distinct ascending positions in [0,34)", p)
		}
	}
	if reflect.DeepEqual(a, b) {
		t.Errorf("two runs with different entropy asked for the same positions %v", a)
	}
	if !reflect.DeepEqual(a, a2) {
		t.Errorf("the same entropy gave %v and %v", a, a2)
	}
}

func TestG2Init_SeedIsZeroedOnEveryExitAfterBuild(t *testing.T) {
	for _, p := range []Point{PointAfterStep5b, PointBetween5c, PointAfterStep5c, PointBeforeStep6, PointAfterMarker6, PointAfterCommit, PointAfterStep6} {
		e := newEnv(t)
		e.crashAt(p)
		if _, err := Run(e.deps()); !errors.Is(err, errCrash) {
			t.Fatalf("%s: %v", p, err)
		}
		if !seedIsZero(e.gen.seeds[0]) {
			t.Errorf("%s: the seed was left in memory after the run ended", p)
		}
	}
	e := newEnv(t)
	e.gen.commitErr = errors.New("commit refused")
	if _, err := Run(e.deps()); err == nil {
		t.Fatal("a failing Commit was not reported")
	}
	if !seedIsZero(e.gen.seeds[0]) {
		t.Error("the seed was left in memory after a failed Commit")
	}
	if e.has("genesis.committed") {
		t.Error("genesis.committed was written although Commit failed")
	}
}

func TestG2Init_AdapterErrorsAreReportedAtTheirStepAndLeakNothing(t *testing.T) {
	type tc struct {
		name string
		set  func(*env)
		not  []string // calls that must not have happened
	}
	cases := []tc{
		{"Up fails", func(e *env) { e.emb.upErr = errors.New("tailnet unreachable") }, []string{"Show", "Register"}},
		{"Register fails", func(e *env) { e.pk.err = errors.New("no authenticator") }, []string{"Build", "Commit"}},
		{"Build fails", func(e *env) { e.gen.buildErr = errors.New("cannot build") }, []string{"SignPasskey", "Commit"}},
	}
	for _, c := range cases {
		e := newEnv(t)
		c.set(e)
		_, err := Run(e.deps())
		if err == nil {
			t.Errorf("%s: no error", c.name)
			continue
		}
		for _, n := range c.not {
			if e.c.count(n) != 0 {
				t.Errorf("%s: %s ran afterwards", c.name, n)
			}
		}
		msg := err.Error()
		if strings.Contains(msg, strings.Join(wordsOf(t, 0, e.householdMarker()), " ")) || strings.Contains(msg, string(seedN(0))) {
			t.Errorf("%s: the error text carries secret material", c.name)
		}
		e.noSecrets(0)
	}
}

func TestG2Init_FailedFirstStepWritesNoMarker(t *testing.T) {
	e := newEnv(t)
	e.emb.upErr = errors.New("tailnet unreachable")
	if _, err := Run(e.deps()); err == nil {
		t.Fatal("no error")
	}
	if e.has("embedded.id") {
		t.Error("embedded.id was written although Up failed")
	}
	// and the retry asks again, because nothing was recorded
	e.emb.upErr = nil
	if _, err := Run(e.deps()); err != nil {
		t.Fatal(err)
	}
	if e.c.count("Up") != 2 {
		t.Errorf("Up ran %d times over a failure and a retry, want 2", e.c.count("Up"))
	}
}

func TestG2Init_MarkersLiveInTheInitDirectoryThroughTheKeystore(t *testing.T) {
	e := newEnv(t)
	if _, err := Run(e.deps()); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(e.initDir())
	if err != nil || !st.IsDir() || st.Mode().Perm()&0o077 != 0 {
		t.Fatalf("init directory: %v %v", st, err)
	}
	if _, err := keystore.Open(e.initDir()); err != nil {
		t.Errorf("the init directory is not a safe keystore directory: %v", err)
	}
	entries, _ := os.ReadDir(e.initDir())
	for _, en := range entries {
		info, _ := en.Info()
		if strings.HasPrefix(en.Name(), ".") {
			t.Errorf("temp file left behind: %s", en.Name())
		}
		if info.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s is readable by others: %v", en.Name(), info.Mode().Perm())
		}
	}
}

func TestG2Init_MissingDependenciesAreRefusedBeforeAnythingHappens(t *testing.T) {
	good := func() Deps { return newEnv(t).deps() }
	mods := map[string]func(*Deps){
		"no state":     func(d *Deps) { d.State = nil },
		"no embedded":  func(d *Deps) { d.Embedded = nil },
		"no display":   func(d *Deps) { d.Display = nil },
		"no passkey":   func(d *Deps) { d.Passkey = nil },
		"no genesis":   func(d *Deps) { d.Genesis = nil },
		"no confirm":   func(d *Deps) { d.Confirm = nil },
		"no random":    func(d *Deps) { d.Random = nil },
		"no positions": func(d *Deps) { d.Positions = nil },
		"no prompt":    func(d *Deps) { d.PromptAuthKey = nil },
	}
	for name, f := range mods {
		d := good()
		f(&d)
		if _, err := Run(d); !errors.Is(err, ErrBadDeps) {
			t.Errorf("%s: Run = %v, want ErrBadDeps", name, err)
		}
	}
}

func TestG2Init_SeedIsZeroedRightAfterStep6BeforeTheOwnerIsAsked(t *testing.T) {
	e := newEnv(t)
	zeroWhenAsked := false
	e.conf.onAsk = func() { zeroWhenAsked = seedIsZero(e.gen.seeds[0]) }
	if _, err := Run(e.deps()); err != nil {
		t.Fatal(err)
	}
	if !zeroWhenAsked {
		t.Error("the seed was still in memory while the owner was being asked to confirm")
	}
}

func TestG2Init_EmbeddedIDMarkerAloneStopsASecondUp(t *testing.T) {
	e := newEnv(t)
	e.emb.forgetful = true // the adapter cannot say whether the node already joined
	e.crashAt(PointAfterStep1)
	if _, err := Run(e.deps()); !errors.Is(err, errCrash) {
		t.Fatal(err)
	}
	e.fault = nil
	if _, err := Run(e.deps()); err != nil {
		t.Fatal(err)
	}
	if e.c.count("Up") != 1 || e.emb.prompts != 1 {
		t.Errorf("Up ran %d times and the auth key was asked %d times, want 1 and 1", e.c.count("Up"), e.emb.prompts)
	}
}
