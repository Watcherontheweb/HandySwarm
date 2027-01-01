package exittest10

// Gate 10 exit sweep: each TestG10Exit_* proves one claim from
// docs/specs/gate10-community.md section 5 by running the real packages
// together. Synthetic example data only.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"skeinworks/shim/internal/collector"
	"skeinworks/shim/internal/node/appstore"
	"skeinworks/shim/internal/node/community"
	"skeinworks/shim/internal/node/modeldl"
	"skeinworks/shim/internal/node/recassist"
	"skeinworks/shim/internal/node/recfile"
)

// ---- helpers ----

const (
	markerPrompt = "PROMPT-MARKER-7f3a"
	markerOutput = "OUTPUT-MARKER-91bc"
	markerFile   = "FILECONTENT-MARKER-55d0"
	markerUser   = "USER-MARKER-0c11"
	markerAddr   = "203.0.113.77"
)

func rows(n int) []community.ResultRow {
	out := make([]community.ResultRow, n)
	for i := range out {
		out[i] = community.ResultRow{Category: "chat", Subtype: "chat:small", Speed: 41.37 + float64(i), MemoryBytes: 5 << 30, Score: 0.713, TimestampMs: 1765000000000 + int64(i)*1000}
	}
	return out
}

func settingsAt(t *testing.T, level int) community.Settings {
	t.Helper()
	s, err := community.SetLevel(community.Default(), level, true)
	if err != nil {
		t.Fatalf("signed opt-in to level %d: %v", level, err)
	}
	return s
}

type recordingTor struct {
	posts [][]byte
	urls  []string
}

func (r *recordingTor) Post(_ context.Context, url string, body []byte) error {
	r.urls = append(r.urls, url)
	r.posts = append(r.posts, append([]byte(nil), body...))
	return nil
}

const collectorURL = "https://collector.example/v1/batches"

func recKeys(n int) (map[string]ed25519.PublicKey, []ed25519.PrivateKey, []string) {
	keys := map[string]ed25519.PublicKey{}
	var privs []ed25519.PrivateKey
	var ids []string
	for i := 0; i < n; i++ {
		k := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(0x30 + i)}, ed25519.SeedSize))
		id := "rec-" + string(rune('a'+i))
		keys[id] = k.Public().(ed25519.PublicKey)
		privs = append(privs, k)
		ids = append(ids, id)
	}
	return keys, privs, ids
}

func sign(raw []byte, privs []ed25519.PrivateKey, ids []string, n int) []recfile.Signature {
	var out []recfile.Signature
	for i := 0; i < n; i++ {
		out = append(out, recfile.Signature{KeyID: ids[i], Sig: ed25519.Sign(privs[i], recfile.SigningBytes(raw))})
	}
	return out
}

func dailyFile(issue uint64, suite string) recfile.File {
	return recfile.File{FormatVersion: recfile.FormatVersion, SuiteVersion: suite, CategoryListVersion: "cats-1", Issue: issue, Items: []recfile.Item{
		{Kind: recfile.KindSetting, Category: "chat", Subtype: "chat:small", Title: "Lower the context window", Body: "example"},
		{Kind: recfile.KindModel, Category: "chat", Subtype: "chat:small", Title: "Try a smaller model", Body: "example",
			Model: &recfile.ModelRef{Name: "example-model-s", Size: 4 << 30, Source: "https://models.example/s", Licence: "example-licence-1", SHA256: strings.Repeat("b", 64)}},
	}}
}

func marshal(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// ---- exit list ----

func TestG10Exit_SharingOffByDefault(t *testing.T) {
	s := community.Default()
	if s.Level != community.LevelNothing || community.Contributing(s) {
		t.Fatalf("fresh install settings %+v", s)
	}
	if _, err := community.BuildContribution(s, rows(20), "suite-1", "cats-1", rand.Reader); !errors.Is(err, community.ErrNothingToShare) {
		t.Fatalf("build at the default level: %v", err)
	}
	pre := appstore.PreinstallRecord()
	if pre.Enabled || pre.Sharing {
		t.Fatalf("community app preinstall %+v", pre)
	}
}

func TestG10Exit_OptInNeedsSignedAdmin(t *testing.T) {
	if _, err := community.SetLevel(community.Default(), community.LevelSuiteScores, false); !errors.Is(err, community.ErrNeedsSignedOptIn) {
		t.Fatalf("unsigned raise: %v", err)
	}
	pre := appstore.PreinstallRecord()
	if _, err := pre.Enable(false); err == nil {
		t.Fatal("the community app enabled without an admin-signed entry")
	}
	if _, err := pre.OptInSharing(true); err == nil {
		t.Fatal("sharing opted in while the app is not enabled")
	}
	on, err := pre.Enable(true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := on.OptInSharing(false); err == nil {
		t.Fatal("sharing opted in without a signed opt-in")
	}
	shared, err := on.OptInSharing(true)
	if err != nil || !shared.Sharing {
		t.Fatalf("signed opt-in: %+v %v", shared, err)
	}
	// Lowering never needs a signature.
	up := settingsAt(t, community.LevelSettingsFiles)
	if down, err := community.SetLevel(up, community.LevelNothing, false); err != nil || down.Level != community.LevelNothing {
		t.Fatalf("lowering: %+v %v", down, err)
	}
}

func TestG10Exit_SharedRecordsClean(t *testing.T) {
	in := rows(12)
	for i := range in {
		in[i].Category = "chat"
		in[i].Subtype = "chat:small"
	}
	for lvl := community.LevelRoundedNumbers; lvl <= community.LevelSettingsFiles; lvl++ {
		b, err := community.BuildContribution(settingsAt(t, lvl), in, "suite-1", "cats-1", rand.Reader)
		if err != nil {
			t.Fatalf("level %d: %v", lvl, err)
		}
		raw := string(marshal(t, b))
		for _, m := range []string{markerPrompt, markerOutput, markerFile, markerUser, markerAddr, b.Token} {
			if strings.Contains(raw, m) {
				t.Fatalf("level %d record carries %q", lvl, m)
			}
		}
		for _, f := range []string{"prompt", "output", "file", "user", "address", "host", "token", "account"} {
			if strings.Contains(strings.ToLower(raw), "\""+f) {
				t.Fatalf("level %d record has a %q field: %s", lvl, f, raw)
			}
		}
		for _, f := range []string{"prompts", "outputs", "files", "identity", "ip"} {
			if ok, err := community.Allowed(settingsAt(t, lvl), f); ok || !errors.Is(err, community.ErrNeverShared) {
				t.Fatalf("level %d allows %s", lvl, f)
			}
		}
	}
	// The collector itself refuses an identifying field.
	if _, err := collector.DecodeBatch([]byte(`{"batch_id":"b1","submitted_day":"2025-12-06","category_list_version":"cats-1","hostname":"x","rows":[]}`)); err == nil {
		t.Fatal("the collector accepted an identifying field")
	}
}

func TestG10Exit_VersionMismatchNotCompared(t *testing.T) {
	a := dailyFile(3, "suite-1")
	b := dailyFile(3, "suite-2")
	if recfile.Comparable(a, b) {
		t.Fatal("files from different suite versions compared")
	}
	c := dailyFile(3, "suite-1")
	c.CategoryListVersion = "cats-2"
	if recfile.Comparable(a, c) {
		t.Fatal("files from different category lists compared")
	}
	if !recfile.Comparable(a, dailyFile(4, "suite-1")) {
		t.Fatal("matching versions not comparable")
	}
	if err := recfile.Check(b, recfile.LocalVersions{Format: recfile.FormatVersion, SuiteVersion: "suite-1", CategoryListVersion: "cats-1"}, 0); err != nil {
		t.Fatalf("a suite mismatch is shown as not comparable, not refused: %v", err)
	}
}

func TestG10Exit_BadSignatureRefused(t *testing.T) {
	keys, privs, ids := recKeys(3)
	raw := marshal(t, dailyFile(5, "suite-1"))
	if _, err := recfile.Verify(raw, nil, keys, 2); err == nil {
		t.Fatal("an unsigned file verified")
	}
	if _, err := recfile.Verify(raw, sign(raw, privs, ids, 1), keys, 2); err == nil {
		t.Fatal("a file with one of two signatures verified")
	}
	bad := sign(raw, privs, ids, 2)
	bad[1].Sig = append([]byte(nil), bad[1].Sig...)
	bad[1].Sig[0] ^= 0xff
	if _, err := recfile.Verify(raw, bad, keys, 2); err == nil {
		t.Fatal("a file with a corrupted signature verified")
	}
	tampered := bytes.Replace(raw, []byte("Lower"), []byte("Raise"), 1)
	if _, err := recfile.Verify(tampered, sign(raw, privs, ids, 2), keys, 2); err == nil {
		t.Fatal("tampered bytes verified")
	}
	if _, err := recfile.Verify(raw, sign(raw, privs, ids, 2), keys, 2); err != nil {
		t.Fatalf("a 2-of-3 signed file: %v", err)
	}
}

func TestG10Exit_StaleIssueRefused(t *testing.T) {
	local := recfile.LocalVersions{Format: recfile.FormatVersion, SuiteVersion: "suite-1", CategoryListVersion: "cats-1"}
	if err := recfile.Check(dailyFile(6, "suite-1"), local, 7); !errors.Is(err, recfile.ErrStaleIssue) {
		t.Fatalf("older issue: %v", err)
	}
	if err := recfile.Check(dailyFile(7, "suite-1"), local, 7); !errors.Is(err, recfile.ErrStaleIssue) {
		t.Fatalf("replayed issue: %v", err)
	}
	if err := recfile.Check(dailyFile(8, "suite-1"), local, 7); err != nil {
		t.Fatalf("newer issue: %v", err)
	}
}

func optFile() community.OptFile {
	return community.OptFile{Items: []community.OptItem{
		{ID: "o1", Kind: community.OptKindTweak, Label: "Warm the cache"},
		{ID: "o2", Kind: community.OptKindModel, Label: "Try a smaller model"},
		{ID: "o3", Kind: community.OptKindTweak, Label: "Use the cloud", Widens: community.WidensCloud},
	}}
}

func TestG10Exit_OptimizationOnlyOffers(t *testing.T) {
	opts := community.DailyOptions(optFile(), community.Default())
	if len(opts) != 2 {
		t.Fatalf("options %+v, want the widening one dropped", opts)
	}
	for _, o := range opts {
		if err := o.Apply(false); !errors.Is(err, community.ErrNotPicked) {
			t.Fatalf("%s applied without a pick: %v", o.ID, err)
		}
	}
	if err := opts[0].Apply(true); err != nil {
		t.Fatalf("picked tweak: %v", err)
	}
	if err := opts[1].Apply(true); !errors.Is(err, community.ErrModelNeedsApproval) {
		t.Fatalf("picked model option: %v", err)
	}
	if drops := community.DailyDrops(optFile()); len(drops) != 1 || drops[0].ID != "o3" {
		t.Fatalf("drops %+v", drops)
	}
}

func maxOn(t *testing.T) *community.MaxOpt {
	t.Helper()
	m := community.NewMaxOpt(community.LevelRoundedNumbers)
	if err := m.Enable("admin-1", false); err == nil {
		t.Fatal("maximum optimization enabled without a signature")
	}
	if err := m.Enable("admin-1", true); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestG10Exit_MaxOptimizationScope(t *testing.T) {
	m := maxOn(t)
	key := "settings.cache_warm"
	lim := community.Limits{Allowed: map[string]bool{key: true}}
	won := community.ABResult{Key: key, Won: true, IdleOnly: true}
	cases := []struct {
		name string
		tw   community.Tweak
		ab   community.ABResult
		lim  community.Limits
	}{
		{"unverified", community.Tweak{Key: key, Value: "on"}, won, lim},
		{"no A/B win", community.Tweak{Key: key, Value: "on", Verified: true}, community.ABResult{Key: key, Won: false, IdleOnly: true}, lim},
		{"outside admin limits", community.Tweak{Key: key, Value: "on", Verified: true}, won, community.Limits{}},
		{"off allowlist", community.Tweak{Key: "settings.unlisted", Value: "on", Verified: true}, community.ABResult{Key: "settings.unlisted", Won: true, IdleOnly: true}, community.Limits{Allowed: map[string]bool{"settings.unlisted": true}}},
		{"model", community.Tweak{Key: key, Value: "m", Verified: true, Model: true}, won, lim},
	}
	for _, c := range cases {
		if _, err := m.AutoApply(c.tw, c.ab, c.lim); err == nil {
			t.Fatalf("%s auto-applied", c.name)
		}
	}
	for _, k := range []string{"permissions.net", "caps.tokens", "cloud.enabled"} {
		if community.MaxOptAllowlisted(k) {
			t.Fatalf("%s is on the auto-apply allowlist", k)
		}
	}
	if len(m.Applied()) != 0 {
		t.Fatalf("refused tweaks left records: %+v", m.Applied())
	}
	if _, err := m.AutoApply(community.Tweak{Key: key, Value: "on", Verified: true}, won, lim); err != nil {
		t.Fatalf("a verified allowlisted A/B winner inside limits: %v", err)
	}
	if len(m.ApprovalList()) != 1 {
		t.Fatalf("the model tweak did not go to the approval list: %+v", m.ApprovalList())
	}
}

func TestG10Exit_MaxOptimizationRevoked(t *testing.T) {
	m := maxOn(t)
	key := "settings.speed_mode"
	lim := community.Limits{Allowed: map[string]bool{key: true}}
	won := community.ABResult{Key: key, Won: true, IdleOnly: true}
	if _, err := m.AutoApply(community.Tweak{Key: key, Value: "fast", Verified: true}, won, lim); err != nil {
		t.Fatal(err)
	}
	m.Revoke()
	if _, err := m.AutoApply(community.Tweak{Key: key, Value: "faster", Verified: true}, won, lim); err == nil {
		t.Fatal("auto-apply after revocation")
	}
	if v, _ := m.Value(key); v != "fast" {
		t.Fatalf("value after revocation %q", v)
	}
	// Dropping below a contributing level also stops it.
	m2 := maxOn(t)
	m2.SetLevel(community.LevelNothing)
	if m2.Active() {
		t.Fatal("maximum optimization active below a contributing level")
	}
}

func TestG10Exit_NoDownloadWithoutPasskey(t *testing.T) {
	items := recfile.ToInbox(dailyFile(9, "suite-1"), nil)
	var model *recassist.Item
	for i := range items {
		if items[i].Kind == recassist.KindModel {
			model = &items[i]
		}
	}
	if model == nil || model.Request == nil {
		t.Fatalf("no model request in the inbox: %+v", items)
	}
	if model.Request.IsUser() {
		t.Fatal("a community request is filed as the user's own")
	}
	if err := modeldl.Allowed(*model.Request, nil, true); err == nil {
		t.Fatal("a model download allowed without an approval")
	}
	if err := modeldl.Allowed(*model.Request, &modeldl.Approval{}, true); err == nil {
		t.Fatal("a model download allowed with an empty approval")
	}
	opts := community.DailyOptions(optFile(), community.Default())
	for _, o := range opts {
		if o.Kind == community.OptKindModel {
			if _, ok := o.ApprovalRequest(); !ok {
				t.Fatal("a model option produced no approval request")
			}
		}
	}
	if _, err := maxOn(t).AutoApply(community.Tweak{Key: "m", Value: "x", Verified: true, Model: true}, community.ABResult{}, community.Limits{}); err == nil {
		t.Fatal("maximum optimization applied a model")
	}
}

func TestG10Exit_ScoutTipsNotAutoApplied(t *testing.T) {
	in := community.NewIntake()
	if err := in.IntakeTip(community.Tip{ID: "tip-1", Text: "Try batch size 8"}); err != nil {
		t.Fatal(err)
	}
	for _, maxOpt := range []bool{false, true} {
		if err := in.Apply("tip-1", maxOpt); !errors.Is(err, community.ErrUnprovenTip) {
			t.Fatalf("unproven tip applied (maxOptimization=%v): %v", maxOpt, err)
		}
	}
	if len(in.Offers()) != 0 {
		t.Fatal("an unproven tip is offered")
	}
}

func TestG10Exit_DisableStopsSharing(t *testing.T) {
	pre := appstore.PreinstallRecord()
	on, _ := pre.Enable(true)
	on, _ = on.OptInSharing(true)
	off := on.Disable()
	if off.Enabled || off.Sharing {
		t.Fatalf("disabled record %+v", off)
	}
	// With sharing off the node drops to the default level and builds nothing.
	s := settingsAt(t, community.LevelSuiteScores)
	if !off.Sharing {
		s, _ = community.SetLevel(s, community.LevelNothing, false)
	}
	if _, err := community.BuildContribution(s, rows(12), "suite-1", "cats-1", rand.Reader); !errors.Is(err, community.ErrNothingToShare) {
		t.Fatalf("build after disable: %v", err)
	}
	if _, err := off.OptInSharing(true); err == nil {
		t.Fatal("sharing re-opted in on a disabled app")
	}
}

func TestG10Exit_NoTimersInGate10Packages(t *testing.T) {
	forbidden := []string{"time." + "After", "time." + "Sleep", "time.New" + "Timer", "time.New" + "Ticker", "time." + "Tick"}
	var hits []string
	for _, dir := range []string{"../community", "../recfile", "../../collector"} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
				continue
			}
			p := filepath.Join(dir, e.Name())
			raw, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			for _, line := range strings.Split(string(raw), "\n") {
				for _, f := range forbidden {
					if strings.Contains(line, f) {
						hits = append(hits, p+": "+strings.TrimSpace(line))
					}
				}
			}
		}
	}
	if len(hits) > 0 {
		t.Fatalf("timer or sleep calls in Gate 10 packages:\n%s", strings.Join(hits, "\n"))
	}
}

// ---- end to end (in process, real packages) ----

func TestG10Exit_RealNodeShareRecommendApply(t *testing.T) {
	// 1. Enable the community app and opt in with an admin signature.
	pre := appstore.PreinstallRecord()
	app, err := pre.Enable(true)
	if err != nil {
		t.Fatal(err)
	}
	if app, err = app.OptInSharing(true); err != nil {
		t.Fatal(err)
	}
	settings := settingsAt(t, community.LevelSuiteScores)

	// 2. Five separate nodes each build and send a contribution through a fake
	// Tor transport; the real collector ingests what was posted.
	tor := &recordingTor{}
	col := collector.New()
	for n := 0; n < collector.MinBatches; n++ {
		b, err := community.BuildContribution(settings, rows(12), "suite-1", "cats-1", rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if err := community.Send(context.Background(), b, collectorURL, tor); err != nil {
			t.Fatalf("send: %v", err)
		}
		if _, err := col.IngestRaw(tor.posts[n]); err != nil {
			t.Fatalf("the collector refused node batch %d: %v", n, err)
		}
	}
	agg := col.Publish()
	if len(agg) != 1 || agg[0].Count == 0 || agg[0].HardwareClass != "mem-5g" {
		t.Fatalf("published aggregates %+v", agg)
	}
	if _, err := collector.BuildIssue(recfile.KindSetting, agg); err != nil {
		t.Fatalf("issue from the aggregates: %v", err)
	}

	// 3. The maintainers' daily file, 2-of-3 signed, is received and verified.
	keys, privs, ids := recKeys(3)
	raw := marshal(t, dailyFile(11, "suite-1"))
	file, err := recfile.Verify(raw, sign(raw, privs, ids, 2), keys, 2)
	if err != nil {
		t.Fatalf("daily file: %v", err)
	}
	if err := recfile.Check(file, recfile.LocalVersions{Format: recfile.FormatVersion, SuiteVersion: "suite-1", CategoryListVersion: "cats-1"}, 10); err != nil {
		t.Fatalf("daily file checks: %v", err)
	}

	// 4. Optimization offers; only the user's pick applies; nothing else moves.
	inbox := recfile.ToInbox(file, nil)
	if len(inbox) != 2 {
		t.Fatalf("inbox %+v", inbox)
	}
	m := community.NewMaxOpt(settings.Level)
	m.SetValue("settings.cache_warm", "off")
	opts := community.DailyOptions(optFile(), settings)
	var picked community.Option
	for _, o := range opts {
		if err := o.Apply(false); err == nil {
			t.Fatalf("%s applied without a pick", o.ID)
		}
		if o.Kind == community.OptKindTweak {
			picked = o
		}
	}
	if err := picked.Apply(true); err != nil {
		t.Fatalf("the user's pick: %v", err)
	}
	if v, _ := m.Value("settings.cache_warm"); v != "off" || len(m.Applied()) != 0 {
		t.Fatalf("something changed outside the user's pick: %q %+v", v, m.Applied())
	}
	if len(tor.urls) != collector.MinBatches || tor.urls[0] != collectorURL {
		t.Fatalf("posts %v", tor.urls)
	}

	// 5. Disabling stops further sharing.
	app = app.Disable()
	if app.Sharing {
		t.Fatal("sharing still on after disable")
	}
}
