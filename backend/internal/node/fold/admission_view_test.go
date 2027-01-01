package fold

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/clockconf"
	"skeinworks/shim/internal/node/entry"
)

// avSource is a fake CheckpointSource: first maps an entry hash to the
// sequence number of the admitting node's first covering checkpoint.
type avSource struct{ first map[string]uint64 }

func (s avSource) Chain(string) []clockconf.Point { return nil }

func (s avSource) FirstContaining(_, h string) (uint64, bool) {
	q, ok := s.first[h]
	return q, ok
}

// avState folds the grants test genesis (node-a is the trusted first node).
func avState(t *testing.T) *State {
	t.Helper()
	f := NewFolder(allowAllVerifier{})
	if _, err := f.Add(gtGenesis(t)); err != nil {
		t.Fatal(err)
	}
	return f.State()
}

func avEntry(t *testing.T, kind, node string, ticket uint64, body any) entry.Entry {
	t.Helper()
	g := gtHash(t, gtGenesis(t))
	return entry.Entry{
		Parents: []string{g},
		V:       1, Kind: kind, Household: gtHouseholdID,
		Signer:    gtCredSigner,
		SignerSeq: 2,
		Body:      gtBody(t, body),
		Admission: &entry.Admission{Node: node, Parents: []string{g}, CheckpointSeq: ticket},
	}
}

func TestG3AdmissionView_WindowIsCheckpointsNotTime(t *testing.T) {
	st := avState(t)
	node := gtHexKey(t, gtNodeA)
	e := avEntry(t, "principal.create", node, 10, map[string]string{"id": "x"})
	h := gtHash(t, e)
	cases := []struct {
		name string
		seq  uint64
		ok   bool
		want error
	}{
		{"at the ticket", 10, true, nil},
		{"at ticket plus K", 12, true, nil},
		{"beyond ticket plus K", 13, true, ErrAdmissionWindow},
		{"backdated", 9, true, ErrBackdatedAdmission},
		{"checkpoint not here yet waits", 0, false, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := avSource{first: map[string]uint64{}}
			if tc.ok {
				src.first[h] = tc.seq
			}
			g := NewAdmissionGuard(src)
			g.K = 2
			err := g.AuthorizeAt(nil, st, e)
			if tc.want == nil && err != nil {
				t.Fatalf("refused: %v", err)
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestG3AdmissionView_DefaultK(t *testing.T) {
	if AdmissionWindowK(avState(t)) != DefaultAdmissionK || DefaultAdmissionK == 0 {
		t.Fatalf("default admission window is %d", AdmissionWindowK(avState(t)))
	}
}

func TestG3AdmissionView_AdmitterMustBeTrusted(t *testing.T) {
	st := avState(t)
	g := NewAdmissionGuard(nil)
	if err := g.AuthorizeAt(nil, st, avEntry(t, "principal.create", gtHexKey(t, "stranger"), 1, map[string]string{})); !errors.Is(err, ErrAdmitterNotTrusted) {
		t.Fatalf("an unknown admitting node was accepted: %v", err)
	}
	if err := g.AuthorizeAt(nil, st, avEntry(t, "principal.create", "", 1, map[string]string{})); !errors.Is(err, ErrAdmitterNotTrusted) {
		t.Fatalf("an admission block with no node was accepted: %v", err)
	}
	if err := g.AuthorizeAt(nil, st, avEntry(t, "principal.create", gtHexKey(t, gtNodeA), 1, map[string]string{})); err != nil {
		t.Fatalf("the trusted first node was refused: %v", err)
	}
}

func TestG3AdmissionView_MinorUsedAdmitterRefused(t *testing.T) {
	st := avState(t)
	node := gtHexKey(t, gtNodeA)
	st.Devices["dev-m"] = &Device{ID: "dev-m", Node: node, Tag: TagMinorUsed}
	err := NewAdmissionGuard(nil).AuthorizeAt(nil, st, avEntry(t, "principal.create", node, 1, map[string]string{}))
	if !errors.Is(err, ErrAdmitterMinorUsed) {
		t.Fatalf("a minor-used admitting node was accepted: %v", err)
	}
}

func TestG3AdmissionView_NodeCannotAdmitItsOwnRevocation(t *testing.T) {
	st := avState(t)
	node := gtHexKey(t, gtNodeA)
	g := NewAdmissionGuard(nil)
	e := avEntry(t, "node.revoke", node, 1, map[string]string{"node": node})
	if err := g.AuthorizeAt(nil, st, e); !errors.Is(err, ErrSelfAdmittedChange) {
		t.Fatalf("a node admitted its own revocation: %v", err)
	}
	q := avEntry(t, "quorum.change", node, 1, map[string][]string{"removed": {node}})
	if err := g.AuthorizeAt(nil, st, q); !errors.Is(err, ErrSelfAdmittedChange) {
		t.Fatalf("a node admitted its own quorum removal: %v", err)
	}
	// Sheet-signed with the self_admission marker is the one exception.
	s := avEntry(t, "node.revoke", node, 1, map[string]any{"node": node, "self_admission": true})
	s.Signatures = append(s.Signatures, entry.Signature{Signer: entry.Signer{Kind: entry.SignerSheet, ID: "sheet"}})
	if err := g.AuthorizeAt(nil, st, s); errors.Is(err, ErrSelfAdmittedChange) {
		t.Fatalf("a sheet-signed self-admitted change was refused: %v", err)
	}
	// The marker alone, without the sheet, is not enough.
	m := avEntry(t, "node.revoke", node, 1, map[string]any{"node": node, "self_admission": true})
	if err := g.AuthorizeAt(nil, st, m); !errors.Is(err, ErrSelfAdmittedChange) {
		t.Fatalf("the marker without the sheet was accepted: %v", err)
	}
}

func TestG3AdmissionView_CoverFrom(t *testing.T) {
	e := avEntry(t, "principal.create", "n", 1, json.RawMessage(`{}`))
	h := gtHash(t, e)
	if _, ok := CoverFrom(nil)(e); ok {
		t.Fatal("a nil source covered an entry")
	}
	if _, ok := CoverFrom(avSource{first: map[string]uint64{}})(e); ok {
		t.Fatal("an entry no checkpoint covers was reported covered")
	}
	heads, ok := CoverFrom(avSource{first: map[string]uint64{h: 3}})(e)
	if !ok || len(heads) != 1 || heads[0] != h {
		t.Fatalf("covered entry: heads %v ok %v", heads, ok)
	}
	f := NewFolder(allowAllVerifier{})
	src := avSource{first: map[string]uint64{}}
	f.SetCheckpointSource(src)
	if f.CheckpointSource() == nil {
		t.Fatal("the folder lost its checkpoint source")
	}
}

// G3-FX11 (D31), widened by G3-FX12: checkpoint sources and every other
// per-state side table live in Folder and State fields, not in package-level
// maps keyed by *Folder or *State that outlive a dropped Folder or State.
func TestG3FX11_NoPackageLevelSourceMaps(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`map\[(?:\*Folder|\*State|weak\.Pointer\[State\])\]`)
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if loc := re.FindIndex(raw); loc != nil {
			t.Errorf("%s keeps a package-level source map: %s", f, raw[loc[0]:loc[1]])
		}
	}
	// The source travels with the state value: a copy (the refold's
	// *st = *ns) carries it, and a fresh state has none.
	src := avSource{first: map[string]uint64{}}
	f := NewFolder(allowAllVerifier{})
	f.SetCheckpointSource(src)
	if f.CheckpointSource() == nil || checkpointSourceOf(f.State()) == nil {
		t.Fatal("Folder lost its checkpoint source")
	}
	cp := *f.State()
	if checkpointSourceOf(&cp) == nil {
		t.Fatal("a copied state lost its checkpoint source")
	}
	if checkpointSourceOf(NewState()) != nil || NewFolder(allowAllVerifier{}).CheckpointSource() != nil {
		t.Fatal("a fresh state or Folder has a source")
	}
}
