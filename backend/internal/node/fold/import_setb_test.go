package fold

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
)

// G3-52 tests: the set B import entry. Synthetic ids only.

func ibRows() map[string][]map[string]string {
	return map[string][]map[string]string{
		"workspaces":     {{"id": "ws-1", "name": "home", "status": setBStatusActive}},
		"roles":          {{"id": "role-1", "name": "member", "status": setBStatusActive}},
		"channels":       {{"id": "ch-1", "name": "general", "workspace": "ws-1", "status": setBStatusActive}},
		"approvals":      {{"id": "ap-1", "change": "invite", "decision": "approved"}},
		"agent_profiles": {{"id": "agent-1", "display": "helper"}},
	}
}

func ibBody(rows map[string][]map[string]string) ImportSetBBody {
	b := ImportSetBBody{RowCounts: map[string]int{}, SnapshotRows: rows, MaxSeq: 42}
	for tb, rs := range rows {
		b.Tables = append(b.Tables, tb)
		b.RowCounts[tb] = len(rs)
	}
	b.SnapshotDigest = ImportSetBDigest(rows)
	return b
}

func ibImport(t *testing.T, cred string, seq uint64, b ImportSetBBody, parents ...entry.Entry) entry.Entry {
	return rvE(t, cred, seq, KindImportSetB, b, parents...)
}

func TestG3ImportB_AppliesOnce(t *testing.T) {
	g := gtGenesis(t)
	imp := ibImport(t, "cred-owner", 2, ibBody(ibRows()), g)
	st := rvApply(t, []entry.Entry{g, imp}, nil)
	if r, bad := st.Rejected[gtHash(t, imp)]; bad {
		t.Fatalf("import refused: %s", r)
	}
	if st.SetBImport == nil || st.SetBImport.Digest != ImportSetBDigest(ibRows()) || st.SetBImport.MaxSeq != 42 || st.SetBImport.RecordedIn != gtHash(t, imp) {
		t.Fatalf("record: %+v", st.SetBImport)
	}
	if st.SetB == nil || st.SetB.Workspaces["ws-1"]["name"] != "home" || st.SetB.Channels["ch-1"]["workspace"] != "ws-1" || st.SetB.AgentProfiles["agent-1"] == nil {
		t.Fatalf("rows not applied: %+v", st.SetB)
	}
	if st.SetBImport.RowCounts["approvals"] != 1 {
		t.Fatalf("approvals history not counted: %+v", st.SetBImport.RowCounts)
	}
	// The imported workspace is a live set B row: a channel can be made in it.
	ch := rvE(t, "cred-owner", 3, KindChannelCreate, ChannelCreateBody{ID: "ch-2", Name: "more", Workspace: "ws-1"}, imp)
	if _, err := Apply(st, ch, allowAllVerifier{}); err != nil {
		t.Fatalf("channel in an imported workspace: %v", err)
	}
	// A second import is refused, even with other rows.
	rows := ibRows()
	rows["workspaces"] = []map[string]string{{"id": "ws-9", "name": "other", "status": setBStatusActive}}
	again := ibImport(t, "cred-owner", 4, ibBody(rows), ch)
	if _, err := Apply(st, again, allowAllVerifier{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("second import: %v, want ErrConflict", err)
	}
}

func TestG3ImportB_DigestMismatchRefused(t *testing.T) {
	g := gtGenesis(t)
	for name, mut := range map[string]func(*ImportSetBBody){
		"digest":    func(b *ImportSetBBody) { b.SnapshotDigest = strings.Repeat("0", 64) },
		"bad hex":   func(b *ImportSetBBody) { b.SnapshotDigest = "zz" },
		"row count": func(b *ImportSetBBody) { b.RowCounts["roles"] = 2 },
		"tables":    func(b *ImportSetBBody) { b.Tables = b.Tables[1:] },
		"no id": func(b *ImportSetBBody) {
			b.SnapshotRows["roles"][0]["id"] = ""
			b.SnapshotDigest = ImportSetBDigest(b.SnapshotRows)
		},
		"dup id": func(b *ImportSetBBody) {
			b.SnapshotRows["roles"] = append(b.SnapshotRows["roles"], map[string]string{"id": "role-1", "name": "x"})
			b.RowCounts["roles"] = 2
			b.SnapshotDigest = ImportSetBDigest(b.SnapshotRows)
		},
	} {
		b := ibBody(ibRows())
		mut(&b)
		st := rvApply(t, []entry.Entry{g}, nil)
		if _, err := Apply(st, ibImport(t, "cred-owner", 2, b, g), allowAllVerifier{}); !errors.Is(err, ErrInvalidBody) {
			t.Errorf("%s: %v, want ErrInvalidBody", name, err)
		}
		if st.SetBImport != nil || st.SetB != nil {
			t.Errorf("%s: refused import changed the state", name)
		}
	}
}

func TestG3ImportB_NotOwnerRefused(t *testing.T) {
	st, log := ipState(t)
	imp := ibImport(t, "cred-adult-a", 1, ibBody(ibRows()), log[1])
	if _, err := Apply(st, imp, allowAllVerifier{}); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("adult imports: %v, want ErrNotAuthorized", err)
	}
	node := rvNode(t, gtNodeA, 1, KindImportSetB, ibBody(ibRows()), log[1])
	if _, err := Apply(st, node, allowAllVerifier{}); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("node-signed import: %v, want ErrNotAuthorized", err)
	}
	if st.SetBImport != nil {
		t.Fatal("import recorded")
	}
}

func TestG3ImportB_NoSecretColumns(t *testing.T) {
	g := gtGenesis(t)
	for _, col := range []string{"secret", "api_token", "password_hash", "passphrase", "seed", "private_key", "plaintext", "content_key", "key"} {
		rows := ibRows()
		rows["agent_profiles"][0][col] = "x"
		st := rvApply(t, []entry.Entry{g}, nil)
		if _, err := Apply(st, ibImport(t, "cred-owner", 2, ibBody(rows), g), allowAllVerifier{}); !errors.Is(err, ErrInvalidBody) {
			t.Errorf("column %q: %v, want ErrInvalidBody", col, err)
		}
	}
	// What lands in the state is only the given non-secret columns.
	st := rvApply(t, []entry.Entry{g, ibImport(t, "cred-owner", 2, ibBody(ibRows()), g)}, nil)
	raw, _ := json.Marshal(st.SetB)
	for _, bad := range []string{"secret", "token", "password", "seed", "private"} {
		if strings.Contains(string(raw), bad) {
			t.Fatalf("set B state carries %q", bad)
		}
	}
}

func TestG3ImportB_NoMessagesOrJobs(t *testing.T) {
	g := gtGenesis(t)
	for _, tb := range []string{"messages", "jobs", "job_runs", "conversation_messages", "audit_log", "users"} {
		rows := ibRows()
		rows[tb] = []map[string]string{{"id": "r-1", "note": "x"}}
		st := rvApply(t, []entry.Entry{g}, nil)
		if _, err := Apply(st, ibImport(t, "cred-owner", 2, ibBody(rows), g), allowAllVerifier{}); !errors.Is(err, ErrInvalidBody) {
			t.Errorf("table %s: %v, want ErrInvalidBody", tb, err)
		}
	}
	// A message-content column in an allowed table is refused too.
	rows := ibRows()
	rows["channels"][0]["body"] = "x"
	st := rvApply(t, []entry.Entry{g}, nil)
	if _, err := Apply(st, ibImport(t, "cred-owner", 2, ibBody(rows), g), allowAllVerifier{}); !errors.Is(err, ErrInvalidBody) {
		t.Errorf("message column: %v, want ErrInvalidBody", err)
	}
}

func TestG3ImportB_NoConversationLogEntriesProduced(t *testing.T) {
	g := gtGenesis(t)
	st := rvApply(t, []entry.Entry{g}, nil)
	evs, err := Apply(st, ibImport(t, "cred-owner", 2, ibBody(ibRows()), g), allowAllVerifier{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 1 || evs[0].Kind != EventImportSetB {
		t.Fatalf("events: %+v", evs)
	}
	if len(st.ConversationOpens) != 0 || len(st.ContentKeys) != 0 || len(st.Pending) != 0 {
		t.Fatal("the import touched conversation or content-key state")
	}
	src, err := os.ReadFile("import_setb.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"convlog", "ConversationOpens", "\"time\"", "time.", "rand."} {
		if strings.Contains(string(src), bad) {
			t.Errorf("import_setb.go uses %s", bad)
		}
	}
}

func TestG3ImportB_ThreeNode(t *testing.T) {
	g := gtGenesis(t)
	imp := ibImport(t, "cred-owner", 2, ibBody(ibRows()), g)
	ws := rvE(t, "cred-owner", 3, KindWorkspaceCreate, WorkspaceCreateBody{ID: "ws-2", Name: "work"}, g)
	ch := rvE(t, "cred-owner", 4, KindChannelCreate, ChannelCreateBody{ID: "ch-2", Name: "more", Workspace: "ws-1"}, imp, ws)
	log := []entry.Entry{g, imp, ws, ch}
	var want string
	for k, order := range [][]entry.Entry{log, {g, ws, imp, ch}, {g, ch, ws, imp}} {
		f := NewFolder(allowAllVerifier{})
		for _, e := range order {
			if _, err := f.Add(e); err != nil {
				t.Fatal(err)
			}
		}
		st := f.State()
		if len(st.Rejected) != 0 {
			t.Fatalf("node %d: rejected %v", k, st.Rejected)
		}
		h, _ := st.Hash()
		rb, _ := f.Rebuild().Hash()
		if k == 0 {
			want = h
		}
		if h != want || rb != want {
			t.Fatalf("node %d: fold state hash differs (rebuild same: %v)", k, rb == h)
		}
	}
}

// G3-52b: imported approvals are a read-only archive with no authority effect.
func TestG3ImportB_ApprovalsReadOnlyHistory(t *testing.T) {
	st, log := ipState(t)
	add := ppCredAdd(t, "adult-x1", "cred-x1b", 1, log[1])
	ppMust(t, st, add)
	rows := ibRows()
	rows["approvals"] = append(rows["approvals"], map[string]string{"id": "ap-2", "change": gtHash(t, add), "approver": "adult-c", "decision": "approved"})
	before := len(st.Pending)
	imp := ibImport(t, "cred-owner", 3, ibBody(rows), add)
	ppMust(t, st, imp)
	if got := st.ImportedApprovals; len(got) != 2 || got["ap-1"]["decision"] != "approved" || got["ap-2"]["approver"] != "adult-c" {
		t.Fatalf("imported approvals: %+v", got)
	}
	// An imported approval approves nothing: the pending passkey stays pending.
	if p := st.Pending[gtHash(t, add)]; p == nil || p.Status != PendingOpen || st.Credentials["cred-x1b"].Status != CredPending || len(st.Pending) != before {
		t.Fatal("an imported approval changed a pending change")
	}
	// Nothing outside the import reads the archive.
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") || f == "import_setb.go" || f == "state.go" {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(src), "ImportedApprovals") {
			t.Errorf("%s reads ImportedApprovals; it must have no authority effect", f)
		}
	}
	// Without approvals rows the archive stays empty (and out of the state hash).
	g := gtGenesis(t)
	rows = ibRows()
	delete(rows, "approvals")
	st2 := rvApply(t, []entry.Entry{g, ibImport(t, "cred-owner", 2, ibBody(rows), g)}, nil)
	if st2.ImportedApprovals != nil {
		t.Fatalf("archive without approvals: %+v", st2.ImportedApprovals)
	}
}
