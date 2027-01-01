package projection

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/netsim"
)

// g3Tables lists every table this slice adds. Each one must exist after Open
// and must be empty until the fold fills it.
var g3Tables = []string{
	"quorum_sets",
	"quorum_changes",
	"ranks",
	"annotations",
	"owner_cards",
	"notice_recipients",
	"grants",
	"grant_lineage",
	"grant_usage",
	"approval_history",
	"workspaces",
	"members",
	"roles",
	"role_permissions",
	"member_roles",
	"channels",
	"channel_recipients",
	"channel_agents",
	"agent_profiles",
	"agent_hosts",
	"policy_params",
	"rollback_orders",
	"device_settings",
	"content_key_generations",
	"content_key_wraps",
	"guardian_links",
	"minor_modes",
	"conversation_opens",
}

// gate2Tables lists the tables that existed before this slice. Their rows must
// be unchanged by the Gate 3 projection.
var gate2Tables = []string{
	"principals",
	"credentials",
	"devices",
	"nodes",
	"offers",
	"sheet_generations",
	"recoveries",
	"faults",
	"notices",
	"session_revocations",
}

func openG3DB(t *testing.T) *DB {
	t.Helper()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("projection: open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func g3Count(t *testing.T, db *DB, table string) int {
	t.Helper()
	var n int
	if err := db.Reader().QueryRow("SELECT count(*) FROM " + table).Scan(&n); err != nil {
		t.Fatalf("projection: count %s: %v", table, err)
	}
	return n
}

// g3RichState is a synthetic state that fills every Gate 3 field the
// projection reads. Synthetic ids only.
func g3RichState() *fold.State {
	st := fold.NewState()
	st.Quorum = []string{"node-a", "node-b", "node-c"}
	st.QuorumHistory = []fold.QuorumHistoryEntry{
		{Pos: 1, Set: []string{"node-a", "node-b", "node-c"}},
	}
	st.QuorumChange = &fold.QuorumChangeRecord{
		Old:        []string{"node-a", "node-b", "node-c"},
		New:        []string{"node-a", "node-b"},
		ChangeHash: "change-entry-1",
		Acks:       map[string]string{"node-a": "ack-entry-1"},
	}
	st.Ranks = map[string]string{"owner-1": fold.RankOwner, "adult-1": fold.RankAdult}
	st.Annotations = []fold.AnnotationRecord{
		{Kind: "contest", Subject: "owner-1", Entry: "entry-a1", Reason: "competing claim"},
	}
	st.OwnerCards = []fold.OwnerCardRecord{
		{Kind: "tenure", Subject: "owner-1", Entry: "entry-a2"},
	}
	st.Grants = map[string]*fold.GrantRecord{
		"grant-1": {
			ID:         "grant-1",
			ActingFor:  "owner-1",
			Scope:      map[string]bool{"workspace-1": true},
			Parent:     "grant-0",
			Generation: 2,
			IssuedIn:   "entry-g1",
		},
	}
	st.GrantUsage = map[string]*fold.GrantUsageRecord{
		"grant-1": {Uses: map[string]uint64{"send": 3}, UpdatedIn: "entry-g2"},
	}
	st.SetB = &fold.SetBTables{
		Workspaces: map[string]map[string]string{"workspace-1": {"name": "household"}},
		Members:    map[string]map[string]string{"workspace-1:adult-1": {"rank": fold.RankAdult}},
		Roles:      map[string]map[string]string{"role-1": {"name": "member"}},
		Channels:   map[string]map[string]string{"channel-1": {"name": "general"}},
	}
	st.AgentHosts = map[string]*fold.AgentHostRecord{
		"agent-1": {Agent: "agent-1", Host: "node-a.example", SetIn: "entry-h1"},
	}
	st.PolicyParams = map[string]*fold.PolicyParamRecord{
		"admission_k": {Key: "admission_k", Value: "2", SetIn: "entry-p1"},
	}
	st.RollbackOrders = map[string]*fold.RollbackOrderRecord{
		"order-1": {ID: "order-1", Target: "agent-1", OrderedIn: "entry-r1"},
	}
	st.DeviceSettings = &fold.DeviceSettingsRecord{
		BackgroundMode: "foreground",
		QuitPolicy:     "ask",
		SetIn:          "entry-d1",
	}
	st.ContentKeys = map[string]*fold.ContentKeyRecord{
		"adult-1": {
			Published: 1,
			Pending:   2,
			Wraps:     map[string]json.RawMessage{"cred-1": json.RawMessage(g3WrapCipher)},
		},
	}
	st.GuardianLinks = map[string][]string{"minor-1": {"owner-1", "adult-1"}}
	st.MinorModes = map[string]*fold.MinorModeRecord{
		"minor-1": {Mode: "a", WindowMs: 3600000, SetIn: "entry-m1"},
	}
	st.ConversationOpens = map[string]*fold.ConversationOpenRecord{
		"conv-1": {Open: "open-hash-1", Commitment: "commitment-1"},
	}
	return st
}

// Synthetic wrap bytes (ciphertext stand-in) and a marker that must never
// appear in any projection cell.
const (
	g3WrapCipher  = "cipher-wrap-bytes-node-a"
	g3PlainMarker = "synthetic-plaintext-key-material"
)

func TestG3ProjectionG3_TablesCreatedEmpty(t *testing.T) {
	db := openG3DB(t)
	for _, table := range g3Tables {
		if n := g3Count(t, db, table); n != 0 {
			t.Errorf("projection: table %s holds %d rows after Open, want 0", table, n)
		}
	}
	if _, err := ProjectionHash(db); err != nil {
		t.Fatalf("projection: hash of an empty projection: %v", err)
	}
}

// TestG3ProjectionG3_TableOrderCoversSchema fails when a table exists in the
// schema but is missing from tableOrder: such a table is neither cleared by
// Apply nor covered by the projection hash, so a rebuild can keep stale rows.
func TestG3ProjectionG3_TableOrderCoversSchema(t *testing.T) {
	db := openG3DB(t)
	rows, err := db.Reader().Query("SELECT name FROM sqlite_master WHERE type = 'table'")
	if err != nil {
		t.Fatalf("projection: list tables: %v", err)
	}
	have := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			t.Fatalf("projection: scan table name: %v", err)
		}
		have[name] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		t.Fatalf("projection: list tables: %v", err)
	}
	inOrder := map[string]bool{}
	for _, name := range tableOrder {
		inOrder[name] = true
	}
	for name := range have {
		if name == "meta" {
			continue
		}
		if !inOrder[name] {
			t.Errorf("projection: table %s is in the schema but not in tableOrder", name)
		}
	}
	for _, name := range tableOrder {
		if !have[name] {
			t.Errorf("projection: tableOrder lists %s but the schema has no such table", name)
		}
	}
}

func TestG3ProjectionG3_GrantTablesEmptyUntilGrants(t *testing.T) {
	db := openG3DB(t)
	grantTables := []string{"grants", "grant_lineage", "grant_usage", "approval_history"}
	if err := db.Apply(fold.NewState(), 0); err != nil {
		t.Fatalf("projection: apply empty state: %v", err)
	}
	for _, table := range grantTables {
		if n := g3Count(t, db, table); n != 0 {
			t.Errorf("projection: %s holds %d rows before any grant, want 0", table, n)
		}
	}
	st := g3RichState()
	if err := db.Apply(st, st.Applied); err != nil {
		t.Fatalf("projection: apply rich state: %v", err)
	}
	if n := g3Count(t, db, "grants"); n != 1 {
		t.Errorf("projection: grants holds %d rows, want 1", n)
	}
	if n := g3Count(t, db, "grant_lineage"); n != 1 {
		t.Errorf("projection: grant_lineage holds %d rows, want 1", n)
	}
	if n := g3Count(t, db, "grant_usage"); n != 1 {
		t.Errorf("projection: grant_usage holds %d rows, want 1", n)
	}
	// approval_history stays empty until Gate 5: no Gate 3 kind fills it.
	if n := g3Count(t, db, "approval_history"); n != 0 {
		t.Errorf("projection: approval_history holds %d rows, want 0 until Gate 5", n)
	}
	// A state without grants clears the rows again: Apply is a full replace.
	if err := db.Apply(fold.NewState(), 0); err != nil {
		t.Fatalf("projection: apply empty state again: %v", err)
	}
	for _, table := range grantTables {
		if n := g3Count(t, db, table); n != 0 {
			t.Errorf("projection: %s holds %d rows after the grants are gone, want 0", table, n)
		}
	}
}

func TestG3ProjectionG3_RebuildEqual(t *testing.T) {
	db := openG3DB(t)
	st := g3RichState()
	if err := db.Apply(st, st.Applied); err != nil {
		t.Fatalf("projection: apply: %v", err)
	}
	stored, err := db.meta("projection_hash")
	if err != nil {
		t.Fatalf("projection: stored hash: %v", err)
	}
	live, err := ProjectionHash(db)
	if err != nil {
		t.Fatalf("projection: live hash: %v", err)
	}
	if stored != live {
		t.Fatalf("projection: stored hash %s differs from the live hash %s", stored, live)
	}
	again, err := db.rebuild(st)
	if err != nil {
		t.Fatalf("projection: rebuild: %v", err)
	}
	if again != stored {
		t.Errorf("projection: rebuild hash %s differs from the stored hash %s", again, stored)
	}
	// A second rebuild of the same state is a no-op on the hash.
	third, err := db.rebuild(st)
	if err != nil {
		t.Fatalf("projection: second rebuild: %v", err)
	}
	if third != stored {
		t.Errorf("projection: second rebuild hash %s differs from the stored hash %s", third, stored)
	}
}

// TestG3ProjectionG3_HashWithoutDatabase is the negative test for the hash
// function: a database that was never opened has no projection to hash.
func TestG3ProjectionG3_HashWithoutDatabase(t *testing.T) {
	if _, err := ProjectionHash(nil); err == nil {
		t.Error("projection: hashing a nil database succeeded, want refusal")
	}
}

func TestG3ProjectionG3_Gate2TablesUnchanged(t *testing.T) {
	db := openG3DB(t)
	st := fold.NewState()
	st.Principals["owner-1"] = &fold.Principal{
		ID: "owner-1", AccountType: fold.AccountHuman, Rank: fold.RankOwner,
		DisplayNameOpaque: "opaque-1", CreatedIn: "entry-1",
	}
	st.Credentials["cred-1"] = &fold.Credential{
		ID: "cred-1", Principal: "owner-1", PubCOSE: []byte{1, 2, 3},
		Alg: 1, Device: "device-1", Status: fold.CredActive,
	}
	st.Nodes["node-a"] = &fold.Node{Key: "node-a", Tier: fold.TierTrusted}
	if err := db.Apply(st, st.Applied); err != nil {
		t.Fatalf("projection: apply: %v", err)
	}
	for _, table := range gate2Tables {
		want := 0
		switch table {
		case "principals":
			want = 1
		case "credentials":
			want = 1
		case "nodes":
			want = 1
		}
		if n := g3Count(t, db, table); n != want {
			t.Errorf("projection: table %s holds %d rows, want %d", table, n, want)
		}
	}
	for _, table := range g3Tables {
		if n := g3Count(t, db, table); n != 0 {
			t.Errorf("projection: Gate 3 table %s holds %d rows for a Gate 2 state, want 0", table, n)
		}
	}
	// Applying the same state twice leaves every Gate 2 dump identical.
	before, _, err := dumpAll(db.Reader())
	if err != nil {
		t.Fatalf("projection: dump: %v", err)
	}
	if err := db.Apply(st, st.Applied); err != nil {
		t.Fatalf("projection: re-apply: %v", err)
	}
	after, _, err := dumpAll(db.Reader())
	if err != nil {
		t.Fatalf("projection: dump: %v", err)
	}
	for _, table := range gate2Tables {
		if before[table] != after[table] {
			t.Errorf("projection: table %s changed on a re-apply of the same state", table)
		}
	}
}

func TestG3ProjectionG3_NoSecretColumns(t *testing.T) {
	db := openG3DB(t)
	st := g3RichState()
	if err := db.Apply(st, st.Applied); err != nil {
		t.Fatalf("projection: apply: %v", err)
	}
	banned := []string{"secret", "private", "passphrase", "plaintext", "seed", "mnemonic", "token"}
	for _, table := range tableOrder {
		rows, err := db.Reader().Query("SELECT name FROM pragma_table_info('" + table + "')")
		if err != nil {
			t.Fatalf("projection: columns of %s: %v", table, err)
		}
		for rows.Next() {
			var col string
			if err := rows.Scan(&col); err != nil {
				rows.Close()
				t.Fatalf("projection: scan column: %v", err)
			}
			low := strings.ToLower(col)
			for _, bad := range banned {
				if strings.Contains(low, bad) {
					t.Errorf("projection: table %s has column %q", table, col)
				}
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			t.Fatalf("projection: columns of %s: %v", table, err)
		}
	}
	// The content key tables carry generations and ciphertext only.
	for _, table := range []string{"content_key_generations", "content_key_wraps"} {
		var n int
		if err := db.Reader().QueryRow(
			"SELECT count(*) FROM pragma_table_info('" + table + "') WHERE lower(name) = 'key'").Scan(&n); err != nil {
			t.Fatalf("projection: columns of %s: %v", table, err)
		}
		if n != 0 {
			t.Errorf("projection: table %s has a column named key", table)
		}
	}
	// Content scan: the wrap cell holds the ciphertext bytes and no cell holds
	// plaintext key material.
	var wrap string
	if err := db.Reader().QueryRow(
		"SELECT wrap FROM content_key_wraps WHERE principal = 'adult-1' AND credential = 'cred-1'").Scan(&wrap); err != nil {
		t.Fatalf("projection: read wrap: %v", err)
	}
	if wrap != g3WrapCipher {
		t.Errorf("projection: content_key_wraps holds %q, want the ciphertext bytes", wrap)
	}
	for _, table := range tableOrder {
		rows, err := db.Reader().Query("SELECT * FROM " + table)
		if err != nil {
			t.Fatalf("projection: read %s: %v", table, err)
		}
		cols, _ := rows.Columns()
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range ptrs {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				rows.Close()
				t.Fatalf("projection: scan %s: %v", table, err)
			}
			for _, v := range vals {
				var s string
				switch tv := v.(type) {
				case nil:
					continue
				case []byte:
					s = string(tv)
				case string:
					s = tv
				default:
					continue
				}
				if strings.Contains(s, g3PlainMarker) {
					t.Errorf("projection: table %s holds plaintext key material", table)
				}
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			t.Fatalf("projection: read %s: %v", table, err)
		}
	}
}

// TestG3ProjectionG3_ThreeNodeProjectionHash runs the three-node simulation:
// every node projects its own fold state into a fresh projection database and
// netsim.ThreeNode requires the three projection hashes of each seed to agree
// (it fails the test on any mismatch), so a rebuild from genesis on any node
// lands on the same projection. Seeds build different households, so hashes
// are compared within a seed, never across seeds.
func TestG3ProjectionG3_ThreeNodeProjectionHash(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	netsim.ThreeNode(t, func(n *netsim.Net) {
		n.SetProjection(func(st *fold.State) string {
			mu.Lock()
			defer mu.Unlock()
			db := openG3DB(t)
			if err := db.Apply(st, st.Applied); err != nil {
				t.Errorf("projection: apply node state: %v", err)
				return ""
			}
			h, err := ProjectionHash(db)
			if err != nil {
				t.Errorf("projection: node projection hash: %v", err)
				return ""
			}
			calls++
			return h
		})
	})
	mu.Lock()
	defer mu.Unlock()
	if calls == 0 {
		t.Fatal("projection: no node reported a projection hash")
	}
}

// TestG3ProjectionG3_NoClockOrSleep greps the package sources: no wall-clock
// read, no sleep and no timer may appear in a package that is driven only by
// checkpoint sequence numbers.
func TestG3ProjectionG3_NoClockOrSleep(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Skip("projection: cannot locate the package directory")
	}
	dir := filepath.Dir(thisFile)
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("projection: read package directory: %v", err)
	}
	banned := []string{
		"time.Now", "time.Sleep", "time.After", "time.Tick",
		"time.NewTimer", "time.NewTicker", "time.Since",
	}
	for _, f := range files {
		if f.IsDir() || !strings.HasSuffix(f.Name(), ".go") || strings.HasSuffix(f.Name(), "_test.go") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, f.Name()))
		if err != nil {
			t.Fatalf("projection: read %s: %v", f.Name(), err)
		}
		for _, bad := range banned {
			if strings.Contains(string(raw), bad) {
				t.Errorf("projection: %s uses %s", f.Name(), bad)
			}
		}
	}
}

// TestG3ProjectionG3_ReaderIsReadOnly is the negative test for the rule that
// only the applier writes: every write through Reader() is refused.
func TestG3ProjectionG3_ReaderIsReadOnly(t *testing.T) {
	db := openG3DB(t)
	if _, err := db.Reader().Exec("INSERT INTO ranks(principal, rank) VALUES ('owner-1', 'owner')"); err == nil {
		t.Error("projection: a write through Reader() succeeded, want refusal")
	}
	if n := g3Count(t, db, "ranks"); n != 0 {
		t.Errorf("projection: ranks holds %d rows after the refused write, want 0", n)
	}
}
