package projection

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
)

// g717Verifier admits every entry so Rebuild can be exercised without a real
// authority.
type g717Verifier struct{}

func (g717Verifier) Authorize(*fold.State, entry.Entry) error { return nil }

func g717Open(t *testing.T) *DB {
	t.Helper()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return db
}

// g717AuthLog opens an authlog in a private directory created with owner-only
// permissions, because the log refuses a state directory that is group or
// world accessible.
func g717AuthLog(t *testing.T) *authlog.Log {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "authlog")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	lg, err := authlog.Open(dir)
	if err != nil {
		t.Fatalf("authlog.Open: %v", err)
	}
	t.Cleanup(func() {
		if err := lg.Close(); err != nil {
			t.Errorf("authlog.Close: %v", err)
		}
	})
	return lg
}

func g717State() *fold.State {
	st := fold.NewState()
	st.Principals["owner-1"] = &fold.Principal{
		AccountType:       "owner",
		Rank:              "owner",
		DisplayNameOpaque: "opaque-owner-1",
		CreatedBy:         "",
		CreatedIn:         "",
	}
	st.Principals["adult-1"] = &fold.Principal{
		AccountType:       "adult",
		Rank:              "adult",
		DisplayNameOpaque: "opaque-adult-1",
		CreatedBy:         "owner-1",
		CreatedIn:         "entry-owner-1",
	}
	st.Credentials["cred-owner-1"] = &fold.Credential{
		Principal: "owner-1",
		PubCOSE:   []byte{0x01, 0x02, 0x03},
		Device:    "node-a",
		Status:    "active",
	}
	st.Devices["dev-owner-1"] = &fold.Device{
		Node:         "node-a",
		Principal:    "owner-1",
		Tier:         "owner",
		Tag:          "device-a",
		Status:       "active",
		TailnetID:    "tailnet-a",
		RegisteredIn: "entry-dev-1",
	}
	st.Devices["dev-adult-1"] = &fold.Device{
		Node:         "node-q",
		Principal:    "adult-1",
		Tier:         "adult",
		Tag:          "",
		Status:       "active",
		TailnetID:    "tailnet-b",
		RegisteredIn: "entry-dev-2",
	}
	st.Devices["dev-pending"] = &fold.Device{
		Node:         "node-a",
		Principal:    "adult-1",
		Tier:         "adult",
		Tag:          "",
		Status:       "",
		TailnetID:    "tailnet-c",
		RegisteredIn: "",
	}
	st.Nodes["node-a"] = &fold.Node{Tier: "owner", Status: "active"}
	st.Nodes["node-q"] = &fold.Node{Tier: "adult", Status: fold.NodeQuarantined}
	st.Offers["offer-1"] = &fold.Offer{
		ID:          "offer-1",
		Account:     "owner-1",
		Status:      "open",
		OfferSeq:    3,
		ExpiresAtMs: 1700000000000,
	}
	st.SheetHistory["gen-1"] = &fold.SheetGeneration{
		Generation:   1,
		SignPub:      []byte{0x04},
		AgeRecipient: []byte{0x05},
		Status:       fold.SheetActive,
	}
	st.RecoveryKeys["1/entry-prev"] = []string{"rec-1", "rec-2"}
	st.DuplicatePairs["pair-1"] = &fold.DuplicatePair{
		RecordedIn: "entry-dup",
		SignerKind: "credential",
		SignerID:   "cred-owner-1",
		SignerSeq:  2,
		Anchored:   "entry-anchor-1",
	}
	st.CheckpointFaults["fault-1"] = &fold.CheckpointFault{
		RecordedIn: "entry-fault",
		Node:       "node-a",
		Reason:     "gap",
		Seq:        9,
	}
	return st
}

// g717DeviceStates covers the three device status branches of Apply: a device
// whose own status is not active, a device on a quarantined node and a device
// that is not registered yet. Each device has its own node and principal pair
// because the devices table is unique on (node_id, principal).
func g717DeviceStates() *fold.State {
	st := fold.NewState()
	st.Nodes["node-a"] = &fold.Node{Tier: "owner", Status: "active"}
	st.Nodes["node-q"] = &fold.Node{Tier: "adult", Status: fold.NodeQuarantined}
	st.Nodes["node-b"] = &fold.Node{Tier: "adult", Status: "active"}
	st.Devices["dev-revoked"] = &fold.Device{
		Node:         "node-a",
		Principal:    "adult-1",
		Tier:         "adult",
		Status:       "revoked",
		TailnetID:    "tailnet-r",
		RegisteredIn: "entry-revoked",
	}
	st.Devices["dev-quarantined"] = &fold.Device{
		Node:         "node-q",
		Principal:    "adult-1",
		Tier:         "adult",
		Status:       "active",
		TailnetID:    "tailnet-q",
		RegisteredIn: "entry-quarantined",
	}
	st.Devices["dev-pending"] = &fold.Device{
		Node:      "node-b",
		Principal: "adult-1",
		Tier:      "adult",
		TailnetID: "tailnet-p",
	}
	return st
}

func TestG3Projection_ApplyEmptyState(t *testing.T) {
	db := g717Open(t)
	if db.Reader() == nil {
		t.Fatal("Reader returned nil")
	}
	if err := db.Apply(fold.NewState(), 0); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	h1, err := ProjectionHash(db)
	if err != nil {
		t.Fatalf("ProjectionHash: %v", err)
	}
	if h1 == "" {
		t.Fatal("ProjectionHash returned an empty hash")
	}
	if err := db.Apply(fold.NewState(), 9); err != nil {
		t.Fatalf("second Apply: %v", err)
	}
	h2, err := ProjectionHash(db)
	if err != nil {
		t.Fatalf("ProjectionHash: %v", err)
	}
	if h1 != h2 {
		t.Fatalf("ProjectionHash changed for the same derived rows: %q then %q", h1, h2)
	}
}

func TestG3Projection_ApplySyntheticState(t *testing.T) {
	db := g717Open(t)
	if err := db.Apply(g717State(), 5); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	rd := db.Reader()

	var count int
	if err := rd.QueryRow("SELECT COUNT(*) FROM principals").Scan(&count); err != nil {
		t.Fatalf("count principals: %v", err)
	}
	if count != 2 {
		t.Fatalf("principals = %d, want 2", count)
	}
	var status string
	if err := rd.QueryRow("SELECT status FROM principals WHERE id = ?", "owner-1").Scan(&status); err != nil {
		t.Fatalf("principal status: %v", err)
	}
	if status != PrincipalActive {
		t.Fatalf("principal status = %q, want %q", status, PrincipalActive)
	}
	var creator string
	if err := rd.QueryRow("SELECT creator FROM principals WHERE id = ?", "adult-1").Scan(&creator); err != nil {
		t.Fatalf("principal creator: %v", err)
	}
	if creator != "owner-1" {
		t.Fatalf("principal creator = %q, want owner-1", creator)
	}

	var pub string
	if err := rd.QueryRow("SELECT pub FROM credentials WHERE id = ?", "cred-owner-1").Scan(&pub); err != nil {
		t.Fatalf("credential pub: %v", err)
	}
	if pub != "010203" {
		t.Fatalf("credential pub = %q, want 010203", pub)
	}

	if err := rd.QueryRow("SELECT COUNT(*) FROM devices").Scan(&count); err != nil {
		t.Fatalf("count devices: %v", err)
	}
	if count != 3 {
		t.Fatalf("devices = %d, want 3", count)
	}
	var devStatus string
	if err := rd.QueryRow("SELECT status FROM devices WHERE node_id = ? AND principal = ?", "node-q", "adult-1").Scan(&devStatus); err != nil {
		t.Fatalf("device status: %v", err)
	}
	if devStatus != fold.NodeQuarantined {
		t.Fatalf("device on a quarantined node status = %q, want %q", devStatus, fold.NodeQuarantined)
	}
	if err := rd.QueryRow("SELECT status FROM devices WHERE node_id = ? AND principal = ? AND tailnet_id = ?", "node-a", "adult-1", "tailnet-c").Scan(&devStatus); err != nil {
		t.Fatalf("pending device status: %v", err)
	}
	if devStatus != "pending" {
		t.Fatalf("unregistered device status = %q, want pending", devStatus)
	}

	if err := rd.QueryRow("SELECT COUNT(*) FROM nodes").Scan(&count); err != nil {
		t.Fatalf("count nodes: %v", err)
	}
	if count != 2 {
		t.Fatalf("nodes = %d, want 2", count)
	}

	var account string
	if err := rd.QueryRow("SELECT account FROM offers WHERE offer_id = ?", "offer-1").Scan(&account); err != nil {
		t.Fatalf("offer account: %v", err)
	}
	if account != "owner-1" {
		t.Fatalf("offer account = %q, want owner-1", account)
	}

	var gen int64
	var sheetStatus string
	if err := rd.QueryRow("SELECT generation, status FROM sheet_generations WHERE generation = ?", 1).Scan(&gen, &sheetStatus); err != nil {
		t.Fatalf("sheet generation: %v", err)
	}
	if gen != 1 || sheetStatus != fold.SheetActive {
		t.Fatalf("sheet generation = (%d, %q), want (1, %q)", gen, sheetStatus, fold.SheetActive)
	}

	if err := rd.QueryRow("SELECT COUNT(*) FROM recoveries").Scan(&count); err != nil {
		t.Fatalf("count recoveries: %v", err)
	}
	if count != 2 {
		t.Fatalf("recoveries = %d, want 2", count)
	}
	var recGen int64
	if err := rd.QueryRow("SELECT generation FROM recoveries WHERE hash = ?", "rec-1").Scan(&recGen); err != nil {
		t.Fatalf("recovery generation: %v", err)
	}
	if recGen != 1 {
		t.Fatalf("recovery generation = %d, want 1", recGen)
	}

	if err := rd.QueryRow("SELECT COUNT(*) FROM faults").Scan(&count); err != nil {
		t.Fatalf("count faults: %v", err)
	}
	if count != 2 {
		t.Fatalf("faults = %d, want 2", count)
	}
	var kind string
	if err := rd.QueryRow("SELECT kind FROM faults WHERE hash = ?", "entry-dup").Scan(&kind); err != nil {
		t.Fatalf("fault kind: %v", err)
	}
	if kind != "duplicate" {
		t.Fatalf("fault kind = %q, want duplicate", kind)
	}
	var faultKind string
	if err := rd.QueryRow("SELECT kind FROM faults WHERE hash = ?", "entry-fault").Scan(&faultKind); err != nil {
		t.Fatalf("checkpoint fault kind: %v", err)
	}
	if faultKind != "checkpoint" {
		t.Fatalf("checkpoint fault kind = %q, want checkpoint", faultKind)
	}
}

func TestG3Projection_ApplyDeviceStatusBranches(t *testing.T) {
	db := g717Open(t)
	if err := db.Apply(g717DeviceStates(), 3); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	rd := db.Reader()
	var status string
	if err := rd.QueryRow("SELECT status FROM devices WHERE tailnet_id = ?", "tailnet-r").Scan(&status); err != nil {
		t.Fatalf("revoked device status: %v", err)
	}
	if status != "revoked" {
		t.Fatalf("revoked device status = %q, want revoked", status)
	}
	if err := rd.QueryRow("SELECT status FROM devices WHERE tailnet_id = ?", "tailnet-q").Scan(&status); err != nil {
		t.Fatalf("quarantined node device status: %v", err)
	}
	if status != fold.NodeQuarantined {
		t.Fatalf("device on a quarantined node status = %q, want %q", status, fold.NodeQuarantined)
	}
	if err := rd.QueryRow("SELECT status FROM devices WHERE tailnet_id = ?", "tailnet-p").Scan(&status); err != nil {
		t.Fatalf("unregistered device status: %v", err)
	}
	if status != "pending" {
		t.Fatalf("unregistered device status = %q, want pending", status)
	}
}

func TestG3Projection_ApplySkipsNilRecords(t *testing.T) {
	db := g717Open(t)
	st := fold.NewState()
	st.Principals["nil-principal"] = nil
	st.Credentials["nil-credential"] = nil
	st.Devices["nil-device"] = nil
	st.Nodes["nil-node"] = nil
	st.Offers["nil-offer"] = nil
	st.SheetHistory["nil-sheet"] = nil
	st.DuplicatePairs["nil-pair"] = nil
	st.CheckpointFaults["nil-fault"] = nil
	if err := db.Apply(st, 1); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	var count int
	if err := db.Reader().QueryRow("SELECT COUNT(*) FROM principals").Scan(&count); err != nil {
		t.Fatalf("count principals: %v", err)
	}
	if count != 0 {
		t.Fatalf("principals = %d, want 0 for a state that holds only nil records", count)
	}
	if err := db.Reader().QueryRow("SELECT COUNT(*) FROM devices").Scan(&count); err != nil {
		t.Fatalf("count devices: %v", err)
	}
	if count != 0 {
		t.Fatalf("devices = %d, want 0 for a state that holds only nil records", count)
	}
}

func TestG3Projection_ApplyReplacesRows(t *testing.T) {
	db := g717Open(t)
	if err := db.Apply(g717State(), 1); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if err := db.Apply(fold.NewState(), 2); err != nil {
		t.Fatalf("second Apply: %v", err)
	}
	var count int
	if err := db.Reader().QueryRow("SELECT COUNT(*) FROM principals").Scan(&count); err != nil {
		t.Fatalf("count principals: %v", err)
	}
	if count != 0 {
		t.Fatalf("principals = %d after replacing with an empty state, want 0", count)
	}
}

func TestG3Projection_ProjectionHashFollowsRows(t *testing.T) {
	db := g717Open(t)
	if err := db.Apply(g717State(), 4); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	full, err := ProjectionHash(db)
	if err != nil {
		t.Fatalf("ProjectionHash: %v", err)
	}
	if err := db.Apply(fold.NewState(), 5); err != nil {
		t.Fatalf("second Apply: %v", err)
	}
	empty, err := ProjectionHash(db)
	if err != nil {
		t.Fatalf("ProjectionHash: %v", err)
	}
	if full == "" || empty == "" {
		t.Fatalf("ProjectionHash returned an empty hash: %q and %q", full, empty)
	}
	if full == empty {
		t.Fatal("ProjectionHash did not change when every derived row was replaced")
	}
}

func TestG3Projection_ApplyRefusesBadRecoveryKey(t *testing.T) {
	db := g717Open(t)
	st := fold.NewState()
	st.RecoveryKeys["not-a-generation"] = []string{"rec-1"}
	err := db.Apply(st, 0)
	if err == nil {
		t.Fatal("Apply accepted a non-numeric recovery key generation")
	}
	if !strings.Contains(err.Error(), "projection: recovery key") {
		t.Fatalf("Apply error = %v, want it to name the recovery key", err)
	}
}

func TestG3Projection_OpenRefusesANonDirectory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(path, []byte("not a database directory"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := Open(path); err == nil {
		t.Fatal("Open accepted a regular file as a projection directory")
	}
}

func TestG3Projection_RebuildEmptyLog(t *testing.T) {
	lg := g717AuthLog(t)
	db := g717Open(t)
	if _, err := db.Rebuild(lg, g717Verifier{}); !errors.Is(err, ErrNoEntries) {
		t.Fatalf("Rebuild on an empty log = %v, want ErrNoEntries", err)
	}
}

func TestG3Projection_SetAuthorityModeIsRepeatable(t *testing.T) {
	db := g717Open(t)
	first := db.SetAuthorityMode("household", "multi")
	second := db.SetAuthorityMode("household", "multi")
	if (first == nil) != (second == nil) {
		t.Fatalf("SetAuthorityMode is not repeatable: %v then %v", first, second)
	}
}

func TestG3Projection_NoticeIDIsStable(t *testing.T) {
	a := NoticeID("entry-a", "notice.kind")
	b := NoticeID("entry-a", "notice.kind")
	c := NoticeID("entry-a", "notice.other")
	if a == "" || a != b {
		t.Fatalf("NoticeID not stable: %q vs %q", a, b)
	}
	if a == c {
		t.Fatal("NoticeID ignores the kind")
	}
	d := NoticeID("entry-b", "notice.kind")
	if d == "" || d == a {
		t.Fatalf("NoticeID ignores the entry hash: %q vs %q", a, d)
	}
	e := NoticeID("", "")
	if e == "" {
		t.Fatal("NoticeID returned an empty id for empty inputs")
	}
	if e == a || e == d {
		t.Fatal("NoticeID collided with a non-empty id")
	}
}

func TestG3Projection_RouteEmptyState(t *testing.T) {
	rows, cards := Route(fold.NewState(), nil)
	if len(rows) != 0 || len(cards) != 0 {
		t.Fatalf("Route on an empty state returned %d rows and %d cards, want none", len(rows), len(cards))
	}
}

func TestG3Projection_RouteIsDeterministic(t *testing.T) {
	st := g717State()
	rows1, cards1 := Route(st, []fold.Event{{}})
	rows2, cards2 := Route(st, []fold.Event{{}})
	if len(rows1) != len(rows2) || len(cards1) != len(cards2) {
		t.Fatalf("Route is not deterministic: (%d, %d) then (%d, %d)", len(rows1), len(cards1), len(rows2), len(cards2))
	}
}

func TestG3Projection_RecipientsForEmptyState(t *testing.T) {
	if got := RecipientsFor(fold.NewState(), "owner-1", "cred-owner-1"); len(got) != 0 {
		t.Fatalf("RecipientsFor returned %d recipients, want none", len(got))
	}
}

func TestG3Projection_RecipientsForSyntheticState(t *testing.T) {
	got := RecipientsFor(g717State(), "owner-1", "cred-owner-1")
	seen := map[string]bool{}
	for _, r := range got {
		k := r.Key()
		if seen[k] {
			t.Fatalf("RecipientsFor listed the recipient %q more than once", k)
		}
		seen[k] = true
	}
}

func TestG3Projection_StoreNoticesEmpty(t *testing.T) {
	db := g717Open(t)
	if err := StoreNotices(db, nil, nil); err != nil {
		t.Fatalf("StoreNotices: %v", err)
	}
	banners, err := Banners(db, "owner-1")
	if err != nil {
		t.Fatalf("Banners: %v", err)
	}
	if len(banners) != 0 {
		t.Fatalf("Banners returned %d rows, want none", len(banners))
	}
	cards, err := OwnerCardRows(db)
	if err != nil {
		t.Fatalf("OwnerCardRows: %v", err)
	}
	if len(cards) != 0 {
		t.Fatalf("OwnerCardRows returned %d rows, want none", len(cards))
	}
}

func TestG3Projection_BannersForUnknownPrincipal(t *testing.T) {
	db := g717Open(t)
	banners, err := Banners(db, "nobody-1")
	if err != nil {
		t.Fatalf("Banners: %v", err)
	}
	if len(banners) != 0 {
		t.Fatalf("Banners returned %d rows for a principal with no notices, want none", len(banners))
	}
}
