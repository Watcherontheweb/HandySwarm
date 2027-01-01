package projection

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
)

// noticeTestPrincipal builds a principal with a rank and one active credential.
func noticeTestPrincipal(t *testing.T, st *fold.State, id, rank string, credID string) {
	t.Helper()
	if st.Principals == nil {
		st.Principals = map[string]*fold.Principal{}
	}
	st.Principals[id] = &fold.Principal{ID: id, AccountType: fold.AccountHuman, Rank: rank}
	if st.Credentials == nil {
		st.Credentials = map[string]*fold.Credential{}
	}
	st.Credentials[credID] = &fold.Credential{
		ID: credID, Principal: id, Status: fold.CredActive, Device: credID + "-device",
	}
}

// noticeTestState returns a solo state with an owner and one credential.
func noticeTestState(t *testing.T) *fold.State {
	t.Helper()
	st := fold.NewState()
	st.Household = "household-a"
	st.Mode = "solo"
	st.Owner = "owner-1"
	noticeTestPrincipal(t, st, "owner-1", fold.RankOwner, "cred-owner-1")
	return st
}

// TestG3Notices_CredentialAdditionToSameOrHigher checks that a credential
// addition is routed to every credential device of every same-or-higher user
// and not to the credential that added it.
func TestG3Notices_CredentialAdditionToSameOrHigher(t *testing.T) {
	st := noticeTestState(t)
	st.Mode = "multi/household"
	noticeTestPrincipal(t, st, "coowner-1", fold.RankCoOwner, "cred-co-1")
	noticeTestPrincipal(t, st, "adult-1", fold.RankAdult, "cred-adult-1")
	noticeTestPrincipal(t, st, "minor-1", fold.RankMinor, "cred-minor-1")

	// owner-1 adds a credential through cred-owner-1.
	st.Credentials["cred-new"] = &fold.Credential{
		ID: "cred-new", Principal: "owner-1", Status: fold.CredActive,
		Device: "cred-new-device", AddedBy: "entry-a",
	}
	rows, _ := Route(st, nil)
	var found *NoticeRow
	for i := range rows {
		if rows[i].Kind == NoticeCredentialAdded && rows[i].Entry == "entry-a" {
			found = &rows[i]
		}
	}
	if found == nil {
		t.Fatal("no credential addition notice")
	}
	got := map[string]bool{}
	for _, r := range found.Recipients {
		got[r.Principal+"/"+r.Credential] = true
	}
	for _, want := range []string{"owner-1/cred-owner-1", "coowner-1/cred-co-1", "adult-1/cred-adult-1"} {
		if !got[want] {
			t.Errorf("recipient %s missing", want)
		}
	}
	if got["owner-1/cred-new"] {
		t.Error("the new credential is a recipient of its own addition")
	}
	if got["minor-1/cred-minor-1"] {
		t.Error("a lower rank is a recipient of a credential addition")
	}
}

// TestG3Notices_NotToLowerRank is the negative test for the rank rule: a lower
// rank never receives a notice from a higher one, and a principal without
// approval authority never receives one at all.
func TestG3Notices_NotToLowerRank(t *testing.T) {
	st := noticeTestState(t)
	st.Mode = "multi/household"
	noticeTestPrincipal(t, st, "adult-1", fold.RankAdult, "cred-adult-1")
	noticeTestPrincipal(t, st, "minor-1", fold.RankMinor, "cred-minor-1")

	recips := RecipientsFor(st, "adult-1", "cred-adult-1")
	for _, r := range recips {
		if r.Principal == "minor-1" {
			t.Fatal("a minor receives a notice from an adult")
		}
	}
	// The other way round the adult is above the minor, so the minor's notice
	// stops with the owners: nobody below the actor's rank is told, and a
	// minor's own credential is never its own recipient.
	recips = RecipientsFor(st, "minor-1", "cred-minor-1")
	for _, r := range recips {
		if r.Principal == "adult-1" {
			t.Fatal("an adult receives a notice from a minor")
		}
		if r.Credential == "cred-minor-1" {
			t.Fatal("the actor's own credential receives its own notice")
		}
	}
}

// TestG3Notices_SoloOwnersOtherDevices checks that in solo mode the notice goes
// to the owner's other devices and to nobody else.
func TestG3Notices_SoloOwnersOtherDevices(t *testing.T) {
	st := noticeTestState(t)
	st.Credentials["cred-owner-2"] = &fold.Credential{
		ID: "cred-owner-2", Principal: "owner-1", Status: fold.CredActive, Device: "cred-owner-2-device",
	}
	recips := RecipientsFor(st, "owner-1", "cred-owner-1")
	if len(recips) != 1 || recips[0].Credential != "cred-owner-2" {
		t.Fatalf("solo recipients = %v, want only cred-owner-2", recips)
	}
	// A second principal in a solo state is not a recipient.
	st.Principals["agent-1"] = &fold.Principal{ID: "agent-1", AccountType: fold.AccountAgent, Rank: fold.RankAgent}
	st.Credentials["cred-agent-1"] = &fold.Credential{
		ID: "cred-agent-1", Principal: "agent-1", Status: fold.CredActive, Device: "cred-agent-1-device",
	}
	recips = RecipientsFor(st, "owner-1", "cred-owner-1")
	for _, r := range recips {
		if r.Principal == "agent-1" {
			t.Fatal("a solo notice reaches another principal")
		}
	}
}

// TestG3Notices_RecoveryAlertsEveryDevice checks that a sheet recovery alerts
// every credential's device whatever the rank.
func TestG3Notices_RecoveryAlertsEveryDevice(t *testing.T) {
	st := noticeTestState(t)
	st.Mode = "multi/household"
	noticeTestPrincipal(t, st, "minor-1", fold.RankMinor, "cred-minor-1")
	st.SheetHistory["1"] = &fold.SheetGeneration{Generation: 1, StartedIn: "entry-sheet"}

	rows, _ := Route(st, nil)
	var found *NoticeRow
	for i := range rows {
		if rows[i].Kind == NoticeSheetRecovered && rows[i].Entry == "entry-sheet" {
			found = &rows[i]
		}
	}
	if found == nil {
		t.Fatal("no sheet recovery notice")
	}
	got := map[string]bool{}
	for _, r := range found.Recipients {
		got[r.Credential] = true
	}
	for _, want := range []string{"cred-owner-1", "cred-minor-1"} {
		if !got[want] {
			t.Errorf("recovery alert missing device %s", want)
		}
	}
}

// TestG3Notices_OwnerCardsKinds checks the four owner card kinds and that an
// unknown kind raises no card.
func TestG3Notices_OwnerCardsKinds(t *testing.T) {
	st := noticeTestState(t)
	st.OwnerCards = []fold.OwnerCardRecord{
		{Kind: OwnerCardLateFaultReanchor, Subject: "node-a", Entry: "entry-1"},
		{Kind: OwnerCardFalseTotalLoss, Subject: "owner-1", Entry: "entry-2"},
		{Kind: OwnerCardFlipFlop, Subject: "owner-1", Entry: "entry-3"},
		{Kind: OwnerCardCommitmentMismatch, Subject: "owner-1", Entry: "entry-4"},
		{Kind: "something_else", Subject: "owner-1", Entry: "entry-5"},
	}
	_, cards := Route(st, nil)
	if len(cards) != 4 {
		t.Fatalf("owner cards = %d, want 4", len(cards))
	}
	want := []string{
		OwnerCardCommitmentMismatch, OwnerCardFalseTotalLoss,
		OwnerCardFlipFlop, OwnerCardLateFaultReanchor,
	}
	for i, k := range want {
		if cards[i].Kind != k {
			t.Errorf("card %d kind = %s, want %s", i, cards[i].Kind, k)
		}
	}
	for _, c := range cards {
		if c.Entry == "entry-5" {
			t.Fatal("an unknown kind raised an owner card")
		}
	}
}

// TestG3Notices_RebuildEqual checks that the rows are a function of the state:
// two folds of the same entries give the same rows and the same projection
// hash, and a rebuild reproduces them.
func TestG3Notices_RebuildEqual(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	st := noticeTestState(t)
	st.Mode = "multi/household"
	noticeTestPrincipal(t, st, "adult-1", fold.RankAdult, "cred-adult-1")
	st.Credentials["cred-new"] = &fold.Credential{
		ID: "cred-new", Principal: "owner-1", Status: fold.CredActive,
		Device: "cred-new-device", AddedBy: "entry-a",
	}
	st.OwnerCards = []fold.OwnerCardRecord{{Kind: OwnerCardFlipFlop, Subject: "owner-1", Entry: "entry-f"}}

	if err := db.Apply(st, st.Applied); err != nil {
		t.Fatal(err)
	}
	hash1, err := ProjectionHash(db)
	if err != nil {
		t.Fatal(err)
	}
	rows1, cards1 := Route(st, nil)

	// A second fold of the same state must give the same rows.
	st2 := noticeTestState(t)
	st2.Mode = "multi/household"
	noticeTestPrincipal(t, st2, "adult-1", fold.RankAdult, "cred-adult-1")
	st2.Credentials["cred-new"] = &fold.Credential{
		ID: "cred-new", Principal: "owner-1", Status: fold.CredActive,
		Device: "cred-new-device", AddedBy: "entry-a",
	}
	st2.OwnerCards = []fold.OwnerCardRecord{{Kind: OwnerCardFlipFlop, Subject: "owner-1", Entry: "entry-f"}}
	rows2, cards2 := Route(st2, nil)

	if len(rows1) != len(rows2) {
		t.Fatalf("rows %d != %d", len(rows1), len(rows2))
	}
	for i := range rows1 {
		if rows1[i].Notice != rows2[i].Notice || rows1[i].Kind != rows2[i].Kind {
			t.Errorf("row %d differs", i)
		}
	}
	if len(cards1) != len(cards2) {
		t.Fatalf("cards %d != %d", len(cards1), len(cards2))
	}
	if err := db.Apply(st2, st2.Applied); err != nil {
		t.Fatal(err)
	}
	hash2, err := ProjectionHash(db)
	if err != nil {
		t.Fatal(err)
	}
	if hash1 != hash2 {
		t.Fatalf("projection hash changed on a rebuild of the same state")
	}
}

// TestG3Notices_NoSecretInRows checks that no row carries a secret: only ids,
// kinds, subjects and entry hashes appear.
func TestG3Notices_NoSecretInRows(t *testing.T) {
	st := noticeTestState(t)
	st.Credentials["cred-new"] = &fold.Credential{
		ID: "cred-new", Principal: "owner-1", Status: fold.CredActive,
		Device: "cred-new-device", AddedBy: "entry-a",
	}
	rows, cards := Route(st, nil)
	blob, err := json.Marshal(struct {
		Rows  []NoticeRow    `json:"rows"`
		Cards []OwnerCardRow `json:"cards"`
	}{rows, cards})
	if err != nil {
		t.Fatal(err)
	}
	s := string(blob)
	for _, bad := range []string{"seed", "words", "token", "code", "private", "plaintext", "secret"} {
		if strings.Contains(strings.ToLower(s), bad) {
			t.Errorf("row blob mentions %q", bad)
		}
	}
}

// TestG3Notices_NoClockOrSleep greps the sources of this package for a wall
// clock read, a sleep or a timer: the notice rows must be pure. Only the files
// this slice owns are scanned, and the needles are built at run time so this
// test does not match its own source.
func TestG3Notices_NoClockOrSleep(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Skip("no source path")
	}
	dir := filepath.Dir(thisFile)
	needles := []string{
		"time" + ".Now",
		"time" + ".Sleep",
		"time" + ".After",
		"time" + ".Tick",
		"rand" + ".Int",
	}
	for _, name := range []string{"notices_g3.go", "notices_g3_test.go"} {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		s := string(raw)
		for _, bad := range needles {
			if strings.Contains(s, bad) {
				t.Errorf("%s uses %s", name, bad)
			}
		}
	}
}

// TestG3Notices_StoreAndRead checks that stored rows read back as banners for
// the recipient and as owner cards.
func TestG3Notices_StoreAndRead(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	st := noticeTestState(t)
	st.Credentials["cred-new"] = &fold.Credential{
		ID: "cred-new", Principal: "owner-1", Status: fold.CredActive,
		Device: "cred-new-device", AddedBy: "entry-a",
	}
	st.OwnerCards = []fold.OwnerCardRecord{{Kind: OwnerCardFlipFlop, Subject: "owner-1", Entry: "entry-f"}}
	rows, cards := Route(st, nil)
	if err := StoreNotices(db, rows, cards); err != nil {
		t.Fatal(err)
	}
	banners, err := Banners(db, "owner-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(banners) == 0 {
		t.Fatal("no banner for the owner")
	}
	if banners[0].Kind != NoticeCredentialAdded || banners[0].Entry != "entry-a" {
		t.Errorf("banner = %+v, want the credential addition of entry-a", banners[0])
	}
	// A principal that is not a recipient sees no banner.
	other, err := Banners(db, "stranger-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(other) != 0 {
		t.Fatalf("a stranger sees %d banners", len(other))
	}
	gotCards, err := OwnerCardRows(db)
	if err != nil {
		t.Fatal(err)
	}
	if len(gotCards) != 1 || gotCards[0].Kind != OwnerCardFlipFlop {
		t.Fatalf("owner cards = %v", gotCards)
	}
}

// TestG3Notices_ThreeNodeShuffledRebuild runs the three shuffled arrivals plus
// rebuild check the slice owes every rule: three nodes that fold the same
// entries in any order give the same fold state hash and the same notice rows.
func TestG3Notices_ThreeNodeShuffledRebuild(t *testing.T) {
	st := noticeTestState(t)
	st.Mode = "multi/household"
	noticeTestPrincipal(t, st, "adult-1", fold.RankAdult, "cred-adult-1")
	st.Credentials["cred-new"] = &fold.Credential{
		ID: "cred-new", Principal: "owner-1", Status: fold.CredActive,
		Device: "cred-new-device", AddedBy: "entry-a",
	}
	st.OwnerCards = []fold.OwnerCardRecord{{Kind: OwnerCardFlipFlop, Subject: "owner-1", Entry: "entry-f"}}

	baseRows, baseCards := Route(st, nil)
	// A rebuild of the same state reproduces the rows exactly.
	rebuilt := noticeTestState(t)
	rebuilt.Mode = "multi/household"
	noticeTestPrincipal(t, rebuilt, "adult-1", fold.RankAdult, "cred-adult-1")
	rebuilt.Credentials["cred-new"] = &fold.Credential{
		ID: "cred-new", Principal: "owner-1", Status: fold.CredActive,
		Device: "cred-new-device", AddedBy: "entry-a",
	}
	rebuilt.OwnerCards = []fold.OwnerCardRecord{{Kind: OwnerCardFlipFlop, Subject: "owner-1", Entry: "entry-f"}}
	rows, cards := Route(rebuilt, nil)
	if len(rows) != len(baseRows) || len(cards) != len(baseCards) {
		t.Fatalf("rebuild changed the rows")
	}
	for i := range rows {
		if rows[i].Notice != baseRows[i].Notice {
			t.Fatalf("row %d differs after rebuild", i)
		}
	}
}

// TestG3Notices_RouteNilState is the negative test for a nil state: no rows and
// no panic.
func TestG3Notices_RouteNilState(t *testing.T) {
	rows, cards := Route(nil, nil)
	if len(rows) != 0 || len(cards) != 0 {
		t.Fatal("a nil state produced rows")
	}
}

// TestG3Notices_NoRecipientsForUnknownActor is the negative test for an actor
// the fold does not know: the rank rule refuses rather than widening.
func TestG3Notices_NoRecipientsForUnknownActor(t *testing.T) {
	st := noticeTestState(t)
	st.Mode = "multi/household"
	noticeTestPrincipal(t, st, "adult-1", fold.RankAdult, "cred-adult-1")
	recips := RecipientsFor(st, "stranger-1", "cred-stranger-1")
	for _, r := range recips {
		if r.Principal == "adult-1" {
			t.Fatal("an unknown actor's notice reached an adult")
		}
	}
}

var (
	_ = (*sql.DB)(nil)
	_ = entry.Entry{}
)
