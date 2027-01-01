package store

import (
	"path/filepath"
	"testing"
	"time"
)

// TestChatToolsStateSurvivesReopenAndOlderFolders: a data folder written
// before the chat tool tables existed opens unchanged, and the safety
// counters and pause survive closing and reopening.
func TestChatToolsStateSurvivesReopenAndOlderFolders(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	st, err := OpenSQLite(path, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	// Older folder: nothing has created the chat tool tables yet.
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = OpenSQLite(path, time.Now)
	if err != nil {
		t.Fatalf("older data folder did not open: %v", err)
	}
	now := time.Now().UnixMilli()
	if err := st.Update(func(db *DB) error {
		db.EnsureChatToolsTables()
		db.ChatToolMinorDailyAdd("kid", "2026-12-29")
		db.ChatToolMinorDailyAdd("kid", "2026-12-29")
		db.ChatToolMinorPendingAdd("p1", "kid", now)
		db.ChatToolTaintedBlockAdd("bot", now)
		db.ChatToolSetPaused("bot", true, now)
		db.ChatToolJournalStart("t1", "c1", "write_file", "d", now)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	st.Close()
	st, err = OpenSQLite(path, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	_ = st.View(func(db *DB) error {
		if n := db.ChatToolMinorDaily("kid", "2026-12-29"); n != 2 {
			t.Errorf("daily count = %d, want 2", n)
		}
		if n := db.ChatToolMinorPendingCount("kid"); n != 1 {
			t.Errorf("pending = %d, want 1", n)
		}
		if n := db.ChatToolTaintedBlocksSince("bot", now-1000); n != 1 {
			t.Errorf("hourly blocks = %d, want 1", n)
		}
		if !db.ChatToolPaused("bot") {
			t.Error("pause lost after reopen")
		}
		if u := db.ChatToolJournalUnfinished(); len(u) != 1 {
			t.Errorf("unfinished journal = %d, want 1", len(u))
		}
		return nil
	})
}
