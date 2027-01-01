package store

// Migration 5 ("gate 2 prep: authority mode"): the switch and the guard that let one set of tables stop being
// written by the GUI and start being written only by the ledger.
//
// Set A is users, server_owner, webauthn_credentials, devices and invites. Set B is everything else (chat and
// workspace data) and has no guard until Gate 3. Sessions belong to no set and are never guarded.
//
//   - authority_mode holds one row per set, 'local' or 'ledger'. A set only ever moves local -> ledger: a trigger
//     refuses any update that takes a row out of 'ledger', and the rows cannot be deleted, inserted around the
//     ratchet or renamed. The A row itself changes only while apply_lock holds a row.
//   - apply_lock is held by exactly one transaction at a time (WithApplyLock inserts the row, runs the apply and
//     deletes the row before COMMIT). It has no trigger of its own.
//   - Every INSERT, UPDATE and DELETE on a set A table is refused unless set A is 'local' or apply_lock holds a row.
//     A missing authority_mode row counts as not local, so the guard fails closed. The guards rely on PRAGMA
//     recursive_triggers=1 (migration 4 turned it on for every connection) so that a REPLACE or an upsert, which
//     delete or update a row internally, meet the same triggers.
//   - devices did not exist: it is created here as the read-only mirror of the ledger's device table.
//
// Nothing in this migration reads the clock. This list is hashed into schema_migrations: never edit its text once
// shipped.
var migrateV5 = buildMigrateV5()

// setATables are the tables of authority set A.
var setATables = []string{"users", "server_owner", "webauthn_credentials", "devices", "invites"}

func buildMigrateV5() []string {
	out := []string{
		"CREATE TABLE authority_mode (\n" +
			"\t\tset_name TEXT PRIMARY KEY CHECK (set_name IN ('A','B')),\n" +
			"\t\tmode     TEXT NOT NULL CHECK (mode IN ('local','ledger'))\n" +
			"\t) WITHOUT ROWID",
		"INSERT INTO authority_mode(set_name, mode) VALUES ('A','local'),('B','local')",
		"CREATE TABLE apply_lock (id INTEGER PRIMARY KEY CHECK (id = 1))",
		"CREATE TABLE IF NOT EXISTS devices (\n" +
			"\t\tnode_id TEXT PRIMARY KEY,\n" +
			"\t\ttier    TEXT NOT NULL,\n" +
			"\t\tstatus  TEXT NOT NULL\n" +
			"\t)",
		// the ratchet and the fixed rows
		"CREATE TRIGGER trg_authority_mode_no_insert BEFORE INSERT ON authority_mode\n" +
			"\t\tBEGIN SELECT RAISE(ABORT, 'authority modes are fixed rows'); END",
		"CREATE TRIGGER trg_authority_mode_no_delete BEFORE DELETE ON authority_mode\n" +
			"\t\tBEGIN SELECT RAISE(ABORT, 'authority modes are fixed rows'); END",
		"CREATE TRIGGER trg_authority_mode_set_fixed BEFORE UPDATE OF set_name ON authority_mode WHEN NEW.set_name <> OLD.set_name\n" +
			"\t\tBEGIN SELECT RAISE(ABORT, 'authority modes are fixed rows'); END",
		"CREATE TRIGGER trg_authority_mode_ratchet BEFORE UPDATE ON authority_mode WHEN OLD.mode = 'ledger' AND NEW.mode <> 'ledger'\n" +
			"\t\tBEGIN SELECT RAISE(ABORT, 'authority mode never leaves ledger'); END",
		"CREATE TRIGGER trg_authority_mode_guard_a BEFORE UPDATE ON authority_mode\n" +
			"\t\tWHEN OLD.set_name = 'A' AND NOT EXISTS (SELECT 1 FROM apply_lock)\n" +
			"\t\tBEGIN SELECT RAISE(ABORT, 'authority set A mode changes only inside the apply lock'); END",
	}
	const when = "(SELECT mode FROM authority_mode WHERE set_name = 'A') IS NOT 'local' AND NOT EXISTS (SELECT 1 FROM apply_lock)"
	for _, tb := range setATables {
		for _, op := range []struct{ name, event string }{{"ins", "INSERT"}, {"upd", "UPDATE"}, {"del", "DELETE"}} {
			out = append(out, "CREATE TRIGGER trg_autha_"+tb+"_"+op.name+" BEFORE "+op.event+" ON "+tb+"\n"+
				"\t\tWHEN "+when+"\n"+
				"\t\tBEGIN SELECT RAISE(ABORT, 'authority set A is ledger-owned: write through the apply lock only'); END")
		}
	}
	return out
}
