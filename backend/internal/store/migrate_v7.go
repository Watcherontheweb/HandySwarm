package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

// Migration 7 (G3-53): the GUI half of the set B move.
//
// Set B (the chat and workspace tables) lives with the principals in the node's projection database from here on.
// This migration is the one-way ratchet that makes that true in the GUI database:
//
//   - the messages table becomes the read-only local archive first, while the tables it reads display names from are
//     still there: it is rebuilt without foreign keys, the display names it needs are captured as plain columns
//     (author_name, channel_name, workspace_id, workspace_name), every row is kept unchanged (a dangling reference
//     stays and the reader reports it as missing), and BEFORE INSERT, UPDATE and DELETE triggers refuse every write.
//     Nothing migrates a message into a conversation log and no conversation log is created here: new messages exist
//     only in encrypted conversation logs.
//   - the set B tables of G3-17 are dropped (messages and jobs are not among them), and with them the users,
//     server_owner and devices mirror, because set B no longer holds foreign keys into them and nothing else reads
//     them;
//   - every table that stays is rebuilt without a foreign key into any dropped table (sessions, jobs, layout,
//     audit_journal_refs, host_secrets and any other table the scan finds), with its row count and digest verified
//     across the rebuild. Triggers whose text names a dropped table are not recreated: they cannot run any more.
//
// The migration runs only through ImportSetBDone, inside the apply lock, after the node has confirmed the set B
// import at a fold position; a database that has not been imported stays at the version it had. It never reads the
// clock. The statement list below is the devices column of G2-54c, kept verbatim because its text is already hashed
// into shipped ledgers; the set B half is imperative (it has to scan the schema, rebuild and verify) and lives in
// ApplyMigrationV7, whose statement list is MigrateV7Statements.
var migrateV7 = []string{
	`ALTER TABLE devices ADD COLUMN tailnet_id TEXT NOT NULL DEFAULT ''`,
	`CREATE INDEX idx_devices_tailnet_id ON devices(tailnet_id) WHERE tailnet_id <> ''`,
}

const (
	// MigrateV7Version is the schema version the set B import records. An older binary refuses a database at or
	// above it through the existing "database newer than the binary" check.
	MigrateV7Version = setBMarkerVersion
	// MigrateV7Name is the name recorded in schema_migrations.
	MigrateV7Name = "set B import: drop the mirror, rebuild sessions, messages become a read-only archive"
)

// setBImportTables are the set B tables the node imports (G3-17), in the fixed order the digest uses. messages and
// jobs are set B rows the node does not take: messages become the local read-only archive and jobs stay local.
var setBImportTables = []string{
	"agent_profiles", "workspaces", "roles", "role_permissions", "members", "member_roles",
	"channels", "channel_recipients", "channel_agents", "approvals", "audit_log", "layout",
}

// setBDropTables are the set B tables migration 7 removes from the GUI database: every imported set B table except
// layout, which stays as a local table with no foreign key of its own.
var setBDropTables = []string{
	"agent_profiles", "workspaces", "roles", "role_permissions", "members", "member_roles",
	"channels", "channel_recipients", "channel_agents", "approvals", "audit_log",
}

// setBMirrorTables are the users mirror tables migration 7 drops: the node owns the principals and set B now lives
// with them, so the GUI keeps no copy.
var setBMirrorTables = []string{"users", "server_owner", "devices"}

// setBKeepTables are the set B tables that stay in the GUI database.
var setBKeepTables = []string{"messages", "jobs", "layout"}

// setBArchiveTable is the table that becomes the read-only local archive of pre-Gate-3 messages.
const setBArchiveTable = "messages"

// setBArchiveExtraColumns are the plain columns the archive captures so it stays readable after the set B tables and
// the mirror are gone. workspace_id is captured too: the archive has to be able to say which workspace a row came
// from and report that reference as missing when it no longer resolves.
var setBArchiveExtraColumns = []string{"author_name", "channel_name", "workspace_id", "workspace_name"}

var (
	// ErrSetBAlreadyLedger: set B is already on the ledger; the import is a one-way ratchet and runs once.
	ErrSetBAlreadyLedger = fmt.Errorf("store: set B is already on the ledger: %w", ErrSetAAlreadyLedger)
	// ErrSetBDigestMismatch: the snapshot digest does not match a fresh export of the current rows; nothing changed.
	ErrSetBDigestMismatch = fmt.Errorf("store: set B snapshot digest does not match the current rows: %w", ErrSetAAlreadyLedger)
	// ErrSetBInvalidDigest: the digest is not 64 lowercase hex characters.
	ErrSetBInvalidDigest = fmt.Errorf("store: set B digest must be 64 lowercase hex characters: %w", ErrSetAInvalidDigest)
	// ErrSetBNotImported: migration 7 was asked for on a database whose set B is still local.
	ErrSetBNotImported = fmt.Errorf("store: set B is not imported: %w", ErrSetAAlreadyLedger)
	// ErrSetBRebuildMismatch: a rebuilt table does not hold the rows and digest it had; the transaction rolls back.
	ErrSetBRebuildMismatch = fmt.Errorf("store: set B rebuild changed a table: %w", ErrSetAAlreadyLedger)
	// ErrArchiveReadOnly: a write to the read-only message archive was refused.
	ErrArchiveReadOnly = fmt.Errorf("store: the message archive is read-only: %w", ErrAuthorityGuard)
)

// SetBImportList is the fixed list of set B tables the node imports (exported for the host command and tests).
func SetBImportList() []string { return append([]string{}, setBImportTables...) }

// SetBDropList is the fixed list of set B tables migration 7 drops (exported for tests).
func SetBDropList() []string { return append([]string{}, setBDropTables...) }

// SetBMirrorList is the fixed list of mirror tables migration 7 drops (exported for tests).
func SetBMirrorList() []string { return append([]string{}, setBMirrorTables...) }

// SetBKeepList is the fixed list of set B tables that stay (exported for tests).
func SetBKeepList() []string { return append([]string{}, setBKeepTables...) }

// SetBArchiveColumns is the fixed list of plain columns the archive captures at migration time (exported for tests).
func SetBArchiveColumns() []string { return append([]string{}, setBArchiveExtraColumns...) }

// MigrateV7Statements is the statement list of the set B half of migration 7. It is empty on purpose: the half is
// imperative (it scans the schema, rebuilds and verifies), and ApplyMigrationV7 runs it. The list exists so the
// migration has a hash like every other one.
func MigrateV7Statements() []string { return nil }

// MigrateV7SHA is the recorded hash of the set B half of migration 7.
func MigrateV7SHA() string { return migrationSHA(MigrateV7Name, MigrateV7Statements()) }

// migrationSHA hashes a migration the same way the registry does: the name and every statement, length prefixed.
func migrationSHA(name string, statements []string) string {
	h := sha256.New()
	fmt.Fprintf(h, "name:%d:%s\n", len(name), name)
	for _, s := range statements {
		fmt.Fprintf(h, "stmt:%d:%s\n", len(s), s)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ApplyMigrationV7 runs the set B half of migration 7 in tx. It refuses unless set B is already on the ledger, so a
// database that has not been imported is never touched. The archive is rebuilt first (it reads display names from
// tables that are about to be dropped), then the set B tables and the mirror go, then every table that stays is
// rebuilt without a foreign key into a dropped one, each verified by row count and digest. PRAGMA foreign_key_check
// must be empty at the end.
func ApplyMigrationV7(ctx context.Context, tx *sql.Tx) error {
	mode, err := authorityModeOf(tx, AuthoritySetB)
	if err != nil {
		return err
	}
	if mode != AuthorityLedger {
		return fmt.Errorf("%w: authority mode of set B is %q", ErrSetBNotImported, mode)
	}
	m := &v7Migration{tx: tx}
	if err := m.archiveMessages(); err != nil {
		return err
	}
	if err := m.dropSetB(); err != nil {
		return err
	}
	if err := m.rebuildRemaining(); err != nil {
		return err
	}
	if err := m.verifyNoDanglingFK(); err != nil {
		return err
	}
	return nil
}

// v7Migration carries the transaction the set B half runs in.
type v7Migration struct{ tx *sql.Tx }

func (m *v7Migration) exec(q string, args ...any) error {
	_, err := m.tx.ExecContext(context.Background(), q, args...)
	return err
}

func (m *v7Migration) must(err error, what string) error {
	if err != nil {
		return fmt.Errorf("store: migration 7: %s: %w", what, err)
	}
	return nil
}

// droppedTables is the set of tables migration 7 removes, used by the scan and by the trigger filter.
func droppedTables() map[string]bool {
	dropped := map[string]bool{}
	for _, t := range setBDropTables {
		dropped[t] = true
	}
	for _, t := range setBMirrorTables {
		dropped[t] = true
	}
	return dropped
}

// dropSetB drops the set B tables and the mirror, children before parents, with foreign keys off (the runner does
// that around every migration) so no implicit DELETE cascades into a table that stays.
func (m *v7Migration) dropSetB() error {
	dropped := append([]string{}, setBDropTables...)
	dropped = append(dropped, setBMirrorTables...)
	for _, t := range dropped {
		if !m.tableExists(t) {
			continue
		}
		if err := m.must(m.exec(`DROP TABLE IF EXISTS `+t), "drop "+t); err != nil {
			return err
		}
	}
	return m.dropOrphanTriggers()
}

// dropOrphanTriggers drops every trigger, on a table that stays, whose text names a dropped table. SQLite checks the
// whole schema when it renames a table, so one such trigger would make every later rebuild fail.
func (m *v7Migration) dropOrphanTriggers() error {
	rows, err := m.tx.Query(`SELECT name, sql FROM sqlite_master WHERE type = 'trigger' AND sql IS NOT NULL`)
	if err != nil {
		return m.must(err, "list triggers")
	}
	dropped := droppedTables()
	var doomed []string
	for rows.Next() {
		var name, sqlText string
		if err := rows.Scan(&name, &sqlText); err != nil {
			rows.Close()
			return m.must(err, "scan trigger")
		}
		if namesTable(sqlText, dropped) {
			doomed = append(doomed, name)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return m.must(err, "list triggers")
	}
	rows.Close()
	for _, name := range doomed {
		if err := m.must(m.exec("DROP TRIGGER IF EXISTS "+quoteIdent(name)), "drop trigger "+name); err != nil {
			return err
		}
	}
	return nil
}

// rebuildRemaining rebuilds every table that stays and still holds a foreign key into a dropped table, without that
// foreign key, verifying the rows across the rebuild.
func (m *v7Migration) rebuildRemaining() error {
	dropped := droppedTables()
	names, err := m.tableNames()
	if err != nil {
		return err
	}
	for _, t := range names {
		if t == setBArchiveTable || dropped[t] || strings.HasPrefix(t, "sqlite_") {
			continue
		}
		fks, err := m.foreignKeys(t)
		if err != nil {
			return err
		}
		into := false
		for _, fk := range fks {
			if dropped[fk] {
				into = true
				break
			}
		}
		if !into {
			continue
		}
		if err := m.rebuildWithoutFK(t); err != nil {
			return err
		}
	}
	return nil
}

// rebuildWithoutFK copies t into a new table whose DDL has every foreign key clause removed, verifies the row count
// and digest, drops the old table and renames the new one, then recreates the old table's indexes and the triggers
// that do not name a dropped table.
func (m *v7Migration) rebuildWithoutFK(t string) error {
	ddl, err := m.tableDDL(t)
	if err != nil {
		return err
	}
	newDDL := stripForeignKeys(ddl)
	if newDDL == ddl {
		return fmt.Errorf("%w: %s has a foreign key into a dropped table but its DDL has no clause to strip", ErrSetBRebuildMismatch, t)
	}
	tmp := t + "_v7_new"
	newDDL = renameCreateTable(newDDL, t, tmp)
	if err := m.must(m.exec(`DROP TABLE IF EXISTS `+tmp), "drop "+tmp); err != nil {
		return err
	}
	if err := m.must(m.exec(newDDL), "create "+tmp); err != nil {
		return err
	}
	cols, err := m.tableColumns(t)
	if err != nil {
		return err
	}
	list := quoteList(cols)
	if err := m.must(m.exec(`INSERT INTO `+tmp+` (`+list+`) SELECT `+list+` FROM `+t), "copy "+t); err != nil {
		return err
	}
	before, err := m.tableDigest(t, cols)
	if err != nil {
		return err
	}
	after, err := m.tableDigest(tmp, cols)
	if err != nil {
		return err
	}
	if before != after {
		return fmt.Errorf("%w: %s digest changed across the rebuild", ErrSetBRebuildMismatch, t)
	}
	n, err := m.tableCount(t)
	if err != nil {
		return err
	}
	n2, err := m.tableCount(tmp)
	if err != nil {
		return err
	}
	if n != n2 {
		return fmt.Errorf("%w: %s had %d rows, the rebuild has %d", ErrSetBRebuildMismatch, t, n, n2)
	}
	objects, err := m.tableObjects(t)
	if err != nil {
		return err
	}
	if err := m.must(m.exec(`DROP TABLE `+t), "drop "+t); err != nil {
		return err
	}
	if err := m.must(m.exec(`ALTER TABLE `+tmp+` RENAME TO `+t), "rename "+tmp); err != nil {
		return err
	}
	if err := m.recreateObjects(t, objects); err != nil {
		return err
	}
	return nil
}

// recreateObjects puts the indexes and the usable triggers of a rebuilt table back. A trigger whose text names a
// dropped table is left out: it cannot run any more and recreating it would only put a broken object in the schema.
func (m *v7Migration) recreateObjects(t string, objects []v7Object) error {
	dropped := droppedTables()
	for _, o := range objects {
		if o.kind == "trigger" && namesTable(o.sql, dropped) {
			continue
		}
		if err := m.must(m.exec(o.sql), "recreate "+o.name); err != nil {
			return err
		}
	}
	return nil
}

// archiveMessages rebuilds the messages table as the read-only local archive: no foreign keys, the display names it
// needs captured as plain columns, every row kept unchanged (a dangling reference stays and is reported as missing
// by the reader), and write triggers that refuse every insert, update and delete. It runs before the set B tables
// are dropped, because it reads the display names out of them.
func (m *v7Migration) archiveMessages() error {
	if !m.tableExists(setBArchiveTable) {
		return nil
	}
	cols, err := m.tableColumns(setBArchiveTable)
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for _, c := range cols {
		have[c] = true
	}
	missing := false
	for _, c := range setBArchiveExtraColumns {
		if !have[c] {
			missing = true
		}
	}
	if !missing {
		return m.archiveTriggers()
	}
	ddl, err := m.tableDDL(setBArchiveTable)
	if err != nil {
		return err
	}
	newDDL := archiveDDL(stripForeignKeys(ddl))
	tmp := setBArchiveTable + "_v7_new"
	newDDL = renameCreateTable(newDDL, setBArchiveTable, tmp)
	if err := m.must(m.exec(`DROP TABLE IF EXISTS `+tmp), "drop "+tmp); err != nil {
		return err
	}
	if err := m.must(m.exec(newDDL), "create "+tmp); err != nil {
		return err
	}
	for _, q := range archiveAddColumns(tmp) {
		if err := m.must(m.exec(q), "add archive column"); err != nil {
			return err
		}
	}
	sel := make([]string, 0, len(cols)+len(setBArchiveExtraColumns))
	for _, c := range cols {
		sel = append(sel, quoteIdent(c))
	}
	sel = append(sel, archiveNameSelects()...)
	ins := append(append([]string{}, cols...), setBArchiveExtraColumns...)
	list := quoteList(ins)
	if err := m.must(m.exec(`INSERT INTO `+tmp+` (`+list+`) SELECT `+strings.Join(sel, ", ")+` FROM `+setBArchiveTable), "copy messages"); err != nil {
		return err
	}
	before, err := m.tableDigest(setBArchiveTable, cols)
	if err != nil {
		return err
	}
	after, err := m.tableDigest(tmp, cols)
	if err != nil {
		return err
	}
	if before != after {
		return fmt.Errorf("%w: messages changed across the archive rebuild", ErrSetBRebuildMismatch)
	}
	n, err := m.tableCount(setBArchiveTable)
	if err != nil {
		return err
	}
	n2, err := m.tableCount(tmp)
	if err != nil {
		return err
	}
	if n != n2 {
		return fmt.Errorf("%w: messages had %d rows, the archive has %d", ErrSetBRebuildMismatch, n, n2)
	}
	objects, err := m.tableObjects(setBArchiveTable)
	if err != nil {
		return err
	}
	if err := m.must(m.exec(`DROP TABLE `+setBArchiveTable), "drop messages"); err != nil {
		return err
	}
	if err := m.must(m.exec(`ALTER TABLE `+tmp+` RENAME TO `+setBArchiveTable), "rename archive"); err != nil {
		return err
	}
	if err := m.recreateObjects(setBArchiveTable, objects); err != nil {
		return err
	}
	return m.archiveTriggers()
}

// archiveNameSelects are the expressions that capture the display names and the workspace id of an archived message.
// A reference that does not resolve yields the empty string: the row is kept and the reader reports it as missing.
func archiveNameSelects() []string {
	return []string{
		`COALESCE((SELECT display_name FROM users WHERE users.id = messages.author_id), '')`,
		`COALESCE((SELECT c.name FROM channels c WHERE c.id = messages.channel_id), '')`,
		`COALESCE((SELECT c.workspace_id FROM channels c WHERE c.id = messages.channel_id), '')`,
		`COALESCE((SELECT w.name FROM channels c JOIN workspaces w ON w.id = c.workspace_id WHERE c.id = messages.channel_id), '')`,
	}
}

// archiveTriggers puts the read-only guard on the archive: no code path can write to it.
func (m *v7Migration) archiveTriggers() error {
	for _, op := range []struct{ name, event string }{{"ins", "INSERT"}, {"upd", "UPDATE"}, {"del", "DELETE"}} {
		name := "trg_messages_archive_no_" + op.name
		q := `CREATE TRIGGER ` + name + ` BEFORE ` + op.event + ` ON ` + setBArchiveTable + `
		BEGIN SELECT RAISE(ABORT, 'the message archive is read-only'); END`
		if err := m.must(m.exec(q), name); err != nil {
			return err
		}
	}
	return nil
}

// verifyNoDanglingForeignKeys is the exit check: PRAGMA foreign_key_check is empty and no table that stays holds a
// foreign key into a dropped one.
func (m *v7Migration) verifyNoDanglingFK() error {
	rows, err := m.tx.QueryContext(context.Background(), `PRAGMA foreign_key_check`)
	if err != nil {
		return m.must(err, "foreign_key_check")
	}
	defer rows.Close()
	if rows.Next() {
		return fmt.Errorf("%w: foreign_key_check is not empty", ErrSetBRebuildMismatch)
	}
	if err := rows.Err(); err != nil {
		return m.must(err, "foreign_key_check")
	}
	dropped := droppedTables()
	names, err := m.tableNames()
	if err != nil {
		return err
	}
	for _, t := range names {
		if dropped[t] || strings.HasPrefix(t, "sqlite_") {
			continue
		}
		fks, err := m.foreignKeys(t)
		if err != nil {
			return err
		}
		for _, fk := range fks {
			if dropped[fk] {
				return fmt.Errorf("%w: %s still references the dropped table %s", ErrSetBRebuildMismatch, t, fk)
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------- schema scan helpers

func (m *v7Migration) tableExists(name string) bool {
	var n int
	err := m.tx.QueryRowContext(context.Background(),
		`SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, name).Scan(&n)
	if err != nil {
		return false
	}
	return n > 0
}

func (m *v7Migration) tableNames() ([]string, error) {
	rows, err := m.tx.QueryContext(context.Background(),
		`SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (m *v7Migration) tableDDL(name string) (string, error) {
	var ddl string
	err := m.tx.QueryRowContext(context.Background(),
		`SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?`, name).Scan(&ddl)
	if err != nil {
		return "", fmt.Errorf("store: migration 7: reading the DDL of %s: %w", name, err)
	}
	return ddl, nil
}

func (m *v7Migration) tableColumns(name string) ([]string, error) {
	rows, err := m.tx.QueryContext(context.Background(),
		`SELECT name FROM pragma_table_info(?) ORDER BY cid`, name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (m *v7Migration) foreignKeys(name string) ([]string, error) {
	rows, err := m.tx.QueryContext(context.Background(),
		`SELECT "table" FROM pragma_foreign_key_list(?)`, name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (m *v7Migration) tableCount(name string) (int, error) {
	var n int
	err := m.tx.QueryRowContext(context.Background(), `SELECT count(*) FROM `+name).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("store: migration 7: counting %s: %w", name, err)
	}
	return n, nil
}

// tableDigest is the SHA-256 over every row of the table in column order, each value length prefixed, so a rebuild
// that changed, lost or reordered a row is caught. A WITHOUT ROWID table has no rowid to order by, so its rows are
// ordered by every column instead.
func (m *v7Migration) tableDigest(name string, cols []string) (string, error) {
	quoted := quoteList(cols)
	by := `rowid`
	if m.withoutRowID(name) {
		by = quoted
	}
	rows, err := m.tx.QueryContext(context.Background(),
		`SELECT `+quoted+` FROM `+name+` ORDER BY `+by)
	if err != nil {
		return "", fmt.Errorf("store: migration 7: digesting %s: %w", name, err)
	}
	defer rows.Close()
	h := sha256.New()
	vals := make([]any, len(cols))
	ptrs := make([]any, len(cols))
	for i := range ptrs {
		ptrs[i] = &vals[i]
	}
	for rows.Next() {
		if err := rows.Scan(ptrs...); err != nil {
			return "", err
		}
		for _, v := range vals {
			s := canonicalSetValue(v)
			str, ok := s.(string)
			if !ok {
				str = fmt.Sprint(s)
			}
			fmt.Fprintf(h, "%d:%s\n", len(str), str)
		}
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// withoutRowID reports whether a table was declared WITHOUT ROWID.
func (m *v7Migration) withoutRowID(name string) bool {
	ddl, err := m.tableDDL(name)
	if err != nil {
		return false
	}
	return strings.Contains(strings.ToUpper(ddl), "WITHOUT ROWID")
}

type v7Object struct {
	name string
	kind string
	sql  string
}

// tableObjects returns the indexes and triggers of a table, in a stable order, so they can be recreated after a
// rebuild (DROP TABLE removes them with the table).
func (m *v7Migration) tableObjects(name string) ([]v7Object, error) {
	rows, err := m.tx.QueryContext(context.Background(),
		`SELECT name, sql, type FROM sqlite_master
		 WHERE (type = 'index' OR type = 'trigger') AND tbl_name = ? AND sql IS NOT NULL
		 ORDER BY type, name`, name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []v7Object
	for rows.Next() {
		var o v7Object
		var sql string
		if err := rows.Scan(&o.name, &sql, &o.kind); err != nil {
			return nil, err
		}
		o.sql = sql
		out = append(out, o)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out, nil
}

func authorityModeOf(tx *sql.Tx, set string) (string, error) {
	var mode string
	err := tx.QueryRowContext(context.Background(),
		`SELECT mode FROM authority_mode WHERE set_name = ?`, set).Scan(&mode)
	if err == sql.ErrNoRows {
		return AuthorityLocal, nil
	}
	if err != nil {
		return "", fmt.Errorf("store: reading the authority mode of set %s: %w", set, err)
	}
	return mode, nil
}

// ---------------------------------------------------------------- DDL rewriting

// stripForeignKeys removes every foreign key clause from a CREATE TABLE statement, leaving the rest of the schema
// (columns, keys, checks) exactly as it was.
func stripForeignKeys(ddl string) string {
	toks := tokenizeDDL(ddl)
	var out []string
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		if !strings.EqualFold(t, "REFERENCES") {
			out = append(out, t)
			continue
		}
		i += 2 // the referenced table name, then the token after it
		if i < len(toks) && toks[i] == "(" {
			depth := 0
			for i < len(toks) {
				if toks[i] == "(" {
					depth++
				} else if toks[i] == ")" {
					depth--
					if depth == 0 {
						break
					}
				}
				i++
			}
			i++ // past the closing bracket
		}
		for i < len(toks) {
			switch strings.ToUpper(toks[i]) {
			case "ON":
				i += 2 // ON DELETE or ON UPDATE
				for i < len(toks) {
					v := strings.ToUpper(toks[i])
					if v == "CASCADE" || v == "RESTRICT" || v == "SET" || v == "NULL" ||
						v == "NO" || v == "ACTION" || v == "DEFAULT" {
						i++
						continue
					}
					break
				}
				continue
			case "MATCH":
				i++
				if i < len(toks) {
					i++
				}
				continue
			case "DEFERRABLE":
				i++
				continue
			case "INITIALLY":
				i++
				if i < len(toks) {
					i++
				}
				continue
			case "NOT":
				if i+1 < len(toks) && strings.EqualFold(toks[i+1], "DEFERRABLE") {
					i += 2
					continue
				}
			}
			break
		}
		i-- // the outer loop steps onto the first token the clause did not own
	}
	return strings.Join(out, " ")
}

// archiveDDL turns the messages DDL into the archive DDL: the captured display columns are added and the table keeps
// no foreign key (stripForeignKeys already ran).
func archiveDDL(ddl string) string { return ddl }

// archiveAddColumns lists the statements that add the captured display columns to the rebuilt table. They are added
// with ALTER TABLE because SQLite does not allow a column definition after a table constraint such as UNIQUE.
func archiveAddColumns(tmp string) []string {
	return []string{
		"ALTER TABLE " + tmp + " ADD COLUMN author_name TEXT NOT NULL DEFAULT ''",
		"ALTER TABLE " + tmp + " ADD COLUMN channel_name TEXT NOT NULL DEFAULT ''",
		"ALTER TABLE " + tmp + " ADD COLUMN workspace_id TEXT NOT NULL DEFAULT ''",
		"ALTER TABLE " + tmp + " ADD COLUMN workspace_name TEXT NOT NULL DEFAULT ''",
	}
}

// namesTable reports whether a stored object's text mentions any of the given tables as a whole word.
func namesTable(sql string, tables map[string]bool) bool {
	if len(tables) == 0 {
		return false
	}
	for i := 0; i < len(sql); {
		c := sql[i]
		if c == '"' || c == '\'' {
			q := c
			i++
			for i < len(sql) && sql[i] != q {
				i++
			}
			if i < len(sql) {
				i++
			}
			continue
		}
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' {
			j := i
			for j < len(sql) {
				ch := sql[j]
				if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_' {
					j++
					continue
				}
				break
			}
			if tables[sql[i:j]] {
				return true
			}
			i = j
			continue
		}
		i++
	}
	return false
}

// tokenizeDDL splits a DDL statement into words, quoted identifiers and punctuation, keeping the text recoverable.
func tokenizeDDL(ddl string) []string {
	var out []string
	i := 0
	for i < len(ddl) {
		c := ddl[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == ',' || c == '(' || c == ')':
			out = append(out, string(c))
			i++
		case c == '\'':
			j := i + 1
			for j < len(ddl) {
				if ddl[j] == '\'' {
					if j+1 < len(ddl) && ddl[j+1] == '\'' {
						j += 2
						continue
					}
					break
				}
				j++
			}
			if j < len(ddl) {
				j++
			}
			out = append(out, ddl[i:j])
			i = j
		case c == '"':
			j := i + 1
			for j < len(ddl) && ddl[j] != '"' {
				j++
			}
			if j < len(ddl) {
				j++
			}
			out = append(out, ddl[i:j])
			i = j
		default:
			j := i
			for j < len(ddl) {
				ch := ddl[j]
				if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == ',' || ch == '(' || ch == ')' || ch == '\'' || ch == '"' {
					break
				}
				j++
			}
			out = append(out, ddl[i:j])
			i = j
		}
	}
	return out
}

// quoteIdent quotes an identifier for use in a statement.
func quoteIdent(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
}

// quoteList quotes every identifier of a column list.
func quoteList(cols []string) string {
	out := make([]string, len(cols))
	for i, c := range cols {
		out[i] = quoteIdent(c)
	}
	return strings.Join(out, ", ")
}

// renameCreateTable gives a CREATE TABLE statement a new table name, so the rebuilt table can be built beside the
// original and swapped in once its rows are verified. Only the name right after CREATE TABLE changes.
func renameCreateTable(ddl, from, to string) string {
	up := strings.ToUpper(ddl)
	k := strings.Index(up, "TABLE")
	if k < 0 {
		return ddl
	}
	rest := ddl[k+len("TABLE"):]
	j := strings.Index(rest, from)
	if j < 0 || strings.TrimSpace(strings.ToUpper(rest[:j])) != "" && strings.TrimSpace(strings.ToUpper(rest[:j])) != "IF NOT EXISTS" && strings.Trim(strings.TrimSpace(rest[:j]), "\"'[") != "" && !strings.HasSuffix(strings.ToUpper(strings.TrimSpace(rest[:j])), "IF NOT EXISTS") {
		return ddl
	}
	return ddl[:k+len("TABLE")] + rest[:j] + to + rest[j+len(from):]
}
