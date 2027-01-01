package store

// migrateV3 is the statement list of migration 3 ("gate 1f", slices 1F-01a and 1F-01b). It runs on a fresh database
// right after the version-2 tables are created, and on an existing version-2 database inside the migration
// transaction (after the VACUUM INTO pre-migration backup). It holds three groups of changes:
//
//   - host_secrets is rebuilt: failed_attempts loses its upper cap (SQLite cannot alter a CHECK constraint), and its
//     time columns are converted from Unix seconds to Unix milliseconds in the same copy. Its indexes and triggers are
//     recreated verbatim afterwards (DROP TABLE removes them with the table).
//   - sessions gains the columns gate 1F needs (auth method, device, idle expiry, session key, peer id); existing rows
//     take the declared defaults. Its time columns (the version-2 ones and the new nullable ones) are converted from
//     seconds to milliseconds.
//   - every remaining stored time column becomes INTEGER Unix milliseconds. TEXT ISO columns ("2006-01-02T15:04:05.000Z")
//     get a new INTEGER column filled with CAST(strftime('%s', old) AS INTEGER) * 1000 + the millisecond part, the old
//     column is dropped and the new one renamed; approvals is rebuilt instead (a CHECK and a trigger mention its time
//     columns) and its status CHECK gains 'expired'. Seconds columns are multiplied by 1000 in place. NULL stays NULL.
//     Write-guard triggers (trg_webauthn_revoked_final, trg_invites_single_use, trg_audit_refs_no_update,
//     trg_schema_migrations_no_update) are dropped before the conversion and recreated identically after it.
var migrateV3 = []string{
	// ---- host_secrets: failed_attempts >= 0 (no cap), time columns in milliseconds -------
	`CREATE TABLE host_secrets_new (
		id              TEXT PRIMARY KEY,
		purpose         TEXT NOT NULL CHECK (purpose IN ('bootstrap','recovery')),
		secret_hash     TEXT NOT NULL UNIQUE CHECK (length(secret_hash) = 64),
		target_user_id  TEXT REFERENCES users(id) DEFERRABLE INITIALLY DEFERRED,
		created_at      INTEGER NOT NULL,
		not_before      INTEGER NOT NULL,
		expires_at      INTEGER NOT NULL,
		consumed_at     INTEGER,
		outcome         TEXT CHECK (outcome IN ('used','burned','superseded','canceled')),
		failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
		CHECK (expires_at > not_before AND not_before >= created_at),
		CHECK ((consumed_at IS NULL) = (outcome IS NULL)),
		CHECK (purpose = 'bootstrap' OR target_user_id IS NOT NULL)
	)`,
	`INSERT INTO host_secrets_new(id, purpose, secret_hash, target_user_id, created_at, not_before, expires_at, consumed_at, outcome, failed_attempts)
		SELECT id, purpose, secret_hash, target_user_id, created_at * 1000, not_before * 1000, expires_at * 1000, consumed_at * 1000, outcome, failed_attempts FROM host_secrets`,
	`DROP TABLE host_secrets`,
	`ALTER TABLE host_secrets_new RENAME TO host_secrets`,
	`CREATE INDEX ix_host_secrets_live ON host_secrets(purpose, consumed_at, expires_at)`,
	`CREATE UNIQUE INDEX ux_host_secrets_one_live ON host_secrets(purpose) WHERE consumed_at IS NULL`,
	`CREATE TRIGGER trg_host_secrets_no_delete BEFORE DELETE ON host_secrets
		BEGIN SELECT RAISE(ABORT, 'host secrets are retained'); END`,
	`CREATE TRIGGER trg_host_secrets_target_adult BEFORE INSERT ON host_secrets WHEN NEW.target_user_id IS NOT NULL
		AND (SELECT account_type <> 'human' OR is_minor FROM users WHERE id = NEW.target_user_id) IS NOT 0
		BEGIN SELECT RAISE(ABORT, 'a host secret targets an adult person'); END`,
	`CREATE TRIGGER trg_host_secrets_bootstrap_once BEFORE INSERT ON host_secrets WHEN NEW.purpose = 'bootstrap'
		AND EXISTS (SELECT 1 FROM server_owner)
		BEGIN SELECT RAISE(ABORT, 'the server already has an owner'); END`,
	`CREATE TRIGGER trg_host_secrets_final BEFORE UPDATE ON host_secrets WHEN OLD.consumed_at IS NOT NULL
		BEGIN SELECT RAISE(ABORT, 'a consumed host secret is final'); END`,
	`CREATE TRIGGER trg_host_secrets_fixed BEFORE UPDATE OF purpose, secret_hash, target_user_id, created_at, not_before, expires_at ON host_secrets
		BEGIN SELECT RAISE(ABORT, 'host secret terms are fixed'); END`,

	// ---- sessions: the gate 1F columns, then seconds -> milliseconds ---------------------
	`ALTER TABLE sessions ADD COLUMN auth_method TEXT NOT NULL DEFAULT 'password'`,
	`ALTER TABLE sessions ADD COLUMN device_id TEXT`,
	`ALTER TABLE sessions ADD COLUMN shared_device INTEGER NOT NULL DEFAULT 1 CHECK (shared_device IN (0,1))`,
	`ALTER TABLE sessions ADD COLUMN last_seen_at INTEGER`,
	`ALTER TABLE sessions ADD COLUMN idle_expires_at INTEGER`,
	`ALTER TABLE sessions ADD COLUMN session_pubkey TEXT`,
	`ALTER TABLE sessions ADD COLUMN client_peer_id TEXT`,
	`UPDATE sessions SET created_at = created_at * 1000, expires_at = expires_at * 1000, last_seen_at = last_seen_at * 1000, idle_expires_at = idle_expires_at * 1000`,

	// ---- credentials.updated_at: seconds -> milliseconds ---------------------------------
	`UPDATE credentials SET updated_at = updated_at * 1000`,

	// ---- webauthn_credentials: seconds -> milliseconds (the revoked-final guard would
	//      refuse to touch a revoked row, so it is dropped and recreated) -------------------
	`DROP TRIGGER trg_webauthn_revoked_final`,
	`UPDATE webauthn_credentials SET created_at = created_at * 1000, last_used_at = last_used_at * 1000, revoked_at = revoked_at * 1000`,
	`CREATE TRIGGER trg_webauthn_revoked_final BEFORE UPDATE ON webauthn_credentials WHEN OLD.revoked_at IS NOT NULL
		BEGIN SELECT RAISE(ABORT, 'a revoked credential is final'); END`,

	// ---- invites: seconds -> milliseconds (the single-use guard would refuse to touch a
	//      consumed row, so it is dropped and recreated) ------------------------------------
	`DROP TRIGGER trg_invites_single_use`,
	`UPDATE invites SET created_at = created_at * 1000, expires_at = expires_at * 1000, consumed_at = consumed_at * 1000`,
	`CREATE TRIGGER trg_invites_single_use BEFORE UPDATE ON invites WHEN OLD.consumed_at IS NOT NULL
		BEGIN SELECT RAISE(ABORT, 'an invite is single use'); END`,

	// ---- audit_journal_refs.acked_at: seconds -> milliseconds (append-only guard dropped
	//      and recreated) -------------------------------------------------------------------
	`DROP TRIGGER trg_audit_refs_no_update`,
	`UPDATE audit_journal_refs SET acked_at = acked_at * 1000`,
	`CREATE TRIGGER trg_audit_refs_no_update BEFORE UPDATE ON audit_journal_refs BEGIN SELECT RAISE(ABORT, 'audit_journal_refs is append-only'); END`,

	// ---- schema_migrations.applied_at: seconds -> milliseconds (append-only guard dropped
	//      and recreated) -------------------------------------------------------------------
	`DROP TRIGGER trg_schema_migrations_no_update`,
	`UPDATE schema_migrations SET applied_at = applied_at * 1000`,
	`CREATE TRIGGER trg_schema_migrations_no_update BEFORE UPDATE ON schema_migrations
		BEGIN SELECT RAISE(ABORT, 'schema_migrations is append-only'); END`,

	// ---- members, messages, jobs, audit_log: TEXT ISO -> INTEGER milliseconds ------------
	// SQLite cannot change a column's type or its NOT NULL in place, so each table is rebuilt from its schema.go
	// definition with the time columns as INTEGER NOT NULL, keeping column order, keys, checks and indexes. The
	// append-only guards of audit_log are dropped with the table and recreated verbatim.
	`CREATE TABLE members_new (
		workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED,
		user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED,
		joined_at    INTEGER NOT NULL,
		PRIMARY KEY (workspace_id, user_id)
	) WITHOUT ROWID`,
	`INSERT INTO members_new(workspace_id, user_id, joined_at)
		SELECT workspace_id, user_id, CAST(strftime('%s', joined_at) AS INTEGER) * 1000 + CAST(substr(joined_at, 21, 3) AS INTEGER) FROM members`,
	`DROP TABLE members`,
	`ALTER TABLE members_new RENAME TO members`,
	`CREATE INDEX ix_members_user ON members(user_id)`,

	`CREATE TABLE messages_new (
		id          TEXT PRIMARY KEY,
		channel_id  TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED,
		seq         INTEGER NOT NULL,
		author_id   TEXT NOT NULL REFERENCES users(id) DEFERRABLE INITIALLY DEFERRED,
		content     TEXT NOT NULL,
		created_at  INTEGER NOT NULL,
		streaming   INTEGER NOT NULL DEFAULT 0 CHECK (streaming IN (0,1)),
		kind        TEXT NOT NULL DEFAULT '',
		approval_id TEXT REFERENCES approvals(id) DEFERRABLE INITIALLY DEFERRED,
		job_id      TEXT REFERENCES jobs(id) DEFERRABLE INITIALLY DEFERRED,
		tool_calls  TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(tool_calls) AND json_type(tool_calls) = 'array'),
		UNIQUE (channel_id, seq)
	)`,
	`INSERT INTO messages_new(id, channel_id, seq, author_id, content, created_at, streaming, kind, approval_id, job_id, tool_calls)
		SELECT id, channel_id, seq, author_id, content, CAST(strftime('%s', created_at) AS INTEGER) * 1000 + CAST(substr(created_at, 21, 3) AS INTEGER), streaming, kind, approval_id, job_id, tool_calls FROM messages`,
	`DROP TABLE messages`,
	`ALTER TABLE messages_new RENAME TO messages`,
	`CREATE INDEX ix_messages_job ON messages(job_id) WHERE job_id IS NOT NULL`,

	`CREATE TABLE jobs_new (
		id           TEXT PRIMARY KEY,
		title        TEXT NOT NULL,
		project      TEXT NOT NULL,
		status       TEXT NOT NULL CHECK (status IN ('queued','awaiting_approval','running','done','failed','canceled','rejected','active','review')),
		worker_id    TEXT,
		requested_by TEXT NOT NULL,
		phase        TEXT NOT NULL,
		progress     REAL NOT NULL DEFAULT 0 CHECK (progress BETWEEN 0 AND 1),
		tokens_in    INTEGER NOT NULL DEFAULT 0,
		tokens_out   INTEGER NOT NULL DEFAULT 0,
		created_at   INTEGER NOT NULL,
		updated_at   INTEGER NOT NULL,
		note         TEXT NOT NULL DEFAULT '',
		kind         TEXT NOT NULL DEFAULT '' CHECK (kind IN ('','mention','dm','job')),
		workspace_id TEXT,
		channel_id   TEXT REFERENCES channels(id) DEFERRABLE INITIALLY DEFERRED,
		agent_id     TEXT REFERENCES users(id) DEFERRABLE INITIALLY DEFERRED,
		prompt       TEXT NOT NULL DEFAULT '',
		plan         TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(plan) AND json_type(plan) = 'array'),
		need         INTEGER NOT NULL DEFAULT 0,
		grants       INTEGER NOT NULL DEFAULT 0,
		approval_id  TEXT REFERENCES approvals(id) DEFERRABLE INITIALLY DEFERRED,
		approved_by  TEXT NOT NULL DEFAULT '',
		adapter      TEXT NOT NULL DEFAULT '',
		worker       TEXT NOT NULL DEFAULT '',
		message_id   TEXT,
		tool_calls   TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(tool_calls) AND json_type(tool_calls) = 'array'),
		output       TEXT NOT NULL DEFAULT '',
		history      TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(history) AND json_type(history) = 'array')
	)`,
	`INSERT INTO jobs_new(id, title, project, status, worker_id, requested_by, phase, progress, tokens_in, tokens_out, created_at, updated_at,
			note, kind, workspace_id, channel_id, agent_id, prompt, plan, need, grants, approval_id, approved_by, adapter, worker, message_id, tool_calls, output, history)
		SELECT id, title, project, status, worker_id, requested_by, phase, progress, tokens_in, tokens_out, CAST(strftime('%s', created_at) AS INTEGER) * 1000 + CAST(substr(created_at, 21, 3) AS INTEGER), CAST(strftime('%s', updated_at) AS INTEGER) * 1000 + CAST(substr(updated_at, 21, 3) AS INTEGER),
			note, kind, workspace_id, channel_id, agent_id, prompt, plan, need, grants, approval_id, approved_by, adapter, worker, message_id, tool_calls, output, history FROM jobs`,
	`DROP TABLE jobs`,
	`ALTER TABLE jobs_new RENAME TO jobs`,
	`CREATE INDEX ix_jobs_status ON jobs(status)`,
	`CREATE INDEX ix_jobs_workspace ON jobs(workspace_id)`,
	`CREATE INDEX ix_jobs_requester ON jobs(requested_by)`,
	`CREATE INDEX ix_jobs_channel ON jobs(channel_id)`,

	`CREATE TABLE audit_log_new (
		seq          INTEGER PRIMARY KEY AUTOINCREMENT,
		id           TEXT NOT NULL UNIQUE,
		workspace_id TEXT NOT NULL,
		actor_id     TEXT NOT NULL,
		action       TEXT NOT NULL,
		target       TEXT NOT NULL,
		detail       TEXT NOT NULL,
		outcome      TEXT NOT NULL CHECK (outcome IN ('allowed','blocked')),
		created_at   INTEGER NOT NULL
	)`,
	`INSERT INTO audit_log_new(seq, id, workspace_id, actor_id, action, target, detail, outcome, created_at)
		SELECT seq, id, workspace_id, actor_id, action, target, detail, outcome, CAST(strftime('%s', created_at) AS INTEGER) * 1000 + CAST(substr(created_at, 21, 3) AS INTEGER) FROM audit_log`,
	// audit_journal_refs points at audit_log(seq); it is copied aside while audit_log is rebuilt and restored after
	`CREATE TABLE audit_journal_refs_keep AS SELECT audit_seq, journal_id, journal_seq, entry_hash, acked_at FROM audit_journal_refs`,
	`DROP TABLE audit_journal_refs`,
	`DROP TABLE audit_log`,
	`ALTER TABLE audit_log_new RENAME TO audit_log`,
	`CREATE TABLE audit_journal_refs (
		audit_seq   INTEGER PRIMARY KEY REFERENCES audit_log(seq) DEFERRABLE INITIALLY DEFERRED,
		journal_id  TEXT    NOT NULL CHECK (length(journal_id) = 32),
		journal_seq INTEGER NOT NULL CHECK (journal_seq >= 1),
		entry_hash  TEXT    NOT NULL CHECK (length(entry_hash) = 64),
		acked_at    INTEGER NOT NULL,
		UNIQUE (journal_id, journal_seq)
	)`,
	`INSERT INTO audit_journal_refs(audit_seq, journal_id, journal_seq, entry_hash, acked_at) SELECT audit_seq, journal_id, journal_seq, entry_hash, acked_at FROM audit_journal_refs_keep`,
	`DROP TABLE audit_journal_refs_keep`,
	`CREATE TRIGGER trg_audit_refs_no_update BEFORE UPDATE ON audit_journal_refs BEGIN SELECT RAISE(ABORT, 'audit_journal_refs is append-only'); END`,
	`CREATE TRIGGER trg_audit_refs_no_delete BEFORE DELETE ON audit_journal_refs BEGIN SELECT RAISE(ABORT, 'audit_journal_refs is append-only'); END`,
	`CREATE INDEX ix_audit_workspace ON audit_log(workspace_id, seq)`,
	`CREATE TRIGGER trg_audit_log_no_update BEFORE UPDATE ON audit_log BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END`,
	`CREATE TRIGGER trg_audit_log_no_delete BEFORE DELETE ON audit_log BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END`,

	// ---- approvals: rebuilt (a CHECK and trg_approvals_terms_fixed mention created_at),
	//      time columns in milliseconds, status CHECK gains 'expired' -----------------------
	`CREATE TABLE approvals_new (
		id           TEXT PRIMARY KEY,
		workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED,
		channel_id   TEXT NOT NULL REFERENCES channels(id) DEFERRABLE INITIALLY DEFERRED,
		requester_id TEXT NOT NULL REFERENCES users(id) DEFERRABLE INITIALLY DEFERRED,
		approver_id  TEXT NOT NULL REFERENCES users(id) DEFERRABLE INITIALLY DEFERRED,
		summary      TEXT NOT NULL,
		reason       TEXT NOT NULL,
		status       TEXT NOT NULL CHECK (status IN ('pending','approved','denied','canceled','expired')),
		created_at   INTEGER NOT NULL,
		decided_at   INTEGER,
		CHECK ((status = 'pending') = (decided_at IS NULL) OR status = 'canceled')
	)`,
	`INSERT INTO approvals_new(id, workspace_id, channel_id, requester_id, approver_id, summary, reason, status, created_at, decided_at)
		SELECT id, workspace_id, channel_id, requester_id, approver_id, summary, reason, status,
			CAST(strftime('%s', created_at) AS INTEGER) * 1000 + CAST(substr(created_at, 21, 3) AS INTEGER),
			CAST(strftime('%s', decided_at) AS INTEGER) * 1000 + CAST(substr(decided_at, 21, 3) AS INTEGER)
		FROM approvals`,
	`DROP TABLE approvals`,
	`ALTER TABLE approvals_new RENAME TO approvals`,
	`CREATE INDEX ix_approvals_workspace ON approvals(workspace_id)`,
	`CREATE INDEX ix_approvals_approver ON approvals(approver_id, status)`,
	`CREATE TRIGGER trg_approvals_decision_final BEFORE UPDATE ON approvals WHEN OLD.status <> 'pending'
		AND (NEW.status <> OLD.status OR NEW.decided_at IS NOT OLD.decided_at)
		BEGIN SELECT RAISE(ABORT, 'an approval decision is final'); END`,
	`CREATE TRIGGER trg_approvals_terms_fixed BEFORE UPDATE ON approvals
		WHEN NEW.workspace_id IS NOT OLD.workspace_id OR NEW.channel_id IS NOT OLD.channel_id OR NEW.requester_id IS NOT OLD.requester_id
			OR NEW.approver_id IS NOT OLD.approver_id OR NEW.summary IS NOT OLD.summary OR NEW.reason IS NOT OLD.reason
			OR NEW.created_at IS NOT OLD.created_at
		BEGIN SELECT RAISE(ABORT, 'approval terms are fixed'); END`,
}

// migrateV3Tables lists every table that exists at version 2. Migration 3 drops and recreates several of them
// (members, messages, jobs, audit_log, approvals, host_secrets). With foreign keys enforced, each DROP TABLE runs an
// implicit DELETE: ON DELETE CASCADE children (member_roles under members) lose their rows without a word, and a
// child that points at a rebuilt parent (a message or job with an approval_id) leaves the deferred violation counter
// non-zero, so the commit fails with "FOREIGN KEY constraint failed (787)". The runner therefore switches foreign
// keys off around every migration (foreignKeysOff) and runs PRAGMA foreign_key_check before COMMIT; applyMigration
// also counts these tables before and after migration 3 and aborts, naming the table, if any count differs. The
// statements above are unchanged (their SHA-256 is already recorded in existing ledgers).
var migrateV3Tables = []string{"users", "agent_profiles", "credentials", "webauthn_credentials", "sessions", "server_owner", "host_secrets",
	"workspaces", "roles", "role_permissions", "members", "member_roles", "channels", "channel_recipients", "channel_agents", "messages",
	"approvals", "jobs", "audit_log", "audit_journal_refs", "invites", "layout"}
