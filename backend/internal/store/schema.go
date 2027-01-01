package store

// Schema version 2: typed relational tables. Every table is the only copy of its data: the server keeps no
// in-memory working set, and every request reads and writes through one SQLite transaction.
//
// Conventions:
//   - Foreign keys are DEFERRABLE INITIALLY DEFERRED, so a transaction may insert a parent and its children in any
//     order; the constraint is checked at COMMIT and a violation aborts the whole transaction.
//   - Lists that are only ever displayed as a whole (tool calls, a job's plan and history, a layout folder's
//     workspace list, an agent's tool names) are JSON columns with CHECK(json_valid(...)). Everything a permission
//     decision or a query depends on (role bits, member roles, DM recipients) is a real table.
//   - Triggers enforce the account split at the storage layer, whatever the application code does.
//   - Index, trigger and table names are distinct from the legacy v1 names, so v1 objects can never collide.
var schemaV2 = []string{
	`CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)`,

	// ---------------------------------------------------------------- accounts
	`CREATE TABLE users (
		id           TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
		username     TEXT NOT NULL UNIQUE COLLATE NOCASE CHECK (length(username) BETWEEN 1 AND 64),
		display_name TEXT NOT NULL CHECK (length(display_name) BETWEEN 1 AND 80),
		account_type TEXT NOT NULL CHECK (account_type IN ('human','agent')),
		avatar_color TEXT NOT NULL,
		status       TEXT NOT NULL,
		activity     TEXT,
		is_minor     INTEGER NOT NULL DEFAULT 0 CHECK (is_minor IN (0,1)),
		guardian_id  TEXT REFERENCES users(id) DEFERRABLE INITIALLY DEFERRED,
		owner_id     TEXT REFERENCES users(id) DEFERRABLE INITIALLY DEFERRED,
		CHECK (is_minor = 0 OR guardian_id IS NOT NULL),
		CHECK (account_type = 'agent' OR owner_id IS NULL),
		CHECK (account_type = 'human' OR (is_minor = 0 AND guardian_id IS NULL)),
		CHECK (guardian_id IS NULL OR guardian_id <> id),
		CHECK (owner_id IS NULL OR owner_id <> id),
		CHECK (account_type = 'human' OR owner_id IS NOT NULL)
	)`,
	`CREATE INDEX ix_users_owner ON users(owner_id)`,
	`CREATE INDEX ix_users_guardian ON users(guardian_id)`,
	// Guardrail 1 at the storage layer: an account is a person or an agent, forever.
	`CREATE TRIGGER trg_users_account_type_fixed BEFORE UPDATE OF account_type ON users
		WHEN NEW.account_type <> OLD.account_type BEGIN SELECT RAISE(ABORT, 'account_type is fixed'); END`,
	// A guardian is an adult person; an agent's owner is a person.
	`CREATE TRIGGER trg_users_guardian_adult_ins BEFORE INSERT ON users WHEN NEW.guardian_id IS NOT NULL
		AND (SELECT account_type <> 'human' OR is_minor FROM users WHERE id = NEW.guardian_id)
		BEGIN SELECT RAISE(ABORT, 'a guardian must be an adult person'); END`,
	`CREATE TRIGGER trg_users_guardian_adult_upd BEFORE UPDATE OF guardian_id ON users WHEN NEW.guardian_id IS NOT NULL
		AND (SELECT account_type <> 'human' OR is_minor FROM users WHERE id = NEW.guardian_id)
		BEGIN SELECT RAISE(ABORT, 'a guardian must be an adult person'); END`,
	`CREATE TRIGGER trg_users_owner_human_ins BEFORE INSERT ON users WHEN NEW.owner_id IS NOT NULL
		AND (SELECT account_type FROM users WHERE id = NEW.owner_id) <> 'human'
		BEGIN SELECT RAISE(ABORT, 'an agent is owned by a person'); END`,
	`CREATE TRIGGER trg_users_owner_human_upd BEFORE UPDATE OF owner_id ON users WHEN NEW.owner_id IS NOT NULL
		AND (SELECT account_type FROM users WHERE id = NEW.owner_id) IS NOT 'human'
		BEGIN SELECT RAISE(ABORT, 'an agent is owned by a person'); END`,
	// (An owner inserted later in the same transaction is checked from its side; a missing one fails the deferred
	// foreign key at COMMIT.)
	`CREATE TRIGGER trg_users_owner_human_late BEFORE INSERT ON users WHEN NEW.account_type = 'agent'
		AND EXISTS (SELECT 1 FROM users WHERE owner_id = NEW.id)
		BEGIN SELECT RAISE(ABORT, 'an agent is owned by a person'); END`,
	`CREATE TRIGGER trg_users_guardian_adult_late BEFORE INSERT ON users WHEN (NEW.account_type <> 'human' OR NEW.is_minor)
		AND EXISTS (SELECT 1 FROM users WHERE guardian_id = NEW.id)
		BEGIN SELECT RAISE(ABORT, 'a guardian must be an adult person'); END`,
	// Nobody who owns a workspace or the server can become a minor.
	`CREATE TRIGGER trg_users_owner_stays_adult BEFORE UPDATE OF is_minor ON users WHEN NEW.is_minor = 1
		AND (EXISTS (SELECT 1 FROM workspaces WHERE owner_id = NEW.id) OR EXISTS (SELECT 1 FROM server_owner WHERE user_id = NEW.id)
		)
		BEGIN SELECT RAISE(ABORT, 'an owner must be an adult person'); END`,
	`CREATE TRIGGER trg_users_guardian_stays_adult BEFORE UPDATE OF is_minor ON users WHEN NEW.is_minor = 1
		AND EXISTS (SELECT 1 FROM users WHERE guardian_id = NEW.id)
		BEGIN SELECT RAISE(ABORT, 'a guardian must be an adult person'); END`,

	`CREATE TABLE agent_profiles (
		user_id            TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED,
		title              TEXT NOT NULL,
		model              TEXT NOT NULL,
		host               TEXT NOT NULL,
		context_window     INTEGER NOT NULL CHECK (context_window >= 0),
		output_reservation INTEGER NOT NULL CHECK (output_reservation >= 0),
		context_used       INTEGER NOT NULL CHECK (context_used >= 0),
		tools              TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(tools) AND json_type(tools) = 'array'),
		current_job_id     TEXT,
		CHECK (output_reservation <= context_window)
	)`,
	`CREATE TRIGGER trg_agent_profiles_agents_only BEFORE INSERT ON agent_profiles
		WHEN (SELECT account_type FROM users WHERE id = NEW.user_id) IS NOT 'agent'
		BEGIN SELECT RAISE(ABORT, 'agent profiles are for agent accounts only'); END`,

	// Passkeys (go-webauthn): the table and its guards exist from Gate 1; enrolment is wired at the gate that needs it.
	`CREATE TABLE webauthn_credentials (
		credential_id   TEXT PRIMARY KEY CHECK (length(credential_id) BETWEEN 16 AND 1366),
		user_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED,
		rp_id           TEXT NOT NULL CHECK (length(rp_id) BETWEEN 1 AND 253),
		public_key      BLOB NOT NULL,
		sign_count      INTEGER NOT NULL DEFAULT 0 CHECK (sign_count >= 0),
		aaguid          TEXT,
		transports      TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(transports) AND json_type(transports) = 'array'),
		backup_eligible INTEGER NOT NULL DEFAULT 0 CHECK (backup_eligible IN (0,1)),
		label           TEXT NOT NULL DEFAULT '' CHECK (length(label) <= 80),
		created_at      INTEGER NOT NULL,
		last_used_at    INTEGER,
		revoked_at      INTEGER
	)`,
	`CREATE INDEX ix_webauthn_user ON webauthn_credentials(user_id, rp_id)`,
	`CREATE TRIGGER trg_webauthn_humans_only_ins BEFORE INSERT ON webauthn_credentials
		WHEN (SELECT account_type FROM users WHERE id = NEW.user_id) IS NOT 'human'
		BEGIN SELECT RAISE(ABORT, 'credentials are for human accounts only'); END`,
	`CREATE TRIGGER trg_webauthn_humans_only_upd BEFORE UPDATE OF user_id ON webauthn_credentials
		WHEN (SELECT account_type FROM users WHERE id = NEW.user_id) IS NOT 'human'
		BEGIN SELECT RAISE(ABORT, 'credentials are for human accounts only'); END`,
	`CREATE TRIGGER trg_webauthn_counter_monotonic BEFORE UPDATE OF sign_count ON webauthn_credentials
		WHEN NEW.sign_count < OLD.sign_count AND NEW.sign_count <> 0
		BEGIN SELECT RAISE(ABORT, 'authenticator counter went backwards'); END`,
	`CREATE TRIGGER trg_webauthn_revoked_final BEFORE UPDATE ON webauthn_credentials WHEN OLD.revoked_at IS NOT NULL
		BEGIN SELECT RAISE(ABORT, 'a revoked credential is final'); END`,

	// Guardrail: agents never get a password.
	`CREATE TABLE credentials (
		user_id    TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED,
		hash       TEXT NOT NULL CHECK (hash LIKE '$argon2id$%'),
		updated_at INTEGER NOT NULL
	)`,
	`CREATE TRIGGER trg_credentials_humans_only_ins BEFORE INSERT ON credentials
		WHEN (SELECT account_type FROM users WHERE id = NEW.user_id) IS NOT 'human'
		BEGIN SELECT RAISE(ABORT, 'credentials are for human accounts only'); END`,
	`CREATE TRIGGER trg_credentials_humans_only_upd BEFORE UPDATE ON credentials
		WHEN (SELECT account_type FROM users WHERE id = NEW.user_id) IS NOT 'human'
		BEGIN SELECT RAISE(ABORT, 'credentials are for human accounts only'); END`,

	`CREATE TABLE sessions (
		id_hash    TEXT PRIMARY KEY CHECK (length(id_hash) = 64),
		user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED,
		created_at INTEGER NOT NULL,
		expires_at INTEGER NOT NULL CHECK (expires_at > created_at)
	)`,
	`CREATE INDEX ix_sessions_expiry ON sessions(expires_at)`,
	`CREATE INDEX ix_sessions_user ON sessions(user_id)`,
	`CREATE TRIGGER trg_sessions_humans_only BEFORE INSERT ON sessions
		WHEN (SELECT account_type FROM users WHERE id = NEW.user_id) IS NOT 'human'
		BEGIN SELECT RAISE(ABORT, 'only people sign in'); END`,

	// The one adult person who owns this server (created by the host bootstrap command, recovered only by the host
	// break-glass command).
	`CREATE TABLE server_owner (
		singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
		user_id   TEXT NOT NULL REFERENCES users(id) DEFERRABLE INITIALLY DEFERRED
	)`,
	`CREATE TRIGGER trg_server_owner_adult_ins BEFORE INSERT ON server_owner
		WHEN (SELECT account_type <> 'human' OR is_minor FROM users WHERE id = NEW.user_id) IS NOT 0
		BEGIN SELECT RAISE(ABORT, 'the server owner must be an adult person'); END`,
	`CREATE TRIGGER trg_server_owner_adult_upd BEFORE UPDATE ON server_owner
		WHEN (SELECT account_type <> 'human' OR is_minor FROM users WHERE id = NEW.user_id) IS NOT 0
		BEGIN SELECT RAISE(ABORT, 'the server owner must be an adult person'); END`,
	`CREATE TRIGGER trg_server_owner_no_delete BEFORE DELETE ON server_owner
		BEGIN SELECT RAISE(ABORT, 'the server owner row is permanent'); END`,

	// Single-use secrets printed on the host terminal by skein-shim bootstrap-owner / recover-owner. Only the
	// SHA-256 is stored. A used, burned, superseded or cancelled secret can never change again.
	`CREATE TABLE host_secrets (
		id              TEXT PRIMARY KEY,
		purpose         TEXT NOT NULL CHECK (purpose IN ('bootstrap','recovery')),
		secret_hash     TEXT NOT NULL UNIQUE CHECK (length(secret_hash) = 64),
		target_user_id  TEXT REFERENCES users(id) DEFERRABLE INITIALLY DEFERRED,
		created_at      INTEGER NOT NULL,
		not_before      INTEGER NOT NULL,
		expires_at      INTEGER NOT NULL,
		consumed_at     INTEGER,
		outcome         TEXT CHECK (outcome IN ('used','burned','superseded','canceled')),
		failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_attempts BETWEEN 0 AND 5),
		CHECK (expires_at > not_before AND not_before >= created_at),
		CHECK ((consumed_at IS NULL) = (outcome IS NULL)),
		CHECK (purpose = 'bootstrap' OR target_user_id IS NOT NULL)
	)`,
	`CREATE INDEX ix_host_secrets_live ON host_secrets(purpose, consumed_at, expires_at)`,
	// At most one unconsumed secret per purpose: issuing a new one first marks the old one superseded.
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

	// ---------------------------------------------------------------- workspaces, roles, members
	`CREATE TABLE workspaces (
		id         TEXT PRIMARY KEY,
		name       TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 80),
		icon_color TEXT NOT NULL,
		owner_id   TEXT NOT NULL REFERENCES users(id) DEFERRABLE INITIALLY DEFERRED,
		template   TEXT
	)`,
	`CREATE TRIGGER trg_workspaces_owner_adult_ins BEFORE INSERT ON workspaces
		WHEN (SELECT account_type <> 'human' OR is_minor FROM users WHERE id = NEW.owner_id) IS NOT 0
		BEGIN SELECT RAISE(ABORT, 'a workspace owner must be an adult person'); END`,
	`CREATE TRIGGER trg_workspaces_owner_adult_upd BEFORE UPDATE OF owner_id ON workspaces
		WHEN (SELECT account_type <> 'human' OR is_minor FROM users WHERE id = NEW.owner_id) IS NOT 0
		BEGIN SELECT RAISE(ABORT, 'a workspace owner must be an adult person'); END`,

	`CREATE TABLE roles (
		id           TEXT PRIMARY KEY,
		workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED,
		name         TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 80),
		color        TEXT,
		position     INTEGER NOT NULL CHECK (position >= 0),
		hoist        INTEGER NOT NULL DEFAULT 0 CHECK (hoist IN (0,1)),
		scope        TEXT NOT NULL CHECK (scope IN ('any','human','agent'))
	)`,
	`CREATE INDEX ix_roles_workspace ON roles(workspace_id, position)`,
	// One row per permission bit a role grants (bit index into the catalogue, never a raw mask).
	`CREATE TABLE role_permissions (
		role_id TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED,
		bit     INTEGER NOT NULL CHECK (bit BETWEEN 0 AND 62),
		PRIMARY KEY (role_id, bit)
	) WITHOUT ROWID`,

	`CREATE TABLE members (
		workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED,
		user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED,
		joined_at    TEXT NOT NULL,
		PRIMARY KEY (workspace_id, user_id)
	) WITHOUT ROWID`,
	`CREATE INDEX ix_members_user ON members(user_id)`,
	`CREATE TABLE member_roles (
		workspace_id TEXT NOT NULL,
		user_id      TEXT NOT NULL,
		role_id      TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED,
		ord          INTEGER NOT NULL,
		PRIMARY KEY (workspace_id, user_id, role_id),
		FOREIGN KEY (workspace_id, user_id) REFERENCES members(workspace_id, user_id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED
	) WITHOUT ROWID`,
	`CREATE INDEX ix_member_roles_role ON member_roles(role_id)`,
	// A member can only hold roles of the same workspace.
	`CREATE TRIGGER trg_member_roles_same_workspace BEFORE INSERT ON member_roles
		WHEN (SELECT workspace_id FROM roles WHERE id = NEW.role_id) IS NOT NEW.workspace_id
		BEGIN SELECT RAISE(ABORT, 'a role belongs to another workspace'); END`,

	// ---------------------------------------------------------------- rooms and messages
	`CREATE TABLE channels (
		id           TEXT PRIMARY KEY,
		workspace_id TEXT REFERENCES workspaces(id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED,
		name         TEXT NOT NULL,
		kind         TEXT NOT NULL CHECK (kind IN ('text','category','dm')),
		parent_id    TEXT REFERENCES channels(id) ON DELETE SET NULL DEFERRABLE INITIALLY DEFERRED,
		position     INTEGER NOT NULL,
		topic        TEXT NOT NULL DEFAULT '',
		CHECK ((kind = 'dm') = (workspace_id IS NULL))
	)`,
	`CREATE INDEX ix_channels_workspace ON channels(workspace_id, position)`,
	`CREATE TABLE channel_recipients (
		channel_id TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED,
		user_id    TEXT NOT NULL REFERENCES users(id) DEFERRABLE INITIALLY DEFERRED,
		ord        INTEGER NOT NULL,
		PRIMARY KEY (channel_id, user_id)
	) WITHOUT ROWID`,
	`CREATE INDEX ix_channel_recipients_user ON channel_recipients(user_id)`,
	`CREATE TRIGGER trg_channel_recipients_dm_only BEFORE INSERT ON channel_recipients
		WHEN (SELECT kind FROM channels WHERE id = NEW.channel_id) IS NOT 'dm'
		BEGIN SELECT RAISE(ABORT, 'recipients are for direct chats only'); END`,
	`CREATE TABLE channel_agents (
		channel_id TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED,
		user_id    TEXT NOT NULL REFERENCES users(id) DEFERRABLE INITIALLY DEFERRED,
		ord        INTEGER NOT NULL,
		PRIMARY KEY (channel_id, user_id)
	) WITHOUT ROWID`,

	`CREATE TABLE messages (
		id          TEXT PRIMARY KEY,
		channel_id  TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED,
		seq         INTEGER NOT NULL,
		author_id   TEXT NOT NULL REFERENCES users(id) DEFERRABLE INITIALLY DEFERRED,
		content     TEXT NOT NULL,
		created_at  TEXT NOT NULL,
		streaming   INTEGER NOT NULL DEFAULT 0 CHECK (streaming IN (0,1)),
		kind        TEXT NOT NULL DEFAULT '',
		approval_id TEXT REFERENCES approvals(id) DEFERRABLE INITIALLY DEFERRED,
		job_id      TEXT REFERENCES jobs(id) DEFERRABLE INITIALLY DEFERRED,
		tool_calls  TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(tool_calls) AND json_type(tool_calls) = 'array'),
		UNIQUE (channel_id, seq)
	)`,
	`CREATE INDEX ix_messages_job ON messages(job_id) WHERE job_id IS NOT NULL`,

	// ---------------------------------------------------------------- approvals and jobs
	`CREATE TABLE approvals (
		id           TEXT PRIMARY KEY,
		workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED,
		channel_id   TEXT NOT NULL REFERENCES channels(id) DEFERRABLE INITIALLY DEFERRED,
		requester_id TEXT NOT NULL REFERENCES users(id) DEFERRABLE INITIALLY DEFERRED,
		approver_id  TEXT NOT NULL REFERENCES users(id) DEFERRABLE INITIALLY DEFERRED,
		summary      TEXT NOT NULL,
		reason       TEXT NOT NULL,
		status       TEXT NOT NULL CHECK (status IN ('pending','approved','denied','canceled')),
		created_at   TEXT NOT NULL,
		decided_at   TEXT,
		CHECK ((status = 'pending') = (decided_at IS NULL) OR status = 'canceled')
	)`,
	`CREATE INDEX ix_approvals_workspace ON approvals(workspace_id)`,
	`CREATE INDEX ix_approvals_approver ON approvals(approver_id, status)`,
	// A decision is final, and the request it decided can't be rewritten underneath it.
	`CREATE TRIGGER trg_approvals_decision_final BEFORE UPDATE ON approvals WHEN OLD.status <> 'pending'
		AND (NEW.status <> OLD.status OR NEW.decided_at IS NOT OLD.decided_at)
		BEGIN SELECT RAISE(ABORT, 'an approval decision is final'); END`,
	`CREATE TRIGGER trg_approvals_terms_fixed BEFORE UPDATE ON approvals
		WHEN NEW.workspace_id IS NOT OLD.workspace_id OR NEW.channel_id IS NOT OLD.channel_id OR NEW.requester_id IS NOT OLD.requester_id
			OR NEW.approver_id IS NOT OLD.approver_id OR NEW.summary IS NOT OLD.summary OR NEW.reason IS NOT OLD.reason
			OR NEW.created_at IS NOT OLD.created_at
		BEGIN SELECT RAISE(ABORT, 'approval terms are fixed'); END`,

	`CREATE TABLE jobs (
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
		created_at   TEXT NOT NULL,
		updated_at   TEXT NOT NULL,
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
	`CREATE INDEX ix_jobs_status ON jobs(status)`,
	`CREATE INDEX ix_jobs_workspace ON jobs(workspace_id)`,
	`CREATE INDEX ix_jobs_requester ON jobs(requested_by)`,
	`CREATE INDEX ix_jobs_channel ON jobs(channel_id)`,

	// ---------------------------------------------------------------- audit log (append-only, local cache of the
	// skeind hash chain from Gate 2 on)
	`CREATE TABLE audit_log (
		seq          INTEGER PRIMARY KEY AUTOINCREMENT,
		id           TEXT NOT NULL UNIQUE,
		workspace_id TEXT NOT NULL,
		actor_id     TEXT NOT NULL,
		action       TEXT NOT NULL,
		target       TEXT NOT NULL,
		detail       TEXT NOT NULL,
		outcome      TEXT NOT NULL CHECK (outcome IN ('allowed','blocked')),
		created_at   TEXT NOT NULL
	)`,
	`CREATE INDEX ix_audit_workspace ON audit_log(workspace_id, seq)`,
	// Guardrail 6 at the storage layer: the audit log is append-only, whatever the application code does.
	`CREATE TRIGGER trg_audit_log_no_update BEFORE UPDATE ON audit_log BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END`,
	`CREATE TRIGGER trg_audit_log_no_delete BEFORE DELETE ON audit_log BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END`,
	// Links a cache row to its skeind journal entry without updating audit_log (a row without a ref is pending
	// submission; see docs/specs/audit-journal-spec.md).
	`CREATE TABLE audit_journal_refs (
		audit_seq   INTEGER PRIMARY KEY REFERENCES audit_log(seq) DEFERRABLE INITIALLY DEFERRED,
		journal_id  TEXT    NOT NULL CHECK (length(journal_id) = 32),
		journal_seq INTEGER NOT NULL CHECK (journal_seq >= 1),
		entry_hash  TEXT    NOT NULL CHECK (length(entry_hash) = 64),
		acked_at    INTEGER NOT NULL,
		UNIQUE (journal_id, journal_seq)
	)`,
	`CREATE TRIGGER trg_audit_refs_no_update BEFORE UPDATE ON audit_journal_refs BEGIN SELECT RAISE(ABORT, 'audit_journal_refs is append-only'); END`,
	`CREATE TRIGGER trg_audit_refs_no_delete BEFORE DELETE ON audit_journal_refs BEGIN SELECT RAISE(ABORT, 'audit_journal_refs is append-only'); END`,

	// ---------------------------------------------------------------- invites and UI layout
	`CREATE TABLE invites (
		id           TEXT PRIMARY KEY,
		token_hash   TEXT NOT NULL UNIQUE CHECK (length(token_hash) = 64),
		workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED,
		created_by   TEXT NOT NULL REFERENCES users(id) DEFERRABLE INITIALLY DEFERRED,
		minor        INTEGER NOT NULL CHECK (minor IN (0,1)),
		guardian_id  TEXT REFERENCES users(id) DEFERRABLE INITIALLY DEFERRED,
		created_at   INTEGER NOT NULL,
		expires_at   INTEGER NOT NULL CHECK (expires_at > created_at),
		consumed_at  INTEGER,
		consumed_by  TEXT REFERENCES users(id) DEFERRABLE INITIALLY DEFERRED,
		CHECK (minor = 0 OR guardian_id IS NOT NULL),
		CHECK ((consumed_at IS NULL) = (consumed_by IS NULL))
	)`,
	`CREATE TRIGGER trg_invites_single_use BEFORE UPDATE ON invites WHEN OLD.consumed_at IS NOT NULL
		BEGIN SELECT RAISE(ABORT, 'an invite is single use'); END`,

	`CREATE TABLE layout (
		ord     INTEGER PRIMARY KEY,
		kind    TEXT NOT NULL CHECK (kind IN ('guild','folder')),
		item_id TEXT NOT NULL,
		name    TEXT NOT NULL DEFAULT '',
		color   TEXT,
		guilds  TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(guilds) AND json_type(guilds) = 'array')
	)`,
}

// Tables lists every v2 table (row-count checks in migration and restore tests).
var Tables = []string{"schema_migrations", "users", "agent_profiles", "credentials", "webauthn_credentials", "sessions", "server_owner", "host_secrets", "workspaces", "roles",
	"role_permissions", "members", "member_roles", "channels", "channel_recipients", "channel_agents", "messages", "approvals", "jobs",
	"audit_log", "audit_journal_refs", "invites", "layout"}

// schemaMigrationsDDL is the migration ledger (docs/specs/relational-schema.md section 3): append-only.
var schemaMigrationsDDL = []string{
	`CREATE TABLE IF NOT EXISTS schema_migrations (
		version     INTEGER PRIMARY KEY CHECK (version >= 1),
		name        TEXT    NOT NULL CHECK (length(name) BETWEEN 1 AND 80),
		sql_sha256  TEXT    NOT NULL CHECK (length(sql_sha256) = 64),
		app_version TEXT    NOT NULL,
		applied_at  INTEGER NOT NULL
	)`,
	`CREATE TRIGGER IF NOT EXISTS trg_schema_migrations_no_update BEFORE UPDATE ON schema_migrations
		BEGIN SELECT RAISE(ABORT, 'schema_migrations is append-only'); END`,
	`CREATE TRIGGER IF NOT EXISTS trg_schema_migrations_no_delete BEFORE DELETE ON schema_migrations
		BEGIN SELECT RAISE(ABORT, 'schema_migrations is append-only'); END`,
}
