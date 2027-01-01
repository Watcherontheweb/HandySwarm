package store

// Migration 4 ("gate 2 prep: restrict"): every foreign key that points at a guarded table (users, workspaces,
// channels, roles, approvals, jobs and the rest) becomes ON DELETE RESTRICT ON UPDATE RESTRICT, so a bug can never
// silently delete rows through a cascade or null a column through SET NULL. SQLite cannot alter a foreign key in
// place, so each table is rebuilt: its rows are copied aside, the table is dropped and created again with the new
// foreign keys, the rows are copied back, and its indexes and triggers are recreated verbatim from migration 3.
// (No rename is used: renaming while another table is momentarily missing makes SQLite re-validate every trigger.)
// Columns, CHECKs and DEFERRABLE INITIALLY DEFERRED are unchanged. The runner (applyMigration) turns foreign key
// enforcement off for the rebuild, compares row counts and per-table digests before and after inside the same
// transaction, and runs foreign_key_check before COMMIT.
//
// This list is hashed into schema_migrations: never edit its text once shipped.
var migrateV4 = []string{
	// ---- messages
	`CREATE TABLE v4_keep_messages AS SELECT * FROM messages`,
	`DROP TABLE messages`,
	`CREATE TABLE messages (
		id          TEXT PRIMARY KEY,
		channel_id  TEXT NOT NULL REFERENCES channels(id) ON DELETE RESTRICT ON UPDATE RESTRICT DEFERRABLE INITIALLY DEFERRED,
		seq         INTEGER NOT NULL,
		author_id   TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT ON UPDATE RESTRICT DEFERRABLE INITIALLY DEFERRED,
		content     TEXT NOT NULL,
		created_at  INTEGER NOT NULL,
		streaming   INTEGER NOT NULL DEFAULT 0 CHECK (streaming IN (0,1)),
		kind        TEXT NOT NULL DEFAULT '',
		approval_id TEXT REFERENCES approvals(id) ON DELETE RESTRICT ON UPDATE RESTRICT DEFERRABLE INITIALLY DEFERRED,
		job_id      TEXT REFERENCES jobs(id) ON DELETE RESTRICT ON UPDATE RESTRICT DEFERRABLE INITIALLY DEFERRED,
		tool_calls  TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(tool_calls) AND json_type(tool_calls) = 'array'),
		UNIQUE (channel_id, seq)
	)`,
	`INSERT INTO messages(id, channel_id, seq, author_id, content, created_at, streaming, kind, approval_id, job_id, tool_calls) SELECT id, channel_id, seq, author_id, content, created_at, streaming, kind, approval_id, job_id, tool_calls FROM v4_keep_messages`,
	`DROP TABLE v4_keep_messages`,
	`CREATE INDEX ix_messages_job ON messages(job_id) WHERE job_id IS NOT NULL`,
	// ---- workspaces
	`CREATE TABLE v4_keep_workspaces AS SELECT * FROM workspaces`,
	`DROP TABLE workspaces`,
	`CREATE TABLE workspaces (
		id         TEXT PRIMARY KEY,
		name       TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 80),
		icon_color TEXT NOT NULL,
		owner_id   TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT ON UPDATE RESTRICT DEFERRABLE INITIALLY DEFERRED,
		template   TEXT
	)`,
	`INSERT INTO workspaces(id, name, icon_color, owner_id, template) SELECT id, name, icon_color, owner_id, template FROM v4_keep_workspaces`,
	`DROP TABLE v4_keep_workspaces`,
	`CREATE TRIGGER trg_workspaces_owner_adult_ins BEFORE INSERT ON workspaces
		WHEN (SELECT account_type <> 'human' OR is_minor FROM users WHERE id = NEW.owner_id) IS NOT 0
		BEGIN SELECT RAISE(ABORT, 'a workspace owner must be an adult person'); END`,
	`CREATE TRIGGER trg_workspaces_owner_adult_upd BEFORE UPDATE OF owner_id ON workspaces
		WHEN (SELECT account_type <> 'human' OR is_minor FROM users WHERE id = NEW.owner_id) IS NOT 0
		BEGIN SELECT RAISE(ABORT, 'a workspace owner must be an adult person'); END`,
	// ---- members
	`CREATE TABLE v4_keep_members AS SELECT * FROM members`,
	`DROP TABLE members`,
	`CREATE TABLE members (
		workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE RESTRICT ON UPDATE RESTRICT DEFERRABLE INITIALLY DEFERRED,
		user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT ON UPDATE RESTRICT DEFERRABLE INITIALLY DEFERRED,
		joined_at    INTEGER NOT NULL,
		PRIMARY KEY (workspace_id, user_id)
	) WITHOUT ROWID`,
	`INSERT INTO members(workspace_id, user_id, joined_at) SELECT workspace_id, user_id, joined_at FROM v4_keep_members`,
	`DROP TABLE v4_keep_members`,
	`CREATE INDEX ix_members_user ON members(user_id)`,
	// ---- member_roles
	`CREATE TABLE v4_keep_member_roles AS SELECT * FROM member_roles`,
	`DROP TABLE member_roles`,
	`CREATE TABLE member_roles (
		workspace_id TEXT NOT NULL,
		user_id      TEXT NOT NULL,
		role_id      TEXT NOT NULL REFERENCES roles(id) ON DELETE RESTRICT ON UPDATE RESTRICT DEFERRABLE INITIALLY DEFERRED,
		ord          INTEGER NOT NULL,
		PRIMARY KEY (workspace_id, user_id, role_id),
		FOREIGN KEY (workspace_id, user_id) REFERENCES members(workspace_id, user_id) ON DELETE RESTRICT ON UPDATE RESTRICT DEFERRABLE INITIALLY DEFERRED
	) WITHOUT ROWID`,
	`INSERT INTO member_roles(workspace_id, user_id, role_id, ord) SELECT workspace_id, user_id, role_id, ord FROM v4_keep_member_roles`,
	`DROP TABLE v4_keep_member_roles`,
	`CREATE INDEX ix_member_roles_role ON member_roles(role_id)`,
	`CREATE TRIGGER trg_member_roles_same_workspace BEFORE INSERT ON member_roles
		WHEN (SELECT workspace_id FROM roles WHERE id = NEW.role_id) IS NOT NEW.workspace_id
		BEGIN SELECT RAISE(ABORT, 'a role belongs to another workspace'); END`,
	// ---- channel_recipients
	`CREATE TABLE v4_keep_channel_recipients AS SELECT * FROM channel_recipients`,
	`DROP TABLE channel_recipients`,
	`CREATE TABLE channel_recipients (
		channel_id TEXT NOT NULL REFERENCES channels(id) ON DELETE RESTRICT ON UPDATE RESTRICT DEFERRABLE INITIALLY DEFERRED,
		user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT ON UPDATE RESTRICT DEFERRABLE INITIALLY DEFERRED,
		ord        INTEGER NOT NULL,
		PRIMARY KEY (channel_id, user_id)
	) WITHOUT ROWID`,
	`INSERT INTO channel_recipients(channel_id, user_id, ord) SELECT channel_id, user_id, ord FROM v4_keep_channel_recipients`,
	`DROP TABLE v4_keep_channel_recipients`,
	`CREATE INDEX ix_channel_recipients_user ON channel_recipients(user_id)`,
	`CREATE TRIGGER trg_channel_recipients_dm_only BEFORE INSERT ON channel_recipients
		WHEN (SELECT kind FROM channels WHERE id = NEW.channel_id) IS NOT 'dm'
		BEGIN SELECT RAISE(ABORT, 'recipients are for direct chats only'); END`,
	// ---- channel_agents
	`CREATE TABLE v4_keep_channel_agents AS SELECT * FROM channel_agents`,
	`DROP TABLE channel_agents`,
	`CREATE TABLE channel_agents (
		channel_id TEXT NOT NULL REFERENCES channels(id) ON DELETE RESTRICT ON UPDATE RESTRICT DEFERRABLE INITIALLY DEFERRED,
		user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT ON UPDATE RESTRICT DEFERRABLE INITIALLY DEFERRED,
		ord        INTEGER NOT NULL,
		PRIMARY KEY (channel_id, user_id)
	) WITHOUT ROWID`,
	`INSERT INTO channel_agents(channel_id, user_id, ord) SELECT channel_id, user_id, ord FROM v4_keep_channel_agents`,
	`DROP TABLE v4_keep_channel_agents`,
	// ---- channels
	`CREATE TABLE v4_keep_channels AS SELECT * FROM channels`,
	`DROP TABLE channels`,
	`CREATE TABLE channels (
		id           TEXT PRIMARY KEY,
		workspace_id TEXT REFERENCES workspaces(id) ON DELETE RESTRICT ON UPDATE RESTRICT DEFERRABLE INITIALLY DEFERRED,
		name         TEXT NOT NULL,
		kind         TEXT NOT NULL CHECK (kind IN ('text','category','dm')),
		parent_id    TEXT REFERENCES channels(id) ON DELETE RESTRICT ON UPDATE RESTRICT DEFERRABLE INITIALLY DEFERRED,
		position     INTEGER NOT NULL,
		topic        TEXT NOT NULL DEFAULT '',
		CHECK ((kind = 'dm') = (workspace_id IS NULL))
	)`,
	`INSERT INTO channels(id, workspace_id, name, kind, parent_id, position, topic) SELECT id, workspace_id, name, kind, parent_id, position, topic FROM v4_keep_channels`,
	`DROP TABLE v4_keep_channels`,
	`CREATE INDEX ix_channels_workspace ON channels(workspace_id, position)`,
	// ---- approvals
	`CREATE TABLE v4_keep_approvals AS SELECT * FROM approvals`,
	`DROP TABLE approvals`,
	`CREATE TABLE approvals (
		id           TEXT PRIMARY KEY,
		workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE RESTRICT ON UPDATE RESTRICT DEFERRABLE INITIALLY DEFERRED,
		channel_id   TEXT NOT NULL REFERENCES channels(id) ON DELETE RESTRICT ON UPDATE RESTRICT DEFERRABLE INITIALLY DEFERRED,
		requester_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT ON UPDATE RESTRICT DEFERRABLE INITIALLY DEFERRED,
		approver_id  TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT ON UPDATE RESTRICT DEFERRABLE INITIALLY DEFERRED,
		summary      TEXT NOT NULL,
		reason       TEXT NOT NULL,
		status       TEXT NOT NULL CHECK (status IN ('pending','approved','denied','canceled','expired')),
		created_at   INTEGER NOT NULL,
		decided_at   INTEGER,
		CHECK ((status = 'pending') = (decided_at IS NULL) OR status = 'canceled')
	)`,
	`INSERT INTO approvals(id, workspace_id, channel_id, requester_id, approver_id, summary, reason, status, created_at, decided_at) SELECT id, workspace_id, channel_id, requester_id, approver_id, summary, reason, status, created_at, decided_at FROM v4_keep_approvals`,
	`DROP TABLE v4_keep_approvals`,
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
	// ---- jobs
	`CREATE TABLE v4_keep_jobs AS SELECT * FROM jobs`,
	`DROP TABLE jobs`,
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
		created_at   INTEGER NOT NULL,
		updated_at   INTEGER NOT NULL,
		note         TEXT NOT NULL DEFAULT '',
		kind         TEXT NOT NULL DEFAULT '' CHECK (kind IN ('','mention','dm','job')),
		workspace_id TEXT,
		channel_id   TEXT REFERENCES channels(id) ON DELETE RESTRICT ON UPDATE RESTRICT DEFERRABLE INITIALLY DEFERRED,
		agent_id     TEXT REFERENCES users(id) ON DELETE RESTRICT ON UPDATE RESTRICT DEFERRABLE INITIALLY DEFERRED,
		prompt       TEXT NOT NULL DEFAULT '',
		plan         TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(plan) AND json_type(plan) = 'array'),
		need         INTEGER NOT NULL DEFAULT 0,
		grants       INTEGER NOT NULL DEFAULT 0,
		approval_id  TEXT REFERENCES approvals(id) ON DELETE RESTRICT ON UPDATE RESTRICT DEFERRABLE INITIALLY DEFERRED,
		approved_by  TEXT NOT NULL DEFAULT '',
		adapter      TEXT NOT NULL DEFAULT '',
		worker       TEXT NOT NULL DEFAULT '',
		message_id   TEXT,
		tool_calls   TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(tool_calls) AND json_type(tool_calls) = 'array'),
		output       TEXT NOT NULL DEFAULT '',
		history      TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(history) AND json_type(history) = 'array')
	)`,
	`INSERT INTO jobs(id, title, project, status, worker_id, requested_by, phase, progress, tokens_in, tokens_out, created_at, updated_at, note, kind, workspace_id, channel_id, agent_id, prompt, plan, need, grants, approval_id, approved_by, adapter, worker, message_id, tool_calls, output, history) SELECT id, title, project, status, worker_id, requested_by, phase, progress, tokens_in, tokens_out, created_at, updated_at, note, kind, workspace_id, channel_id, agent_id, prompt, plan, need, grants, approval_id, approved_by, adapter, worker, message_id, tool_calls, output, history FROM v4_keep_jobs`,
	`DROP TABLE v4_keep_jobs`,
	`CREATE INDEX ix_jobs_status ON jobs(status)`,
	`CREATE INDEX ix_jobs_workspace ON jobs(workspace_id)`,
	`CREATE INDEX ix_jobs_requester ON jobs(requested_by)`,
	`CREATE INDEX ix_jobs_channel ON jobs(channel_id)`,
	// ---- invites
	`CREATE TABLE v4_keep_invites AS SELECT * FROM invites`,
	`DROP TABLE invites`,
	`CREATE TABLE invites (
		id           TEXT PRIMARY KEY,
		token_hash   TEXT NOT NULL UNIQUE CHECK (length(token_hash) = 64),
		workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE RESTRICT ON UPDATE RESTRICT DEFERRABLE INITIALLY DEFERRED,
		created_by   TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT ON UPDATE RESTRICT DEFERRABLE INITIALLY DEFERRED,
		minor        INTEGER NOT NULL CHECK (minor IN (0,1)),
		guardian_id  TEXT REFERENCES users(id) ON DELETE RESTRICT ON UPDATE RESTRICT DEFERRABLE INITIALLY DEFERRED,
		created_at   INTEGER NOT NULL,
		expires_at   INTEGER NOT NULL CHECK (expires_at > created_at),
		consumed_at  INTEGER,
		consumed_by  TEXT REFERENCES users(id) ON DELETE RESTRICT ON UPDATE RESTRICT DEFERRABLE INITIALLY DEFERRED,
		CHECK (minor = 0 OR guardian_id IS NOT NULL),
		CHECK ((consumed_at IS NULL) = (consumed_by IS NULL))
	)`,
	`INSERT INTO invites(id, token_hash, workspace_id, created_by, minor, guardian_id, created_at, expires_at, consumed_at, consumed_by) SELECT id, token_hash, workspace_id, created_by, minor, guardian_id, created_at, expires_at, consumed_at, consumed_by FROM v4_keep_invites`,
	`DROP TABLE v4_keep_invites`,
	`CREATE TRIGGER trg_invites_single_use BEFORE UPDATE ON invites WHEN OLD.consumed_at IS NOT NULL
		BEGIN SELECT RAISE(ABORT, 'an invite is single use'); END`,
	// ---- agent_profiles
	`CREATE TABLE v4_keep_agent_profiles AS SELECT * FROM agent_profiles`,
	`DROP TABLE agent_profiles`,
	`CREATE TABLE agent_profiles (
		user_id            TEXT PRIMARY KEY REFERENCES users(id) ON DELETE RESTRICT ON UPDATE RESTRICT DEFERRABLE INITIALLY DEFERRED,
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
	`INSERT INTO agent_profiles(user_id, title, model, host, context_window, output_reservation, context_used, tools, current_job_id) SELECT user_id, title, model, host, context_window, output_reservation, context_used, tools, current_job_id FROM v4_keep_agent_profiles`,
	`DROP TABLE v4_keep_agent_profiles`,
	`CREATE TRIGGER trg_agent_profiles_agents_only BEFORE INSERT ON agent_profiles
		WHEN (SELECT account_type FROM users WHERE id = NEW.user_id) IS NOT 'agent'
		BEGIN SELECT RAISE(ABORT, 'agent profiles are for agent accounts only'); END`,
	// ---- sessions
	`CREATE TABLE v4_keep_sessions AS SELECT * FROM sessions`,
	`DROP TABLE sessions`,
	`CREATE TABLE sessions (
		id_hash    TEXT PRIMARY KEY CHECK (length(id_hash) = 64),
		user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT ON UPDATE RESTRICT DEFERRABLE INITIALLY DEFERRED,
		created_at INTEGER NOT NULL,
		expires_at INTEGER NOT NULL CHECK (expires_at > created_at)
	, auth_method TEXT NOT NULL DEFAULT 'password', device_id TEXT, shared_device INTEGER NOT NULL DEFAULT 1 CHECK (shared_device IN (0,1)), last_seen_at INTEGER, idle_expires_at INTEGER, session_pubkey TEXT, client_peer_id TEXT)`,
	`INSERT INTO sessions(id_hash, user_id, created_at, expires_at, auth_method, device_id, shared_device, last_seen_at, idle_expires_at, session_pubkey, client_peer_id) SELECT id_hash, user_id, created_at, expires_at, auth_method, device_id, shared_device, last_seen_at, idle_expires_at, session_pubkey, client_peer_id FROM v4_keep_sessions`,
	`DROP TABLE v4_keep_sessions`,
	`CREATE INDEX ix_sessions_expiry ON sessions(expires_at)`,
	`CREATE INDEX ix_sessions_user ON sessions(user_id)`,
	`CREATE TRIGGER trg_sessions_humans_only BEFORE INSERT ON sessions
		WHEN (SELECT account_type FROM users WHERE id = NEW.user_id) IS NOT 'human'
		BEGIN SELECT RAISE(ABORT, 'only people sign in'); END`,
	// ---- webauthn_credentials
	`CREATE TABLE v4_keep_webauthn_credentials AS SELECT * FROM webauthn_credentials`,
	`DROP TABLE webauthn_credentials`,
	`CREATE TABLE webauthn_credentials (
		credential_id   TEXT PRIMARY KEY CHECK (length(credential_id) BETWEEN 16 AND 1366),
		user_id         TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT ON UPDATE RESTRICT DEFERRABLE INITIALLY DEFERRED,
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
	`INSERT INTO webauthn_credentials(credential_id, user_id, rp_id, public_key, sign_count, aaguid, transports, backup_eligible, label, created_at, last_used_at, revoked_at) SELECT credential_id, user_id, rp_id, public_key, sign_count, aaguid, transports, backup_eligible, label, created_at, last_used_at, revoked_at FROM v4_keep_webauthn_credentials`,
	`DROP TABLE v4_keep_webauthn_credentials`,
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
	// ---- credentials
	`CREATE TABLE v4_keep_credentials AS SELECT * FROM credentials`,
	`DROP TABLE credentials`,
	`CREATE TABLE credentials (
		user_id    TEXT PRIMARY KEY REFERENCES users(id) ON DELETE RESTRICT ON UPDATE RESTRICT DEFERRABLE INITIALLY DEFERRED,
		hash       TEXT NOT NULL CHECK (hash LIKE '$argon2id$%'),
		updated_at INTEGER NOT NULL
	)`,
	`INSERT INTO credentials(user_id, hash, updated_at) SELECT user_id, hash, updated_at FROM v4_keep_credentials`,
	`DROP TABLE v4_keep_credentials`,
	`CREATE TRIGGER trg_credentials_humans_only_ins BEFORE INSERT ON credentials
		WHEN (SELECT account_type FROM users WHERE id = NEW.user_id) IS NOT 'human'
		BEGIN SELECT RAISE(ABORT, 'credentials are for human accounts only'); END`,
	`CREATE TRIGGER trg_credentials_humans_only_upd BEFORE UPDATE ON credentials
		WHEN (SELECT account_type FROM users WHERE id = NEW.user_id) IS NOT 'human'
		BEGIN SELECT RAISE(ABORT, 'credentials are for human accounts only'); END`,
	// ---- server_owner
	`CREATE TABLE v4_keep_server_owner AS SELECT * FROM server_owner`,
	`DROP TABLE server_owner`,
	`CREATE TABLE server_owner (
		singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
		user_id   TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT ON UPDATE RESTRICT DEFERRABLE INITIALLY DEFERRED
	)`,
	`INSERT INTO server_owner(singleton, user_id) SELECT singleton, user_id FROM v4_keep_server_owner`,
	`DROP TABLE v4_keep_server_owner`,
	`CREATE TRIGGER trg_server_owner_adult_ins BEFORE INSERT ON server_owner
		WHEN (SELECT account_type <> 'human' OR is_minor FROM users WHERE id = NEW.user_id) IS NOT 0
		BEGIN SELECT RAISE(ABORT, 'the server owner must be an adult person'); END`,
	`CREATE TRIGGER trg_server_owner_adult_upd BEFORE UPDATE ON server_owner
		WHEN (SELECT account_type <> 'human' OR is_minor FROM users WHERE id = NEW.user_id) IS NOT 0
		BEGIN SELECT RAISE(ABORT, 'the server owner must be an adult person'); END`,
	`CREATE TRIGGER trg_server_owner_no_delete BEFORE DELETE ON server_owner
		BEGIN SELECT RAISE(ABORT, 'the server owner row is permanent'); END`,
	// ---- layout
	`CREATE TABLE v4_keep_layout AS SELECT * FROM layout`,
	`DROP TABLE layout`,
	`CREATE TABLE layout (
		ord     INTEGER PRIMARY KEY,
		kind    TEXT NOT NULL CHECK (kind IN ('guild','folder')),
		item_id TEXT NOT NULL,
		name    TEXT NOT NULL DEFAULT '',
		color   TEXT,
		guilds  TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(guilds) AND json_type(guilds) = 'array')
	)`,
	`INSERT INTO layout(ord, kind, item_id, name, color, guilds) SELECT ord, kind, item_id, name, color, guilds FROM v4_keep_layout`,
	`DROP TABLE v4_keep_layout`,
	// ---- role_permissions
	`CREATE TABLE v4_keep_role_permissions AS SELECT * FROM role_permissions`,
	`DROP TABLE role_permissions`,
	`CREATE TABLE role_permissions (
		role_id TEXT NOT NULL REFERENCES roles(id) ON DELETE RESTRICT ON UPDATE RESTRICT DEFERRABLE INITIALLY DEFERRED,
		bit     INTEGER NOT NULL CHECK (bit BETWEEN 0 AND 62),
		PRIMARY KEY (role_id, bit)
	) WITHOUT ROWID`,
	`INSERT INTO role_permissions(role_id, bit) SELECT role_id, bit FROM v4_keep_role_permissions`,
	`DROP TABLE v4_keep_role_permissions`,
	// ---- roles
	`CREATE TABLE v4_keep_roles AS SELECT * FROM roles`,
	`DROP TABLE roles`,
	`CREATE TABLE roles (
		id           TEXT PRIMARY KEY,
		workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE RESTRICT ON UPDATE RESTRICT DEFERRABLE INITIALLY DEFERRED,
		name         TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 80),
		color        TEXT,
		position     INTEGER NOT NULL CHECK (position >= 0),
		hoist        INTEGER NOT NULL DEFAULT 0 CHECK (hoist IN (0,1)),
		scope        TEXT NOT NULL CHECK (scope IN ('any','human','agent'))
	)`,
	`INSERT INTO roles(id, workspace_id, name, color, position, hoist, scope) SELECT id, workspace_id, name, color, position, hoist, scope FROM v4_keep_roles`,
	`DROP TABLE v4_keep_roles`,
	`CREATE INDEX ix_roles_workspace ON roles(workspace_id, position)`,
	// ---- host_secrets
	`CREATE TABLE v4_keep_host_secrets AS SELECT * FROM host_secrets`,
	`DROP TABLE host_secrets`,
	`CREATE TABLE host_secrets (
		id              TEXT PRIMARY KEY,
		purpose         TEXT NOT NULL CHECK (purpose IN ('bootstrap','recovery')),
		secret_hash     TEXT NOT NULL UNIQUE CHECK (length(secret_hash) = 64),
		target_user_id  TEXT REFERENCES users(id) ON DELETE RESTRICT ON UPDATE RESTRICT DEFERRABLE INITIALLY DEFERRED,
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
	`INSERT INTO host_secrets(id, purpose, secret_hash, target_user_id, created_at, not_before, expires_at, consumed_at, outcome, failed_attempts) SELECT id, purpose, secret_hash, target_user_id, created_at, not_before, expires_at, consumed_at, outcome, failed_attempts FROM v4_keep_host_secrets`,
	`DROP TABLE v4_keep_host_secrets`,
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
}

// migrateV4Tables lists the tables migration 4 rebuilds, in the order it rebuilds them (also the order of the digest check).
var migrateV4Tables = []string{"messages", "workspaces", "members", "member_roles", "channel_recipients", "channel_agents", "channels", "approvals", "jobs", "invites", "agent_profiles", "sessions", "webauthn_credentials", "credentials", "server_owner", "layout", "role_permissions", "roles", "host_secrets"}
