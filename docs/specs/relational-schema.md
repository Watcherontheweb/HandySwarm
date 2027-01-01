# SkeinWorks M6 GUI: relational schema (GUI database)

Status: Gate 1 spec, updated for Gate 1F (migration 3, section 10) and for the Gate 3 cutover (migration 7, section
11, which is what fixes the table classes below). Describes the typed v2 schema as drafted in
`backend/internal/store/schema.go` plus the changes this spec requires (section 9, CHANGES-REQUESTED for the store
track). Sister specs: `conversational-job-spec.md` (skeind contract), `audit-journal-spec.md` (hash chain),
`gate3-sync.md` (node-to-node sync), `threat-model-gate3.md`. Paths are repo-relative or generic production paths.

## 1. Scope and authority

- This database belongs to the GUI process (`skein-shim`). It holds web-tier state only: accounts, credentials,
  sessions, workspaces, roles, members, rooms, messages, invites, layout, host secrets, the job/approval mirror and the
  audit cache.
- Up to Gate 3 the GUI database is authoritative for identities, memberships, roles and guardian links. From the Gate 3
  cutover, skeind is authoritative for those (conversational-job-spec section 3); the GUI rows become a mirror written
  only by the snapshot applier.
- Job, turn, lease, tool-execution and approval-decision state is owned by skeind from Gate 3; `jobs` and `approvals`
  here are then read-only mirrors.
- `audit_log` is a local append-only cache. The authority is the skeind journal.

### 1.1 Table classes (Gate 1F, fixed after migration 7)

Every table is marked **local**, **projection**, **content** or **archive**:

- **local** — the GUI is the authority; the data is app state and stays here.
- **projection** — the GUI row mirrors an authority held elsewhere. After migration 7 the authority tables are
  projections written only by the snapshot applier; the GUI never writes them.
- **content** — user conversation content that the GUI still owns and writes.
- **archive** — read-only. Pre-Gate-3 rows kept for reading, with no migration, no rewrite and no re-encryption. A
  write to an archive table is refused by the application.

Classes as they stand after migration 7:

| Table | Class | Notes |
|---|---|---|
| `users` | projection | skeind is authoritative; written only by the snapshot applier |
| `agent_profiles` | projection | skeind is authoritative |
| `credentials` | projection | skeind is authoritative |
| `webauthn_credentials` | projection | skeind is authoritative |
| `sessions` | local | stays local; the GUI owns the session row |
| `server_owner` | projection | skeind is authoritative |
| `host_secrets` | local | host-command state; GUI authority |
| `workspaces` | projection | skeind is authoritative |
| `roles` | projection | skeind is authoritative |
| `role_permissions` | projection | skeind is authoritative |
| `members` | projection | skeind is authoritative |
| `member_roles` | projection | skeind is authoritative |
| `channels` | content | conversation structure the GUI still writes |
| `channel_recipients` | content | conversation structure the GUI still writes |
| `channel_agents` | content | conversation structure the GUI still writes |
| `messages` | archive | read-only pre-Gate-3 archive; no migration, no write path |
| `jobs` | projection | skeind owns job state; read-only mirror |
| `approvals` | projection | skeind owns approval decisions; read-only mirror |
| `invites` | projection | skeind is authoritative |
| `layout` | local | UI preferences stay local |
| `audit_log` | local | append-only cache; the journal is the authority |
| `audit_journal_refs` | local | |
| `schema_migrations` | local | |
| `meta` | local | |

Rules that follow from those classes:

- A projection table has no GUI write path. The only writer is the snapshot applier, in one transaction, idempotent on
  the authority id.
- An archive table has no write path at all, not even from the applier. It is read for display and nothing else.
- A local table is never read as authority for anything the node decides.

## 2. Connection rules

File `/var/lib/skeinworks/gui/skein.db`, mode 0600, directory 0700, owned by the GUI service user. Pure-Go driver
(ncruces), `CGO_ENABLED=0`.

| Handle | Pool | DSN pragmas | Use |
|---|---|---|---|
| write | `SetMaxOpenConns(1)`, `SetMaxIdleConns(1)`, `SetConnMaxLifetime(0)` | `journal_mode(WAL)`, `busy_timeout(5000)`, `foreign_keys(1)`, `synchronous(FULL)`, `trusted_schema(0)`, `_txlock=immediate` | every `Store.Update`: one `BEGIN IMMEDIATE` transaction |
| read | `SetMaxOpenConns(4)` | `busy_timeout(5000)`, `foreign_keys(1)`, `query_only(1)`, `trusted_schema(0)` | every `Store.View`: one deferred read transaction = one WAL snapshot |

Rules:
- R1. Only the write handle writes. A write attempted in `View` returns `store.ErrReadOnly` (already in `db.go`);
  `query_only(1)` is the storage-level backstop.
- R2. At open the store asserts `PRAGMA journal_mode`='wal'`, `foreign_keys`=1, `busy_timeout`=5000 on both handles;
  any mismatch is a fatal start error.
- R3. Foreign keys are `DEFERRABLE INITIALLY DEFERRED` (checked at COMMIT). Every write transaction ends with COMMIT or
  ROLLBACK; there is no whole-database reload and no in-memory working set.
- R4. `SQLITE_BUSY` after busy_timeout is returned to the caller as a 503; it is never retried inside the transaction.
- R5. WAL checkpoints: default autocheckpoint (1000 pages); `PRAGMA wal_checkpoint(TRUNCATE)` after each migration and
  on clean shutdown.
- R6. `trusted_schema(0)` is safe for this schema: triggers use only `RAISE`, subqueries and JSON functions
  (innocuous).

## 3. Migration contract (forward-only)

```sql
CREATE TABLE schema_migrations (
  version     INTEGER PRIMARY KEY CHECK (version >= 1),
  name        TEXT    NOT NULL CHECK (length(name) BETWEEN 1 AND 80),
  sql_sha256  TEXT    NOT NULL CHECK (length(sql_sha256) = 64),  -- hex SHA-256 of the embedded migration text
  app_version TEXT    NOT NULL,
  applied_at  INTEGER NOT NULL                                   -- unix seconds
);
CREATE TRIGGER trg_schema_migrations_no_update BEFORE UPDATE ON schema_migrations
  BEGIN SELECT RAISE(ABORT, 'schema_migrations is append-only'); END;
CREATE TRIGGER trg_schema_migrations_no_delete BEFORE DELETE ON schema_migrations
  BEGIN SELECT RAISE(ABORT, 'schema_migrations is append-only'); END;
```

Versions: 1 = legacy id-plus-JSON-blob store (`internal/store/old`), 2 = typed relational schema (this document,
including section 9 if v2 has not shipped to any install; otherwise those changes are v3), 3 = Gate 1F changes
(section 10), 7 = Gate 3 cutover (section 11). `meta` keeps only the id counter (`key='seq'`); any legacy
`meta.schema_version` row is read once to detect v1 and is not written again.

Startup algorithm:
1. Open the write handle; create `schema_migrations` if absent (detect v1 by legacy tables).
2. `max(version)` greater than the highest embedded migration: refuse to start (downgrade protection), exit code 3.
3. For every recorded version, `sql_sha256` must equal the embedded migration hash: mismatch refuses start (tampered or
   edited migration).
4. For each pending version N in order:
   a. `VACUUM INTO '/var/lib/skeinworks/gui/backups/pre-v<N>-<unix>.db'`, fsync, chmod 0600.
   b. `BEGIN IMMEDIATE`; `PRAGMA defer_foreign_keys=ON`; apply migration N; for a backfill, compare
      `SELECT count(*)` per table against the source counts (every table in `store.Tables`); any difference: ROLLBACK.
   c. `PRAGMA foreign_key_check` returns no rows; `PRAGMA integrity_check` returns `ok`; else ROLLBACK.
   d. INSERT the `schema_migrations` row; COMMIT; `wal_checkpoint(TRUNCATE)`.
   e. Append audit event `store.migrated` (detail: from, to, backup file name, row counts).
5. A failed migration leaves the pre-migration backup and the untouched database; the process exits non-zero. No down
   migrations exist; recovery is restore-from-backup (section 8).

## 4. Accounts (as built, with section 9 additions marked NEW)

```sql
CREATE TABLE users (
  id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
  username TEXT NOT NULL UNIQUE COLLATE NOCASE CHECK (length(username) BETWEEN 1 AND 64),
  display_name TEXT NOT NULL CHECK (length(display_name) BETWEEN 1 AND 80),
  account_type TEXT NOT NULL CHECK (account_type IN ('human','agent')),
  avatar_color TEXT NOT NULL, status TEXT NOT NULL, activity TEXT,
  is_minor INTEGER NOT NULL DEFAULT 0 CHECK (is_minor IN (0,1)),
  guardian_id TEXT REFERENCES users(id) DEFERRABLE INITIALLY DEFERRED,
  owner_id    TEXT REFERENCES users(id) DEFERRABLE INITIALLY DEFERRED,
  CHECK (is_minor = 0 OR guardian_id IS NOT NULL),
  CHECK (account_type = 'agent' OR owner_id IS NULL),
  CHECK (account_type = 'human' OR (is_minor = 0 AND guardian_id IS NULL)),
  CHECK (guardian_id IS NULL OR guardian_id <> id),
  CHECK (owner_id IS NULL OR owner_id <> id)
);
-- NEW: every agent has an owning human (plan section 1).
--   CHECK (account_type = 'human' OR owner_id IS NOT NULL)   (added on the v2 table rebuild)
CREATE INDEX ix_users_owner ON users(owner_id);
CREATE INDEX ix_users_guardian ON users(guardian_id);

-- Immutable account_type.
CREATE TRIGGER trg_users_account_type_fixed BEFORE UPDATE OF account_type ON users
  WHEN NEW.account_type <> OLD.account_type BEGIN SELECT RAISE(ABORT, 'account_type is fixed'); END;
-- Guardian = adult human; agent owner = human.
CREATE TRIGGER trg_users_guardian_adult_ins BEFORE INSERT ON users WHEN NEW.guardian_id IS NOT NULL
  AND (SELECT account_type <> 'human' OR is_minor FROM users WHERE id = NEW.guardian_id)
  BEGIN SELECT RAISE(ABORT, 'a guardian must be an adult person'); END;
CREATE TRIGGER trg_users_guardian_adult_upd BEFORE UPDATE OF guardian_id ON users WHEN NEW.guardian_id IS NOT NULL
  AND (SELECT account_type <> 'human' OR is_minor FROM users WHERE id = NEW.guardian_id)
  BEGIN SELECT RAISE(ABORT, 'a guardian must be an adult person'); END;
CREATE TRIGGER trg_users_owner_human_ins BEFORE INSERT ON users WHEN NEW.owner_id IS NOT NULL
  AND (SELECT account_type FROM users WHERE id = NEW.owner_id) IS NOT 'human'
  BEGIN SELECT RAISE(ABORT, 'an agent is owned by a person'); END;
-- NEW
CREATE TRIGGER trg_users_owner_human_upd BEFORE UPDATE OF owner_id ON users WHEN NEW.owner_id IS NOT NULL
  AND (SELECT account_type FROM users WHERE id = NEW.owner_id) IS NOT 'human'
  BEGIN SELECT RAISE(ABORT, 'an agent is owned by a person'); END;
-- Owners stay adult.
CREATE TRIGGER trg_users_owner_stays_adult BEFORE UPDATE OF is_minor ON users WHEN NEW.is_minor = 1
  AND (EXISTS (SELECT 1 FROM workspaces WHERE owner_id = NEW.id) OR EXISTS (SELECT 1 FROM server_owner WHERE user_id = NEW.id))
  BEGIN SELECT RAISE(ABORT, 'an owner must be an adult person'); END;
-- NEW: a guardian of anyone stays adult.
CREATE TRIGGER trg_users_guardian_stays_adult BEFORE UPDATE OF is_minor ON users WHEN NEW.is_minor = 1
  AND EXISTS (SELECT 1 FROM users WHERE guardian_id = NEW.id)
  BEGIN SELECT RAISE(ABORT, 'a guardian must be an adult person'); END;

CREATE TABLE agent_profiles ( -- as built; agents only (trg_agent_profiles_agents_only)
  user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED,
  title TEXT NOT NULL, model TEXT NOT NULL,
  host TEXT NOT NULL,                       -- generic label only (worker-host-N), never a hostname or address
  context_window INTEGER NOT NULL CHECK (context_window >= 0),
  output_reservation INTEGER NOT NULL CHECK (output_reservation >= 0),
  context_used INTEGER NOT NULL CHECK (context_used >= 0),
  tools TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(tools) AND json_type(tools) = 'array'),
  current_job_id TEXT
);
-- NEW: CHECK (output_reservation <= context_window)
```

### 4.1 Human-only credentials

Three credential-bearing tables, each guarded on INSERT and UPDATE. Because `account_type` is immutable, an
INSERT/UPDATE guard is complete (no account can become an agent after the fact).

```sql
CREATE TABLE credentials (               -- passphrase (argon2id PHC string only)
  user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED,
  hash TEXT NOT NULL CHECK (hash LIKE '$argon2id$%'),
  updated_at INTEGER NOT NULL
);
-- trg_credentials_humans_only_ins / _upd:
--   WHEN (SELECT account_type FROM users WHERE id = NEW.user_id) IS NOT 'human' -> RAISE 'credentials are for human accounts only'

-- NEW (go-webauthn adopted at Gate 1; enrolment flows are wired at the gate that needs them).
CREATE TABLE webauthn_credentials (
  credential_id  TEXT PRIMARY KEY CHECK (length(credential_id) BETWEEN 16 AND 1366),  -- base64url
  user_id        TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED,
  rp_id          TEXT NOT NULL CHECK (length(rp_id) BETWEEN 1 AND 253),
  public_key     BLOB NOT NULL,               -- COSE key
  sign_count     INTEGER NOT NULL DEFAULT 0 CHECK (sign_count >= 0),
  aaguid         TEXT,
  transports     TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(transports) AND json_type(transports) = 'array'),
  backup_eligible INTEGER NOT NULL DEFAULT 0 CHECK (backup_eligible IN (0,1)),
  label          TEXT NOT NULL DEFAULT '' CHECK (length(label) <= 80),
  created_at     INTEGER NOT NULL,
  last_used_at   INTEGER,
  revoked_at     INTEGER
);
CREATE INDEX ix_webauthn_user ON webauthn_credentials(user_id, rp_id);
CREATE TRIGGER trg_webauthn_humans_only_ins BEFORE INSERT ON webauthn_credentials
  WHEN (SELECT account_type FROM users WHERE id = NEW.user_id) IS NOT 'human'
  BEGIN SELECT RAISE(ABORT, 'credentials are for human accounts only'); END;
CREATE TRIGGER trg_webauthn_humans_only_upd BEFORE UPDATE ON webauthn_credentials
  WHEN (SELECT account_type FROM users WHERE id = NEW.user_id) IS NOT 'human'
  BEGIN SELECT RAISE(ABORT, 'credentials are for human accounts only'); END;
CREATE TRIGGER trg_webauthn_counter_monotonic BEFORE UPDATE OF sign_count ON webauthn_credentials
  WHEN NEW.sign_count < OLD.sign_count AND NEW.sign_count <> 0
  BEGIN SELECT RAISE(ABORT, 'authenticator counter went backwards'); END;
CREATE TRIGGER trg_webauthn_revoked_final BEFORE UPDATE ON webauthn_credentials WHEN OLD.revoked_at IS NOT NULL
  BEGIN SELECT RAISE(ABORT, 'a revoked credential is final'); END;

CREATE TABLE sessions (                  -- as built; trg_sessions_humans_only on INSERT
  id_hash TEXT PRIMARY KEY CHECK (length(id_hash) = 64),   -- SHA-256 of the 256-bit cookie token
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL CHECK (expires_at > created_at)
);
-- NEW (migration 3): auth_method TEXT NOT NULL DEFAULT 'password'; device_id TEXT; shared_device INTEGER NOT NULL DEFAULT 1 (0 or 1); last_seen_at INTEGER; idle_expires_at INTEGER; session_pubkey TEXT; client_peer_id TEXT (time columns are Unix ms).
CREATE INDEX ix_sessions_expiry ON sessions(expires_at);
CREATE INDEX ix_sessions_user ON sessions(user_id);
```

## 5. Server owner, bootstrap and break-glass recovery secrets

```sql
CREATE TABLE server_owner (               -- as built; trg_server_owner_adult_ins / _upd
  singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
  user_id   TEXT NOT NULL REFERENCES users(id) DEFERRABLE INITIALLY DEFERRED
);
-- NEW
CREATE TRIGGER trg_server_owner_no_delete BEFORE DELETE ON server_owner
  BEGIN SELECT RAISE(ABORT, 'the server owner row is permanent'); END;

CREATE TABLE host_secrets (                -- as built, plus NEW constraints below
  id TEXT PRIMARY KEY,
  purpose TEXT NOT NULL CHECK (purpose IN ('bootstrap','recovery')),
  secret_hash TEXT NOT NULL UNIQUE CHECK (length(secret_hash) = 64),   -- SHA-256 hex of the 256-bit secret
  target_user_id TEXT REFERENCES users(id) DEFERRABLE INITIALLY DEFERRED,
  created_at INTEGER NOT NULL, not_before INTEGER NOT NULL, expires_at INTEGER NOT NULL,
  consumed_at INTEGER,
  outcome TEXT CHECK (outcome IN ('used','burned','superseded','canceled')),
  failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_attempts BETWEEN 0 AND 5),   -- NEW upper bound
  CHECK (expires_at > not_before AND not_before >= created_at),
  CHECK ((consumed_at IS NULL) = (outcome IS NULL)),
  CHECK (purpose = 'bootstrap' OR target_user_id IS NOT NULL)
);
CREATE INDEX ix_host_secrets_live ON host_secrets(purpose, consumed_at, expires_at);
-- NEW: at most one unconsumed secret per purpose; issuing a new one first marks the old one 'superseded'.
CREATE UNIQUE INDEX ux_host_secrets_one_live ON host_secrets(purpose) WHERE consumed_at IS NULL;
-- as built
CREATE TRIGGER trg_host_secrets_final BEFORE UPDATE ON host_secrets WHEN OLD.consumed_at IS NOT NULL
  BEGIN SELECT RAISE(ABORT, 'a consumed host secret is final'); END;
CREATE TRIGGER trg_host_secrets_fixed BEFORE UPDATE OF purpose, secret_hash, target_user_id, created_at, not_before, expires_at ON host_secrets
  BEGIN SELECT RAISE(ABORT, 'host secret terms are fixed'); END;
-- NEW
CREATE TRIGGER trg_host_secrets_no_delete BEFORE DELETE ON host_secrets
  BEGIN SELECT RAISE(ABORT, 'host secrets are retained'); END;
CREATE TRIGGER trg_host_secrets_target_adult BEFORE INSERT ON host_secrets WHEN NEW.target_user_id IS NOT NULL
  AND (SELECT account_type <> 'human' OR is_minor FROM users WHERE id = NEW.target_user_id) IS NOT 0
  BEGIN SELECT RAISE(ABORT, 'a host secret targets an adult person'); END;
CREATE TRIGGER trg_host_secrets_bootstrap_once BEFORE INSERT ON host_secrets WHEN NEW.purpose = 'bootstrap'
  AND EXISTS (SELECT 1 FROM server_owner)
  BEGIN SELECT RAISE(ABORT, 'the server already has an owner'); END;
```

Semantics (enforced in `cmd/skein-shim` and `server/authroutes.go`; the table encodes the invariants):

| | `bootstrap-owner` | `recover-owner` |
|---|---|---|
| Who | host command (terminal or SSH), GUI service user's file access | same |
| Precondition | no `server_owner` row and zero human accounts | `server_owner` exists; `target_user_id` = that owner |
| Secret | 256-bit random, printed once to the terminal (never logged, never in argv/env), stored as SHA-256 | same |
| `not_before` | = created_at | = created_at (no cooling-off; Gate 1F removed the waiting period) |
| `expires_at` | created_at + 900 s | not_before + 900 s |
| Side effects at issue | supersede any live bootstrap secret | in one transaction: supersede any live recovery secret, `DELETE FROM sessions` (all users), audit `recovery.secret_issued` |
| Redeem (web) | from any device; creates the owner human + first workspace + server_owner in the same transaction that marks `used` | only after not_before; replaces the owner's credentials (revokes all `webauthn_credentials`, deletes the `credentials` row), enrols new ones, marks `used` |
| Wrong secret | `failed_attempts += 1` on the single live secret (uncapped; no burn on wrong codes); plus the existing per-client limiter (`bootstrapIP`: 10 per 10 min, keyed on the real client identity per plan 4.4d) and a global limit of 30 redeem attempts per hour | same |
| Cancel | n/a | removed at Gate 1F: recovery has no cancel window; `recovery.canceled` no longer exists |

Lookup is by `secret_hash` with constant-time comparison of the full hash after fetch. Comparing a submitted secret
against a non-live row (expired, consumed) counts as a failed attempt against the live row. Expired unconsumed rows are
marked `burned` by the next issue or by the 10-minute pruner; wrong codes never burn (migration 3). No path creates a
minor-held owner (triggers `trg_host_secrets_target_adult`, `trg_server_owner_adult_*`). There is no email or
security-question reset.

A recovery sheet (off-box paper copy of the recovery secret) exists only for a solo admin or a sole highest-level
admin; this is a later gate and is not part of Gate 1F.

## 6. Workspaces, roles, rooms, jobs (as built, summary)

| Table | Key | Notes |
|---|---|---|
| `workspaces` | id | owner adult human (`trg_workspaces_owner_adult_ins/_upd`) |
| `roles` | id | `scope IN ('any','human','agent')`, `position >= 0`; ix(workspace_id, position) |
| `role_permissions` | (role_id, bit) | `bit BETWEEN 0 AND 62`; bit index into `internal/perms` catalogue (0..20 used), never a mask |
| `members`, `member_roles` | (workspace_id, user_id[, role_id]) | `trg_member_roles_same_workspace` |
| `channels` | id | `kind IN ('text','category','dm')`; `(kind='dm') = (workspace_id IS NULL)` |
| `channel_recipients`, `channel_agents` | (channel_id, user_id) | recipients only for dm |
| `messages` | id, UNIQUE(channel_id, seq) | tool_calls JSON array; archive after migration 7 |
| `approvals` | id | decision final (`trg_approvals_decision_final`), terms fixed; status enum gains `'expired'` (migration 3) |
| `jobs` | id | status enum incl. legacy `active`, `review` (seeded history only) |
| `invites` | id, UNIQUE token_hash | single use; minor invite names guardian |
| `layout` | ord | UI only |

Gate 3 (not Gate 1): `jobs` gains `skeind_job_id TEXT UNIQUE`, `fence INTEGER`, `idempotency_key TEXT UNIQUE`;
`approvals` gains `invocation_id`, `proposal_hash`, `risk TEXT CHECK (risk IN ('low','high'))`, `card_opened_at` as
mirror columns. skeind's copies are authoritative.

## 7. Audit cache (append-only)

```sql
CREATE TABLE audit_log (                    -- as built
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT NOT NULL UNIQUE,                  -- = gui_audit_id in the journal
  workspace_id TEXT NOT NULL, actor_id TEXT NOT NULL,
  action TEXT NOT NULL,                     -- journal event type, audit-journal-spec section 4
  target TEXT NOT NULL, detail TEXT NOT NULL,
  outcome TEXT NOT NULL CHECK (outcome IN ('allowed','blocked')),
  created_at TEXT NOT NULL
);
CREATE INDEX ix_audit_workspace ON audit_log(workspace_id, seq);
CREATE TRIGGER trg_audit_log_no_update BEFORE UPDATE ON audit_log BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER trg_audit_log_no_delete BEFORE DELETE ON audit_log BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;

-- NEW: link a cache row to its journal entry without updating audit_log.
CREATE TABLE audit_journal_refs (
  audit_seq   INTEGER PRIMARY KEY REFERENCES audit_log(seq) DEFERRABLE INITIALLY DEFERRED,
  journal_id  TEXT    NOT NULL CHECK (length(journal_id) = 32),
  journal_seq INTEGER NOT NULL CHECK (journal_seq >= 1),
  entry_hash  TEXT    NOT NULL CHECK (length(entry_hash) = 64),
  acked_at    INTEGER NOT NULL,
  UNIQUE (journal_id, journal_seq)
);
CREATE TRIGGER trg_audit_refs_no_update BEFORE UPDATE ON audit_journal_refs BEGIN SELECT RAISE(ABORT, 'audit_journal_refs is append-only'); END;
CREATE TRIGGER trg_audit_refs_no_delete BEFORE DELETE ON audit_journal_refs BEGIN SELECT RAISE(ABORT, 'audit_journal_refs is append-only'); END;
```

Outbox rule: a cache row without a ref is pending submission to skeind (`SELECT ... FROM audit_log a LEFT JOIN
audit_journal_refs r ON r.audit_seq=a.seq WHERE r.audit_seq IS NULL ORDER BY a.seq`). Before Gate 3 every row is
pending; at cutover the GUI submits them in `seq` order (idempotent on `id`). The triggers stop the application, not a
file-level attacker: tamper evidence comes from the journal hash chain and its off-box anchor.

## 8. Backup and restore test

Backup (scheduled daily, plus pre-migration): `VACUUM INTO` a temp file in `/var/lib/skeinworks/gui/backups/`, fsync
file and directory, rename to `skein-<unix>.db`, mode 0600, write a manifest `skein-<unix>.json` {schema_version,
sql_sha256 list, per-table row counts taken inside the same read snapshot, file SHA-256, audit max seq}. Retention: 7
daily, 4 weekly, 6 monthly. Optional encryption to an owner-held off-box key is OPEN.

Restore test (CI on every schema change; monthly self-check in the UI). Run against a scratch copy, never the live
file. Every gate must pass:

| # | Check | Pass |
|---|---|---|
| T1 | file SHA-256 | equals manifest |
| T2 | `PRAGMA integrity_check` | exactly `ok` |
| T3 | `PRAGMA foreign_key_check` | zero rows |
| T4 | `schema_migrations` | max(version) and every sql_sha256 equal the embedded set |
| T5 | object inventory | sorted (type, name, sql) of `sqlite_schema` hashes to the value embedded for that version (no missing or extra trigger/index/table) |
| T6 | row counts | equal manifest for every table in `store.Tables` |
| T7 | trigger probes (each must fail with the exact RAISE text, in a rolled-back transaction) | UPDATE users.account_type; INSERT credentials / webauthn_credentials / sessions for an agent; UPDATE and DELETE audit_log and audit_journal_refs; UPDATE consumed host_secrets; INSERT bootstrap secret when server_owner exists; set is_minor=1 on server owner and on a guardian; DELETE server_owner; agent without owner (CHECK); write to an archive table after migration 7 |
| T8 | positive probes (rolled back) | insert human + credential, agent with owner, session for human, all succeed |
| T9 | pragmas after open through the store | WAL, foreign_keys=1, busy_timeout=5000 |
| T10 | journal cross-check (Gate 3+) | `skein-journal verify --gui-db <copy>` exit 0 |
| T11 | app smoke | shim starts on the copy with a loopback test port, `GET /api/auth/session` 200, contract tests green |

Fail: backup marked bad in its manifest, owner banner, audit `backup.restore_test` outcome `blocked` with the failing
gate ids. Restore procedure: stop the GUI unit, move `skein.db`, `-wal`, `-shm` aside (keep), copy the backup in
(0600), run T2 to T9 on it in place, start; then run the journal verifier and expect possible audit-cache gaps after
the backup time (refetched from skeind).

## 9. CHANGES-REQUESTED (store track)

Items below are superseded by migration 3 (section 10) where they conflict.

1. Add `schema_migrations` + triggers and the startup algorithm (section 3); stop writing `meta.schema_version` (the
   in-progress `store/sqlite.go` still upserts it).
2. `users`: `CHECK (account_type='human' OR owner_id IS NOT NULL)`; triggers `trg_users_owner_human_upd`,
   `trg_users_guardian_stays_adult`.
3. `agent_profiles`: `CHECK (output_reservation <= context_window)`.
4. `webauthn_credentials` table + four triggers (section 4.1).
5. `server_owner`: no-delete trigger.
6. `host_secrets`: `ux_host_secrets_one_live`, triggers `_no_delete`, `_target_adult`, `_bootstrap_once`. Superseded by
   migration 3 (section 10): `failed_attempts` is uncapped and wrong codes never burn; burn only on expiry/prune.
7. `audit_journal_refs` table + triggers (section 7); add `audit_journal_refs`, `webauthn_credentials`,
   `schema_migrations` to `store.Tables`.
8. Read pool with `query_only(1)` and the single write connection are already in the in-progress `store/sqlite.go`;
   remaining change: `synchronous(FULL)` instead of NORMAL on the write handle, `trusted_schema(0)` on both, and the R2
   pragma assertions at open.

OPEN: backup encryption; whether `trusted_schema(0)` breaks any driver-registered function used in a trigger (none
today).

## 10. Migration 3 (Gate 1F)

Migration 3 is the only schema change allowed in Gate 1F (contract 4). It records:

1. `host_secrets.failed_attempts` is uncapped: the `CHECK (failed_attempts BETWEEN 0 AND 5)` bound is dropped (column
   stays `INTEGER NOT NULL DEFAULT 0`). Wrong codes increment `failed_attempts` only; they never burn.
   `outcome='burned'` is produced only when an unconsumed secret expires (pruner or next issue), never by a wrong code.
2. `approvals.status` enum gains `'expired'`.
3. `sessions` gains `auth_method` (default 'password'), `device_id`, `shared_device` (0 or 1, default 1),
   `last_seen_at`, `idle_expires_at`, `session_pubkey` and `client_peer_id` (time columns are Unix ms).
4. Every stored time column becomes INTEGER Unix milliseconds (existing second values multiplied by 1000). This
   includes `audit_log.created_at` (TEXT -> INTEGER). Wire/JSON time strings are unchanged (formatted at the edge).
5. Recovery has no waiting period (`not_before = created_at`) and no cancel window; `recovery.canceled` no longer
   exists; the `canceled` outcome remains in the `host_secrets.outcome` enum for rows written before migration 3 but no
   code path produces it.
6. A recovery sheet exists only for a solo admin or a sole highest-level admin (later gate; not Gate 1F).

## 11. Migration 7 (Gate 3 cutover)

Migration 7 is the Gate 3 cutover. It does not add tables; it fixes classes and adds mirror columns. After it, the
classes in section 1.1 are the ones in force.

1. Authority tables become **projections**: `users`, `agent_profiles`, `credentials`, `webauthn_credentials`,
   `server_owner`, `workspaces`, `roles`, `role_permissions`, `members`, `member_roles`, `invites`. The only writer is
   the snapshot applier, in one transaction, idempotent on the authority id. A GUI write path to any of them is a bug,
   not a fallback.
2. `jobs` and `approvals` stay read-only mirrors and gain the mirror columns listed in section 6
   (`skeind_job_id`, `fence`, `idempotency_key`; `invocation_id`, `proposal_hash`, `risk`, `card_opened_at`). skeind's
   copies are authoritative; the GUI never decides a job or an approval from these rows.
3. `messages` becomes an **archive**: read-only, no migration, no rewrite, no re-encryption. Pre-Gate-3 bodies stay
   where they are and are displayed as-is. New conversation content lives in the node's per-conversation content log
   (`gate3-sync.md` section 10), not here.
4. `channels`, `channel_recipients` and `channel_agents` stay **content**: the GUI still owns and writes them.
5. `sessions`, `host_secrets`, `layout`, `audit_log`, `audit_journal_refs`, `schema_migrations` and `meta` stay
   **local**.
6. The audit outbox drains: pending `audit_log` rows are submitted to skeind in `seq` order, idempotent on `id`, and
   `audit_journal_refs` rows are written as they are acknowledged.
7. No table is dropped and no column is removed. The cutover is additive plus a class change, so a pre-cutover backup
   still restores and the GUI can be pointed back at skeind without data loss.

Checks behind this section: `TestG3Docs_TableClasses` (every table in `store.Tables` carries exactly one of local,
projection, content, archive), `TestG3Docs_ArchiveReadOnly` (negative: a write to `messages` after migration 7 is
refused), `TestG3Docs_ProjectionNoGuiWrite` (negative: a GUI write to a projection table is refused).
