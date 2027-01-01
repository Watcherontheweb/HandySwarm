package store

// The GUI's read-only users mirror (plan 3.9, 0.5 item 3). The node owns the principals; the GUI keeps users,
// server_owner and devices only so that set B rows can hold foreign keys to them and show names. The mirror is
// written only here, inside WithApplyLock, from the node's feed, and it is never consulted for authorization.
// Principals are never deleted, only given another status, so the RESTRICT foreign keys of set B never block it.

import (
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"unicode/utf8"
)

const (
	// mirrorPosKey is the meta key holding the node fold position the mirror was last applied at.
	mirrorPosKey = "mirror_pos"
	// mirrorAvatarColor is the avatar colour of a principal the GUI first learns about from the feed.
	mirrorAvatarColor = "#6b7280"
	maxDisplayName    = 80
)

var (
	// ErrMirrorBehind: the mirror has not yet applied the node position a writer needs. It is retryable: the
	// caller answers 503 and never attempts the insert, so the foreign key is never bypassed.
	ErrMirrorBehind = errors.New("store: users mirror is behind the node position")
	// ErrMirrorBackwards: a batch for an older position than the mirror holds. The mirror never moves back.
	ErrMirrorBackwards = errors.New("store: mirror batch is older than the mirror")
	// ErrMirrorBatch: a batch the mirror cannot apply. Nothing of it is applied.
	ErrMirrorBatch = errors.New("store: unusable mirror batch")
)

// MirrorPrincipal is one principal as the node's feed reports it. Only non-secret columns exist here.
type MirrorPrincipal struct {
	ID          string
	AccountType string
	DisplayName string
	Rank        string
	Status      string
}

// MirrorDevice is one device as the node's feed reports it. TailnetID is the tailnet stable node id the node bound
// the device to (G2-54); "" when it has none.
type MirrorDevice struct {
	NodeID    string
	Tier      string
	Status    string
	TailnetID string
}

// FeedBatch is what one read of the node's feed yields.
type FeedBatch struct {
	Principals    []MirrorPrincipal
	Devices       []MirrorDevice
	ServerOwnerID string
}

// Mirror applies feed batches to the users mirror.
type Mirror struct{ s *SQLite }

// NewMirror returns the mirror of s.
func NewMirror(s *SQLite) *Mirror { return &Mirror{s: s} }

// MirrorPos is the node fold position the mirror last applied; 0 when nothing was applied or it cannot be read,
// so a reader error only ever makes a writer wait.
func (m *Mirror) MirrorPos() uint64 {
	var pos uint64
	if err := m.s.View(func(db *DB) error {
		var e error
		pos, e = db.mirrorPos()
		return e
	}); err != nil {
		return 0
	}
	return pos
}

func (db *DB) mirrorPos() (uint64, error) {
	var v string
	err := db.tx.QueryRow("SELECT value FROM meta WHERE key = ?", mirrorPosKey).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(v, 10, 64)
}

// RequireMirrorAt returns ErrMirrorBehind while the mirror is below pos, the fold position the node returned for
// the creation of an id the caller is about to reference. Call it in the same transaction as the insert.
func (db *DB) RequireMirrorAt(pos uint64) error {
	cur, err := db.mirrorPos()
	if err != nil {
		return fmt.Errorf("store: reading the mirror position: %w", err)
	}
	if cur < pos {
		return ErrMirrorBehind
	}
	return nil
}

// RequireMirrorAt is RequireMirrorAt in its own read transaction.
func (s *SQLite) RequireMirrorAt(pos uint64) error {
	return s.View(func(db *DB) error { return db.RequireMirrorAt(pos) })
}

// Apply writes batch into the mirror and records pos, in one transaction under the apply lock. A repeated batch
// changes nothing; a batch for an older position is refused; a batch that fails any check applies nothing.
// Principals missing from the batch are left as they are (never deleted).
func (m *Mirror) Apply(batch FeedBatch, pos uint64) error {
	if err := checkBatch(batch); err != nil {
		return err
	}
	return m.s.WithApplyLock(func(db *DB) error {
		cur, err := db.mirrorPos()
		if err != nil {
			return err
		}
		if pos < cur {
			return ErrMirrorBackwards
		}
		// People first, so an agent's owner and the server owner exist when they are referenced.
		for _, pass := range []string{"human", "agent"} {
			for _, p := range batch.Principals {
				if p.AccountType != pass {
					continue
				}
				if err := db.mirrorPrincipal(p, batch.ServerOwnerID); err != nil {
					return err
				}
			}
		}
		if batch.ServerOwnerID != "" {
			if _, err := db.tx.Exec("INSERT INTO server_owner(singleton, user_id) VALUES (1, ?) "+
				"ON CONFLICT(singleton) DO UPDATE SET user_id = excluded.user_id WHERE user_id <> excluded.user_id",
				batch.ServerOwnerID); err != nil {
				return fmt.Errorf("%w: server owner: %v", ErrMirrorBatch, err)
			}
		}
		hasTailnet, err := db.devicesHaveTailnetID()
		if err != nil {
			return err
		}
		for _, d := range batch.Devices {
			// The node's feed is the truth, so a device it reports without an id is unbound here too. A database that
			// has not been through the set A import has no tailnet column yet (migration 7 comes with the import): its
			// devices are written as before and nobody resolves by tailnet id there.
			q, args := "INSERT INTO devices(node_id, tier, status) VALUES (?, ?, ?) "+
				"ON CONFLICT(node_id) DO UPDATE SET tier = excluded.tier, status = excluded.status "+
				"WHERE tier <> excluded.tier OR status <> excluded.status",
				[]any{d.NodeID, d.Tier, d.Status}
			if hasTailnet {
				q = "INSERT INTO devices(node_id, tier, status, tailnet_id) VALUES (?, ?, ?, ?) " +
					"ON CONFLICT(node_id) DO UPDATE SET tier = excluded.tier, status = excluded.status, tailnet_id = excluded.tailnet_id " +
					"WHERE tier <> excluded.tier OR status <> excluded.status OR tailnet_id <> excluded.tailnet_id"
				args = append(args, d.TailnetID)
			}
			if _, err := db.tx.Exec(q, args...); err != nil {
				return fmt.Errorf("%w: device: %v", ErrMirrorBatch, err)
			}
		}
		if _, err := db.tx.Exec("INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
			mirrorPosKey, strconv.FormatUint(pos, 10)); err != nil {
			return err
		}
		return nil
	})
}

func checkBatch(b FeedBatch) error {
	hasAgent := false
	for _, p := range b.Principals {
		if p.ID == "" || len(p.ID) > 64 || p.Status == "" {
			return fmt.Errorf("%w: principal id or status", ErrMirrorBatch)
		}
		switch p.AccountType {
		case "human":
		case "agent":
			hasAgent = true
		default:
			return fmt.Errorf("%w: account type", ErrMirrorBatch)
		}
	}
	if hasAgent && b.ServerOwnerID == "" {
		return fmt.Errorf("%w: an agent needs the server owner as its owner", ErrMirrorBatch)
	}
	for _, d := range b.Devices {
		if d.NodeID == "" || d.Tier == "" || d.Status == "" {
			return fmt.Errorf("%w: device", ErrMirrorBatch)
		}
		if d.TailnetID != "" && !validTailnetID(d.TailnetID) {
			return fmt.Errorf("%w: device tailnet id", ErrMirrorBatch)
		}
	}
	return nil
}

// validTailnetID is the node fold's rule for a bindable tailnet id (fold.ValidTailnetID): printable ASCII without
// spaces, 1 to 128 bytes.
func validTailnetID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for i := 0; i < len(id); i++ {
		if c := id[i]; c <= ' ' || c >= 0x7f {
			return false
		}
	}
	return true
}

// devicesHaveTailnetID reports whether the devices table has the tailnet_id column (migration 7).
func (db *DB) devicesHaveTailnetID() (bool, error) {
	var n int
	err := db.tx.QueryRow("SELECT count(*) FROM pragma_table_info('devices') WHERE name = 'tailnet_id'").Scan(&n)
	return n > 0, err
}

// DevicesByTailnetID returns every mirrored device bound to the tailnet id, in node id order; an empty id and a
// database without the column match nothing. The caller decides what one row, none or several mean: it must refuse
// anything but exactly one active device.
func (s *SQLite) DevicesByTailnetID(id string) ([]MirrorDevice, error) {
	if id == "" {
		return nil, nil
	}
	var out []MirrorDevice
	err := s.View(func(db *DB) error {
		ok, err := db.devicesHaveTailnetID()
		if err != nil || !ok {
			return err
		}
		rows, err := db.tx.Query("SELECT node_id, tier, status, tailnet_id FROM devices WHERE tailnet_id = ? ORDER BY node_id", id)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d MirrorDevice
			if err := rows.Scan(&d.NodeID, &d.Tier, &d.Status, &d.TailnetID); err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	return out, err
}

// usableName reports whether a feed name can be shown: not empty and at most maxDisplayName runes.
func usableName(name string) bool {
	return name != "" && utf8.RuneCountInString(name) <= maxDisplayName
}

// mirrorPrincipal inserts or updates one principal. The id doubles as the username of a principal the GUI first
// learns about from the feed; a node-created agent is owned by the server owner. An existing row keeps its
// username, avatar, minor flag, guardian and owner; only the status and, when the feed has a usable one, the
// display name follow the node, and the account type must match (it is fixed).
func (db *DB) mirrorPrincipal(p MirrorPrincipal, serverOwner string) error {
	name := p.DisplayName
	if !usableName(name) {
		name = p.ID
	}
	var have string
	err := db.tx.QueryRow("SELECT account_type FROM users WHERE id = ?", p.ID).Scan(&have)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		var owner any
		if p.AccountType == "agent" {
			owner = serverOwner
		}
		if _, err := db.tx.Exec("INSERT INTO users(id, username, display_name, account_type, avatar_color, status, is_minor, owner_id) "+
			"VALUES (?, ?, ?, ?, ?, ?, 0, ?)", p.ID, p.ID, name, p.AccountType, mirrorAvatarColor, p.Status, owner); err != nil {
			return fmt.Errorf("%w: principal: %v", ErrMirrorBatch, err)
		}
		return nil
	case err != nil:
		return err
	}
	if have != p.AccountType {
		return fmt.Errorf("%w: account type of an existing principal cannot change", ErrMirrorBatch)
	}
	if !usableName(p.DisplayName) {
		// no usable name from the feed: the name the GUI already shows stays
		if _, err := db.tx.Exec("UPDATE users SET status = ? WHERE id = ? AND status <> ?", p.Status, p.ID, p.Status); err != nil {
			return fmt.Errorf("%w: principal: %v", ErrMirrorBatch, err)
		}
		return nil
	}
	if _, err := db.tx.Exec("UPDATE users SET display_name = ?, status = ? WHERE id = ? AND (display_name <> ? OR status <> ?)",
		name, p.Status, p.ID, name, p.Status); err != nil {
		return fmt.Errorf("%w: principal: %v", ErrMirrorBatch, err)
	}
	return nil
}
