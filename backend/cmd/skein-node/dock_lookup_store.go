package main

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"

	"skeinworks/shim/internal/node/egressproxy"

	_ "skeinworks/shim/internal/sqlitedrv" // pure-Go SQLite: CGO_ENABLED=0 builds work
)

// lookupGrantStore keeps active sandbox lookup grants in a small SQLite
// database in the node's state directory (<state>/dock/lookup-grants.db), so
// an adult administrator's allowance survives a node restart. Only the grant
// itself is stored (task id, websites, limits); no secrets.
type lookupGrantStore struct {
	mu sync.Mutex
	db *sql.DB
}

func openLookupGrantStore(stateDir string) (*lookupGrantStore, error) {
	dir := filepath.Join(stateDir, "dock")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite3", filepath.Join(dir, "lookup-grants.db")+"?_pragma=busy_timeout(5000)&_pragma=synchronous(FULL)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS lookup_grants (
		task_id TEXT PRIMARY KEY,
		domains TEXT NOT NULL,
		search INTEGER NOT NULL DEFAULT 0,
		max_bytes INTEGER NOT NULL,
		max_requests INTEGER NOT NULL,
		granted_by TEXT NOT NULL DEFAULT '',
		granted_at TEXT NOT NULL DEFAULT ''
	)`); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &lookupGrantStore{db: db}, nil
}

func (s *lookupGrantStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *lookupGrantStore) Save(g egressproxy.Grant, by string) error {
	if s == nil {
		return nil
	}
	doms, err := json.Marshal(g.Domains)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err = s.db.Exec(`INSERT INTO lookup_grants(task_id, domains, search, max_bytes, max_requests, granted_by, granted_at)
		VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(task_id) DO UPDATE SET domains=excluded.domains, search=excluded.search,
		max_bytes=excluded.max_bytes, max_requests=excluded.max_requests, granted_by=excluded.granted_by, granted_at=excluded.granted_at`,
		g.TaskID, string(doms), g.Search, g.MaxBytes, g.MaxRequests, by, time.Now().UTC().Format(time.RFC3339))
	return err
}

func (s *lookupGrantStore) Delete(taskID string) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`DELETE FROM lookup_grants WHERE task_id = ?`, taskID)
	return err
}

func (s *lookupGrantStore) List() ([]egressproxy.Grant, error) {
	if s == nil {
		return nil, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(`SELECT task_id, domains, search, max_bytes, max_requests FROM lookup_grants ORDER BY task_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []egressproxy.Grant
	for rows.Next() {
		var g egressproxy.Grant
		var doms string
		if err := rows.Scan(&g.TaskID, &doms, &g.Search, &g.MaxBytes, &g.MaxRequests); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(doms), &g.Domains); err != nil {
			continue
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// openLookupGrants opens the grant store for this node's state directory and
// puts every saved grant back into the egress proxy.
func (d *dockWiring) openLookupGrants(stateDir string) {
	if d == nil || stateDir == "" {
		return
	}
	s, err := openLookupGrantStore(stateDir)
	if err != nil {
		return
	}
	d.lookupStore = s
	m := d.egressManager()
	if m == nil {
		return
	}
	grants, err := s.List()
	if err != nil {
		return
	}
	for _, g := range grants {
		if d.instances != nil {
			if _, ok := d.instances.Get(g.TaskID); !ok {
				// The agent was removed; its saved allowance goes with it.
				_ = s.Delete(g.TaskID)
				continue
			}
		}
		_ = m.Grant(g, egressproxy.Principal{ID: "saved-lookup-grant", Kind: egressproxy.KindUser, Signed: true})
	}
}

// forgetLookupGrant drops an agent's lookup allowance from the proxy and the
// store (used when the agent itself is removed).
func (d *dockWiring) forgetLookupGrant(id string) {
	if m := d.egressManager(); m != nil {
		m.RevokeGrant(id)
	}
	if d.lookupStore != nil {
		_ = d.lookupStore.Delete(id)
	}
}
