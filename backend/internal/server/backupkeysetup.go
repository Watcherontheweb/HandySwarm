package server

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/node/sheet"
	"skeinworks/shim/internal/store"
)

// backupKey setup (first-run owner setup and General Settings).
//
// The backupKey words are generated here with the same word encoder the node's recovery uses (34 words from the
// 2048-word list, with a checksum), shown once to the owner, and confirmed by typing back three of them. Only a
// SHA-256 fingerprint of the confirmed words is kept on disk, so the words themselves are never stored.
//
// On an automatically initialized household, confirming the owner's first backup key also records its public
// keys in the node's security log. Later replacements retain the security log's existing authorization rules.

const backupKeyChecks = 3

type backupKeyPending struct {
	user    string
	words   []string
	checks  []int
	expires time.Time
}

type backupKeyRecord struct {
	Confirmed   bool   `json:"confirmed"`
	ConfirmedAt string `json:"confirmed_at,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	WordCount   int    `json:"word_count,omitempty"`
}

type backupKeyState struct {
	mu      sync.Mutex
	pending map[string]*backupKeyPending
	path    string
}

var backupKeys = &backupKeyState{pending: map[string]*backupKeyPending{}}

// SetBackupKeyStatePath tells the server where to keep the backupKey confirmation record (never the words).
func SetBackupKeyStatePath(p string) { backupKeys.path = p }

func (b *backupKeyState) load() backupKeyRecord {
	var rec backupKeyRecord
	if b.path == "" {
		return rec
	}
	raw, err := os.ReadFile(b.path)
	if err != nil {
		return rec
	}
	_ = json.Unmarshal(raw, &rec)
	return rec
}

func (b *backupKeyState) save(rec backupKeyRecord) error {
	if b.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(b.path), 0o700); err != nil {
		return err
	}
	raw, _ := json.Marshal(rec)
	return os.WriteFile(b.path, raw, 0o600)
}

func (s *Server) backupKeyOwnerOnly(me string) error {
	var err error
	_ = s.view(func(db *store.DB) error {
		u := db.User(me)
		if u == nil || u.AccountType != model.Human || u.IsMinor {
			err = fail(http.StatusForbidden, "Only the owner can manage the backup key")
		}
		return nil
	})
	return err
}

func randIndex(n int) int {
	var b [2]byte
	_, _ = rand.Read(b[:])
	return int(uint16(b[0])<<8|uint16(b[1])) % n
}

func (s *Server) backupKeyStatus(r *http.Request, me string) (any, error) {
	if err := s.backupKeyOwnerOnly(me); err != nil {
		return nil, err
	}
	backupKeys.mu.Lock()
	rec := backupKeys.load()
	backupKeys.mu.Unlock()
	linked := false
	if rec.Confirmed && rec.Fingerprint != "" {
		_ = s.view(func(db *store.DB) error {
			linked = linkedFingerprint(db) == rec.Fingerprint
			return nil
		})
	}
	return map[string]any{"confirmed": rec.Confirmed, "confirmed_at": rec.ConfirmedAt, "word_count": rec.WordCount, "linked_to_node": linked}, nil
}

func (s *Server) backupKeyGenerate(r *http.Request, me string) (any, error) {
	if err := s.backupKeyOwnerOnly(me); err != nil {
		return nil, err
	}
	if _, available := initialSheetAvailable(); available && !s.isBackupKeyOwner(me) {
		return nil, fail(http.StatusForbidden, "Only the owner can manage the backup key")
	}
	seed, err := sheet.NewSeed(rand.Reader)
	if err != nil {
		return nil, fail(http.StatusInternalServerError, "Could not create a backup key")
	}
	defer seed.Zero()
	var fp [8]byte
	if _, err := rand.Read(fp[:]); err != nil {
		return nil, fail(http.StatusInternalServerError, "Could not create a backup key")
	}
	words := sheet.Encode(seed, 1, fp)
	if info, available := initialSheetAvailable(); available {
		words = sheet.Encode(seed, info.Generation+1, sheet.HouseholdFingerprint(info.Household))
	}
	checks := []int{}
	for len(checks) < backupKeyChecks {
		i := randIndex(len(words))
		dup := false
		for _, c := range checks {
			if c == i {
				dup = true
			}
		}
		if !dup {
			checks = append(checks, i)
		}
	}
	for i := 0; i < len(checks); i++ {
		for j := i + 1; j < len(checks); j++ {
			if checks[j] < checks[i] {
				checks[i], checks[j] = checks[j], checks[i]
			}
		}
	}
	var idb [12]byte
	_, _ = rand.Read(idb[:])
	id := hex.EncodeToString(idb[:])
	backupKeys.mu.Lock()
	now := time.Now()
	for k, p := range backupKeys.pending {
		if now.After(p.expires) || p.user == me {
			delete(backupKeys.pending, k)
		}
	}
	backupKeys.pending[id] = &backupKeyPending{user: me, words: words, checks: checks, expires: now.Add(30 * time.Minute)}
	backupKeys.mu.Unlock()
	positions := make([]int, len(checks))
	for i, c := range checks {
		positions[i] = c + 1 // 1-based for people
	}
	return map[string]any{"id": id, "words": words, "check_positions": positions}, nil
}

func (s *Server) backupKeyConfirm(r *http.Request, me string) (any, error) {
	if err := s.backupKeyOwnerOnly(me); err != nil {
		return nil, err
	}
	var body struct {
		ID      string   `json:"id"`
		Answers []string `json:"answers"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	backupKeys.mu.Lock()
	defer backupKeys.mu.Unlock()
	p := backupKeys.pending[body.ID]
	if p == nil || p.user != me || time.Now().After(p.expires) {
		return nil, fail(http.StatusBadRequest, "That backup key is no longer waiting for confirmation. Generate a new one.")
	}
	if len(body.Answers) != len(p.checks) {
		return nil, fail(http.StatusBadRequest, "Type the requested words from your backup key")
	}
	for i, c := range p.checks {
		got := strings.ToLower(strings.TrimSpace(body.Answers[i]))
		if subtle.ConstantTimeCompare([]byte(got), []byte(p.words[c])) != 1 {
			return nil, fail(http.StatusBadRequest, "Those words do not match your backup key. Check your written copy and try again.")
		}
	}
	sum := sha256.Sum256([]byte(strings.Join(p.words, " ")))
	rec := backupKeyRecord{Confirmed: true, ConfirmedAt: time.Now().UTC().Format(time.RFC3339), Fingerprint: hex.EncodeToString(sum[:8]), WordCount: len(p.words)}
	_, available := initialSheetAvailable()
	if available && !s.isBackupKeyOwner(me) {
		return nil, fail(http.StatusForbidden, "Only the owner can manage the backup key")
	}
	delete(backupKeys.pending, body.ID)
	if err := backupKeys.save(rec); err != nil {
		return nil, fail(http.StatusInternalServerError, "Could not save the backup key confirmation")
	}
	defer clear(p.words)
	if nodeSheetInfo == nil || !s.isBackupKeyOwner(me) {
		return map[string]any{"confirmed": true, "linked_to_node": false}, nil
	}
	// Only the initial automatic key can be enrolled here.
	result, err := s.ensureBackupKeyLinked(me, p.words, rec, true)
	if err != nil {
		return map[string]any{"confirmed": true, "linked_to_node": false, "reason": "Your Backup key is confirmed, but the security log could not be reached. Enter your words below to link it."}, nil
	}
	out := map[string]any{"confirmed": true, "linked_to_node": false}
	if m, ok := result.(map[string]any); ok {
		out["linked_to_node"] = m["linked_to_node"]
		if reason, ok := m["reason"]; ok {
			out["reason"] = reason
		}
	}
	return out, nil
}
