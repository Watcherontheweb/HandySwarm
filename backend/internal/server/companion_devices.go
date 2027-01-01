package server

import (
	"crypto/ed25519"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"

	"skeinworks/shim/internal/store"
)

// ---------------------------------------------------------------- linked computers: live status, removal, offline parent code

const (
	offlineCodeAlgo       = "pbkdf2-sha256"
	offlineCodeIterations = 200000
	offlineCodePrefix     = "governess-offline-code-v1:"
)

// companionOfflineRecord is the signed hash record handed to the companion in its heartbeat reply.
type companionOfflineRecord struct {
	CompanionID string `json:"companion_id"`
	KidID       string `json:"kid_id"`
	Version     int64  `json:"version"`
	Algo        string `json:"algo"`
	Iterations  int    `json:"iterations"`
	Salt        string `json:"salt"`
	CodeHash    string `json:"code_hash"`
	Disabled    bool   `json:"disabled,omitempty"`
	UpdatedAt   string `json:"updated_at"`
	Signature   string `json:"signature"`
}

func companionSignOfflineRecord(priv ed25519.PrivateKey, r *companionOfflineRecord) error {
	raw, err := json.Marshal(struct {
		CompanionID string `json:"companion_id"`
		KidID       string `json:"kid_id"`
		Version     int64  `json:"version"`
		Algo        string `json:"algo"`
		Iterations  int    `json:"iterations"`
		Salt        string `json:"salt"`
		CodeHash    string `json:"code_hash"`
		Disabled    bool   `json:"disabled"`
		UpdatedAt   string `json:"updated_at"`
	}{r.CompanionID, r.KidID, r.Version, r.Algo, r.Iterations, r.Salt, r.CodeHash, r.Disabled, r.UpdatedAt})
	if err != nil {
		return err
	}
	c, err := companionCanonical(raw)
	if err != nil {
		return err
	}
	r.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, append([]byte(offlineCodePrefix), c...)))
	return nil
}

func companionOfflineRecordFor(db *store.DB, cid string) *companionOfflineRecord {
	c := db.CompanionOfflineCode(cid)
	if c == nil {
		return nil
	}
	priv, _, err := companionHubKeys(db, true)
	if err != nil {
		return nil
	}
	r := &companionOfflineRecord{CompanionID: c.CompanionID, KidID: c.KidID, Version: c.Version, Algo: c.Algo, Iterations: c.Iterations,
		Salt: c.Salt, CodeHash: c.CodeHash, Disabled: c.Disabled, UpdatedAt: c.UpdatedAt}
	if companionSignOfflineRecord(priv, r) != nil {
		return nil
	}
	return r
}

// companionDeviceFor finds a linked computer of this kid in this workspace.
func companionDeviceFor(db *store.DB, gid, kid, cid string) *store.CompanionDevice {
	for _, d := range db.CompanionDevicesForKid(gid, kid) {
		if d.ID == cid {
			return d
		}
	}
	return nil
}

// companionUnpairDevice is POST /api/guilds/{gid}/kids/{uid}/companion/devices/{cid}/unpair.
func (s *Server) companionUnpairDevice(r *http.Request, me string) (any, error) {
	gid, kid, cid := r.PathValue("gid"), r.PathValue("uid"), r.PathValue("cid")
	var out map[string]any
	err := s.update(me, func(t *tx) error {
		if err := companionParentCheck(t, gid, kid, me, "companion.unpair"); err != nil {
			return err
		}
		d := companionDeviceFor(t.db, gid, kid, cid)
		if d == nil {
			return fail(http.StatusNotFound, "Unknown linked computer")
		}
		if !d.Revoked {
			t.db.RevokeCompanionDevice(cid)
			t.audit(gid, "companion.unpair", kid, "Child's computer removed ("+d.Hostname+")", "allowed")
		}
		out = map[string]any{"companion_id": cid, "revoked": true}
		return nil
	})
	return out, err
}

// companionRotateOfflineCode is POST /api/guilds/{gid}/kids/{uid}/companion/devices/{cid}/offline-code.
// It creates or replaces the offline parent code. Only a salted hash is stored; the plaintext code is
// returned once in this response and is never logged or written anywhere else.
func (s *Server) companionRotateOfflineCode(r *http.Request, me string) (any, error) {
	gid, kid, cid := r.PathValue("gid"), r.PathValue("uid"), r.PathValue("cid")
	var out map[string]any
	err := s.update(me, func(t *tx) error {
		if err := companionParentCheck(t, gid, kid, me, "companion.offline_code"); err != nil {
			return err
		}
		d := companionDeviceFor(t.db, gid, kid, cid)
		if d == nil || d.Revoked {
			return fail(http.StatusNotFound, "Unknown linked computer")
		}
		n, err := rand.Int(rand.Reader, big.NewInt(100000000))
		if err != nil {
			return err
		}
		code := fmt.Sprintf("%08d", n.Int64())
		salt := make([]byte, 16)
		if _, err := rand.Read(salt); err != nil {
			return err
		}
		hash, err := pbkdf2.Key(sha256.New, code, salt, offlineCodeIterations, 32)
		if err != nil {
			return err
		}
		version := int64(1)
		if old := t.db.CompanionOfflineCode(cid); old != nil {
			version = old.Version + 1
		}
		now := t.db.NowISO()
		t.db.SetCompanionOfflineCode(&store.CompanionOfflineCode{CompanionID: cid, WorkspaceID: gid, KidID: kid, Version: version, Algo: offlineCodeAlgo,
			Iterations: offlineCodeIterations, Salt: base64.StdEncoding.EncodeToString(salt), CodeHash: base64.StdEncoding.EncodeToString(hash), CreatedBy: me, UpdatedAt: now})
		action := "created"
		if version > 1 {
			action = "replaced"
		}
		t.audit(gid, "companion.offline_code", kid, "Offline parent code "+action+" for a child's computer", "allowed")
		out = map[string]any{"companion_id": cid, "code": code, "version": version, "updated_at": now,
			"note": "Write this code down and keep it somewhere safe. It is shown only once."}
		return nil
	})
	return out, err
}
