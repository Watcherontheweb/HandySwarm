package server

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"net/http"

	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/sheet"
	"skeinworks/shim/internal/store"
)

var nodeEnrollInitialSheet func(fold.SheetSpec, ed25519.PrivateKey) error

// SetNodeInitialSheetEnrollment wires the one-time registration of the owner's
// first confirmed backup key. The callback signs with the new key during this call and must not retain it.
func SetNodeInitialSheetEnrollment(fn func(fold.SheetSpec, ed25519.PrivateKey) error) {
	nodeEnrollInitialSheet = fn
}

const backupKeyUnlinkedMessage = "This Backup key is not linked to the security log. If you saved an earlier Backup key, enter that one. Otherwise, link this computer to your household using your security settings. Your written copy is still saved here."

func (s *Server) isBackupKeyOwner(me string) bool {
	owner := false
	_ = s.view(func(db *store.DB) error { owner = db.ServerOwner() == me; return nil })
	return owner
}

func initialSheetAvailable() (NodeSheetInfo, bool) {
	if nodeSheetInfo == nil || nodeEnrollInitialSheet == nil {
		return NodeSheetInfo{}, false
	}
	info := nodeSheetInfo()
	return info, info.OK && info.CanEnrollInitial
}

func backupKeyMatches(p sheet.Parsed, info NodeSheetInfo) bool {
	for _, gen := range []uint32{p.Generation, info.Generation} {
		keys, err := sheet.Derive(p.Seed, info.Household, gen)
		if err != nil {
			continue
		}
		clear(keys.SignPriv)
		if bytes.Equal(keys.SignPub, info.SignPub) {
			return true
		}
	}
	return false
}

// ensureBackupKeyLinked records a confirmed key in the security log when this
// household still has only its automatically created, never-shown key.
func (s *Server) ensureBackupKeyLinked(me string, words []string, rec backupKeyRecord, enroll bool) (any, error) {
	parsed, err := sheet.Decode(words)
	if err != nil {
		return nil, fail(http.StatusBadRequest, "Those words are not a valid backup key")
	}
	defer parsed.Seed.Zero()
	if nodeSheetInfo == nil {
		return nil, fail(http.StatusServiceUnavailable, "The security log is not reachable from here")
	}
	info := nodeSheetInfo()
	if !info.OK {
		return nil, fail(http.StatusServiceUnavailable, "The security log is not reachable from here")
	}
	matched := backupKeyMatches(parsed, info)
	if !matched && enroll && info.CanEnrollInitial && nodeEnrollInitialSheet != nil {
		fp := sheet.HouseholdFingerprint(info.Household)
		correct := parsed.Generation == 2 && parsed.Fingerprint == fp
		legacy := parsed.Generation == 1
		if correct || legacy {
			keys, err := sheet.Derive(parsed.Seed, info.Household, 2)
			if err != nil {
				return nil, fail(http.StatusBadRequest, "Those words are not a valid backup key")
			}
			spec := fold.SheetSpec{Generation: 2, SignPub: keys.SignPub, AgeRecipient: keys.Recipient}
			if !correct {
				spec.Wraps, _ = json.Marshal(fold.LegacyBackupWords)
			}
			enrollErr := nodeEnrollInitialSheet(spec, keys.SignPriv)
			clear(keys.SignPriv)
			after := nodeSheetInfo()
			matched = after.OK && backupKeyMatches(parsed, after)
			if !matched && enrollErr != nil {
				_ = s.update(me, func(t *tx) error {
					t.audit("", "backupkey.link", "backupKey", "Could not record the confirmed backup key", "blocked")
					return nil
				})
			}
		}
	}
	if !matched {
		_ = s.update(me, func(t *tx) error {
			t.audit("", "backupkey.link", "backupKey", "The confirmed backup key is not the generation on the node's security log", "blocked")
			return nil
		})
		return map[string]any{"linked_to_node": false, "reason": backupKeyUnlinkedMessage}, nil
	}
	err = s.update(me, func(t *tx) error {
		t.db.SetUserPref("node", "backupkey_linked_fp", rec.Fingerprint)
		t.audit("", "backupkey.link", "backupKey", "Confirmed backup key matches the node's security log generation", "allowed")
		return nil
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"linked_to_node": true}, nil
}
