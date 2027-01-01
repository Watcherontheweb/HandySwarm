package projection

import (
	"database/sql"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"skeinworks/shim/internal/node/fold"
)

// Apply replaces every derived row from st in one transaction and sets
// fold_pos and the projection hash (SHA-256 over the canonical dump of all
// derived tables, ordered). Apply is the only function that writes; nothing
// else in the package or its API can write any table.
func (db *DB) Apply(st *fold.State, pos uint64) error {
	tx, err := db.wr.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, t := range tableOrder {
		if _, err := tx.Exec("DELETE FROM " + t); err != nil {
			return err
		}
	}
	if err := applyPrincipals(tx, st); err != nil {
		return err
	}
	if err := applyCredentials(tx, st); err != nil {
		return err
	}
	if err := applyDevices(tx, st); err != nil {
		return err
	}
	if err := applyNodes(tx, st); err != nil {
		return err
	}
	if err := applyOffers(tx, st); err != nil {
		return err
	}
	if err := applySheetGenerations(tx, st); err != nil {
		return err
	}
	if err := applyRecoveries(tx, st); err != nil {
		return err
	}
	if err := applyFaults(tx, st); err != nil {
		return err
	}
	if err := applySessionRevocations(tx, st); err != nil {
		return err
	}
	if err := applyG3(tx, st); err != nil {
		return err
	}
	_, hash, err := dumpAll(tx)
	if err != nil {
		return err
	}
	if err := db.setMeta(tx, "fold_pos", strconv.FormatUint(pos, 10)); err != nil {
		return err
	}
	if err := db.setMeta(tx, "projection_hash", hash); err != nil {
		return err
	}
	return tx.Commit()
}

// PrincipalActive is the status of every principal the fold knows. fold.Principal has no status: no Gate 2 entry
// suspends or ends a principal, so a principal in the fold state is active.
const PrincipalActive = "active"

// applyPrincipals writes one row per folded principal: its opaque display name, its creator principal (CreatedBy,
// empty for the owner) and the fold position of its creation entry (CreatedIn).
func applyPrincipals(tx *sql.Tx, st *fold.State) error {
	for _, id := range sortedKeys(st.Principals) {
		p := st.Principals[id]
		if p == nil {
			continue
		}
		// created_pos is the fold position of the creation entry (genesis for
		// the owner); a synthetic state with no positions gives 0.
		pos, _ := st.PosOf(p.CreatedIn)
		_, err := tx.Exec(
			"INSERT INTO principals(id, account_type, rank, status, display_name_opaque, creator, created_pos) VALUES (?,?,?,?,?,?,?)",
			id, p.AccountType, p.Rank, PrincipalActive, p.DisplayNameOpaque, p.CreatedBy, int64(pos))
		if err != nil {
			return err
		}
	}
	return nil
}

func applyCredentials(tx *sql.Tx, st *fold.State) error {
	for _, id := range sortedKeys(st.Credentials) {
		c := st.Credentials[id]
		if c == nil {
			continue
		}
		_, err := tx.Exec(
			"INSERT INTO credentials(id, principal, alg, pub, device, status, added_pos) VALUES (?,?,?,?,?,?,?)",
			id, c.Principal, c.Alg, hex.EncodeToString(c.PubCOSE), c.Device, c.Status, int64(0))
		if err != nil {
			return err
		}
	}
	return nil
}

func applyDevices(tx *sql.Tx, st *fold.State) error {
	for _, id := range sortedKeys(st.Devices) {
		d := st.Devices[id]
		if d == nil {
			continue
		}
		// The status says whether the device may act, so a consumer that resolves a caller by tailnet id (the shim's
		// mirror) refuses a revoked device or one on a quarantined node, as DeviceByTailnet does.
		status := "active"
		switch {
		case d.RegisteredIn == "":
			status = "pending"
		case d.Status != "" && d.Status != "active":
			status = d.Status
		case st.Nodes[d.Node] != nil && st.Nodes[d.Node].Status == fold.NodeQuarantined:
			status = fold.NodeQuarantined
		}
		_, err := tx.Exec(
			"INSERT INTO devices(node_id, principal, tier, tag, status, tailnet_id) VALUES (?,?,?,?,?,?)",
			d.Node, d.Principal, d.Tier, d.Tag, status, d.TailnetID)
		if err != nil {
			return err
		}
	}
	return nil
}

func applyNodes(tx *sql.Tx, st *fold.State) error {
	for _, key := range sortedKeys(st.Nodes) {
		n := st.Nodes[key]
		if n == nil {
			continue
		}
		_, err := tx.Exec(
			"INSERT INTO nodes(node_key, tier, status) VALUES (?,?,?)",
			key, n.Tier, n.Status)
		if err != nil {
			return err
		}
	}
	return nil
}

func applyOffers(tx *sql.Tx, st *fold.State) error {
	for _, id := range sortedKeys(st.Offers) {
		o := st.Offers[id]
		if o == nil {
			continue
		}
		_, err := tx.Exec(
			"INSERT INTO offers(offer_id, account, status, issued_seq, expires_at_ms) VALUES (?,?,?,?,?)",
			o.ID, o.Account, o.Status, int64(o.OfferSeq), o.ExpiresAtMs)
		if err != nil {
			return err
		}
	}
	return nil
}

func applySheetGenerations(tx *sql.Tx, st *fold.State) error {
	seen := map[uint32]bool{}
	for _, k := range sortedKeys(st.SheetHistory) {
		g := st.SheetHistory[k]
		if g == nil {
			continue
		}
		seen[g.Generation] = true
		if _, err := tx.Exec(
			"INSERT INTO sheet_generations(generation, sign_pub, age_recipient, status) VALUES (?,?,?,?)",
			int64(g.Generation), hex.EncodeToString(g.SignPub), hex.EncodeToString(g.AgeRecipient), g.Status); err != nil {
			return err
		}
	}
	if len(st.Sheet.SignPub) > 0 && !seen[st.Sheet.Generation] {
		if _, err := tx.Exec(
			"INSERT INTO sheet_generations(generation, sign_pub, age_recipient, status) VALUES (?,?,?,?)",
			int64(st.Sheet.Generation), hex.EncodeToString(st.Sheet.SignPub), hex.EncodeToString(st.Sheet.AgeRecipient), fold.SheetActive); err != nil {
			return err
		}
	}
	return nil
}

func applyRecoveries(tx *sql.Tx, st *fold.State) error {
	for _, k := range sortedKeys(st.RecoveryKeys) {
		// Recovery keys are "<generation>/<previous recovery hash>"; only the
		// generation part is numeric.
		genPart := k
		if i := strings.Index(k, "/"); i >= 0 {
			genPart = k[:i]
		}
		gen, err := strconv.ParseUint(genPart, 10, 32)
		if err != nil {
			return fmt.Errorf("projection: recovery key %q", k)
		}
		for _, h := range st.RecoveryKeys[k] {
			if _, err := tx.Exec(
				"INSERT INTO recoveries(hash, generation, device, pos) VALUES (?,?,?,?)",
				h, int64(gen), "", int64(0)); err != nil {
				return err
			}
		}
	}
	return nil
}

func applyFaults(tx *sql.Tx, st *fold.State) error {
	for _, k := range sortedKeys(st.DuplicatePairs) {
		p := st.DuplicatePairs[k]
		if p == nil {
			continue
		}
		detail := fmt.Sprintf("%s:%s:%d:%s", p.SignerKind, p.SignerID, p.SignerSeq, p.Anchored)
		if _, err := tx.Exec(
			"INSERT INTO faults(hash, kind, detail) VALUES (?,?,?)",
			p.RecordedIn, "duplicate", k+" "+detail); err != nil {
			return err
		}
	}
	for _, k := range sortedKeys(st.CheckpointFaults) {
		f := st.CheckpointFaults[k]
		if f == nil {
			continue
		}
		detail := fmt.Sprintf("%s/%s/%d", f.Node, f.Reason, f.Seq)
		if _, err := tx.Exec(
			"INSERT INTO faults(hash, kind, detail) VALUES (?,?,?)",
			f.RecordedIn, "checkpoint", k+" "+detail); err != nil {
			return err
		}
	}
	return nil
}

func applySessionRevocations(tx *sql.Tx, st *fold.State) error {
	for _, id := range sortedKeys(st.RevokedSessions) {
		if _, err := tx.Exec(
			"INSERT INTO session_revocations(session_id, principal, pos) VALUES (?,?,?)",
			id, "", int64(0)); err != nil {
			return err
		}
	}
	return nil
}
