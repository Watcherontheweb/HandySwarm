package projection

import (
	"database/sql"
	"encoding/json"
	"sort"

	"skeinworks/shim/internal/node/fold"
)

// applyG3 projects every Gate 3 state field into the node-owned projection
// database inside the existing Apply transaction. It writes only derived rows;
// no secret material (no keys, no plaintext) lands in any table.
func applyG3(tx *sql.Tx, st *fold.State) error {
	if err := applyQuorumSets(tx, st); err != nil {
		return err
	}
	if err := applyQuorumChanges(tx, st); err != nil {
		return err
	}
	if err := applyRanks(tx, st); err != nil {
		return err
	}
	if err := applyAnnotations(tx, st); err != nil {
		return err
	}
	if err := applyOwnerCards(tx, st); err != nil {
		return err
	}
	if err := applyGrants(tx, st); err != nil {
		return err
	}
	if err := applyGrantUsage(tx, st); err != nil {
		return err
	}
	if err := applySetB(tx, st); err != nil {
		return err
	}
	if err := applyAgentHosts(tx, st); err != nil {
		return err
	}
	if err := applyPolicyParams(tx, st); err != nil {
		return err
	}
	if err := applyRollbackOrders(tx, st); err != nil {
		return err
	}
	if err := applyDeviceSettings(tx, st); err != nil {
		return err
	}
	if err := applyContentKeys(tx, st); err != nil {
		return err
	}
	if err := applyGuardianLinks(tx, st); err != nil {
		return err
	}
	if err := applyMinorModes(tx, st); err != nil {
		return err
	}
	if err := applyConversationOpens(tx, st); err != nil {
		return err
	}
	return nil
}

func applyQuorumSets(tx *sql.Tx, st *fold.State) error {
	for _, e := range st.QuorumHistory {
		set, err := json.Marshal(e.Set)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(
			"INSERT OR REPLACE INTO quorum_sets(pos, set_json) VALUES (?,?)",
			int64(e.Pos), string(set)); err != nil {
			return err
		}
	}
	return nil
}

func applyQuorumChanges(tx *sql.Tx, st *fold.State) error {
	qc := st.QuorumChange
	if qc == nil || qc.ChangeHash == "" {
		return nil
	}
	oldSet, err := json.Marshal(qc.Old)
	if err != nil {
		return err
	}
	newSet, err := json.Marshal(qc.New)
	if err != nil {
		return err
	}
	acks, err := json.Marshal(qc.Acks)
	if err != nil {
		return err
	}
	withdrawn := int64(0)
	if qc.Withdrawn {
		withdrawn = 1
	}
	_, err = tx.Exec(
		"INSERT OR REPLACE INTO quorum_changes(change_hash, old_set, new_set, acks, withdrawn) VALUES (?,?,?,?,?)",
		qc.ChangeHash, string(oldSet), string(newSet), string(acks), withdrawn)
	return err
}

func applyRanks(tx *sql.Tx, st *fold.State) error {
	for _, id := range sortedKeys(st.Ranks) {
		if _, err := tx.Exec(
			"INSERT OR REPLACE INTO ranks(principal, rank) VALUES (?,?)",
			id, st.Ranks[id]); err != nil {
			return err
		}
	}
	return nil
}

func applyAnnotations(tx *sql.Tx, st *fold.State) error {
	for _, a := range st.Annotations {
		if _, err := tx.Exec(
			"INSERT OR REPLACE INTO annotations(entry, kind, subject, reason) VALUES (?,?,?,?)",
			a.Entry, a.Kind, a.Subject, a.Reason); err != nil {
			return err
		}
	}
	return nil
}

func applyOwnerCards(tx *sql.Tx, st *fold.State) error {
	for _, c := range st.OwnerCards {
		if _, err := tx.Exec(
			"INSERT OR REPLACE INTO owner_cards(entry, kind, subject) VALUES (?,?,?)",
			c.Entry, c.Kind, c.Subject); err != nil {
			return err
		}
	}
	return nil
}

func applyGrants(tx *sql.Tx, st *fold.State) error {
	for _, id := range sortedKeys(st.Grants) {
		g := st.Grants[id]
		if g == nil {
			continue
		}
		scope, err := json.Marshal(g.Scope)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(
			"INSERT OR REPLACE INTO grants(id, acting_for, scope, parent, generation, issued_in, revoked_in) VALUES (?,?,?,?,?,?,?)",
			id, g.ActingFor, string(scope), g.Parent, int64(g.Generation), g.IssuedIn, g.RevokedIn); err != nil {
			return err
		}
		if g.Parent != "" {
			if _, err := tx.Exec(
				"INSERT OR REPLACE INTO grant_lineage(id, parent) VALUES (?,?)",
				id, g.Parent); err != nil {
				return err
			}
		}
	}
	return nil
}

func applyGrantUsage(tx *sql.Tx, st *fold.State) error {
	for _, id := range sortedKeys(st.GrantUsage) {
		u := st.GrantUsage[id]
		if u == nil {
			continue
		}
		uses, err := json.Marshal(u.Uses)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(
			"INSERT OR REPLACE INTO grant_usage(id, uses, updated_in) VALUES (?,?,?)",
			id, string(uses), u.UpdatedIn); err != nil {
			return err
		}
	}
	return nil
}

// applySetB projects the set B mirror. Each set B table is a map of row id to a
// field map; the row is stored as canonical JSON (map keys sorted by
// encoding/json) so the dump is deterministic.
func applySetB(tx *sql.Tx, st *fold.State) error {
	if st.SetB == nil {
		return nil
	}
	if err := applySetBTable(tx, "workspaces", st.SetB.Workspaces); err != nil {
		return err
	}
	if err := applySetBTable(tx, "members", st.SetB.Members); err != nil {
		return err
	}
	if err := applySetBTable(tx, "roles", st.SetB.Roles); err != nil {
		return err
	}
	if err := applySetBTable(tx, "role_permissions", st.SetB.RolePermissions); err != nil {
		return err
	}
	if err := applySetBTable(tx, "member_roles", st.SetB.MemberRoles); err != nil {
		return err
	}
	if err := applySetBTable(tx, "channels", st.SetB.Channels); err != nil {
		return err
	}
	if err := applySetBTable(tx, "channel_recipients", st.SetB.ChannelRecipients); err != nil {
		return err
	}
	if err := applySetBTable(tx, "channel_agents", st.SetB.ChannelAgents); err != nil {
		return err
	}
	if err := applySetBTable(tx, "agent_profiles", st.SetB.AgentProfiles); err != nil {
		return err
	}
	return nil
}

func applySetBTable(tx *sql.Tx, table string, rows map[string]map[string]string) error {
	for _, id := range sortedKeys(rows) {
		row, err := json.Marshal(rows[id])
		if err != nil {
			return err
		}
		if _, err := tx.Exec(
			"INSERT OR REPLACE INTO "+table+"(id, row_json) VALUES (?,?)",
			id, string(row)); err != nil {
			return err
		}
	}
	return nil
}

func applyAgentHosts(tx *sql.Tx, st *fold.State) error {
	for _, id := range sortedKeys(st.AgentHosts) {
		h := st.AgentHosts[id]
		if h == nil {
			continue
		}
		if _, err := tx.Exec(
			"INSERT OR REPLACE INTO agent_hosts(agent, host, set_in) VALUES (?,?,?)",
			id, h.Host, h.SetIn); err != nil {
			return err
		}
	}
	return nil
}

func applyPolicyParams(tx *sql.Tx, st *fold.State) error {
	for _, k := range sortedKeys(st.PolicyParams) {
		p := st.PolicyParams[k]
		if p == nil {
			continue
		}
		if _, err := tx.Exec(
			"INSERT OR REPLACE INTO policy_params(param_key, value, set_in) VALUES (?,?,?)",
			k, p.Value, p.SetIn); err != nil {
			return err
		}
	}
	return nil
}

func applyRollbackOrders(tx *sql.Tx, st *fold.State) error {
	for _, id := range sortedKeys(st.RollbackOrders) {
		r := st.RollbackOrders[id]
		if r == nil {
			continue
		}
		if _, err := tx.Exec(
			"INSERT OR REPLACE INTO rollback_orders(id, target, ordered_in) VALUES (?,?,?)",
			id, r.Target, r.OrderedIn); err != nil {
			return err
		}
	}
	return nil
}

func applyDeviceSettings(tx *sql.Tx, st *fold.State) error {
	d := st.DeviceSettings
	if d == nil {
		return nil
	}
	_, err := tx.Exec(
		"INSERT OR REPLACE INTO device_settings(id, background_mode, quit_policy, set_in) VALUES (?,?,?,?)",
		"device", d.BackgroundMode, d.QuitPolicy, d.SetIn)
	return err
}

func applyContentKeys(tx *sql.Tx, st *fold.State) error {
	for _, id := range sortedKeys(st.ContentKeys) {
		ck := st.ContentKeys[id]
		if ck == nil {
			continue
		}
		if _, err := tx.Exec(
			"INSERT OR REPLACE INTO content_key_generations(principal, published, pending) VALUES (?,?,?)",
			id, int64(ck.Published), int64(ck.Pending)); err != nil {
			return err
		}
		for _, cred := range sortedKeys(ck.Wraps) {
			// Only the public wrap bytes (ciphertext) are stored; never the key.
			if _, err := tx.Exec(
				"INSERT OR REPLACE INTO content_key_wraps(principal, credential, wrap) VALUES (?,?,?)",
				id, cred, string(ck.Wraps[cred])); err != nil {
				return err
			}
		}
	}
	return nil
}

func applyGuardianLinks(tx *sql.Tx, st *fold.State) error {
	for _, minor := range sortedKeys(st.GuardianLinks) {
		guardians := append([]string(nil), st.GuardianLinks[minor]...)
		sort.Strings(guardians)
		for _, g := range guardians {
			if _, err := tx.Exec(
				"INSERT OR REPLACE INTO guardian_links(minor, guardian) VALUES (?,?)",
				minor, g); err != nil {
				return err
			}
		}
	}
	return nil
}

func applyMinorModes(tx *sql.Tx, st *fold.State) error {
	for _, id := range sortedKeys(st.MinorModes) {
		m := st.MinorModes[id]
		if m == nil {
			continue
		}
		if _, err := tx.Exec(
			"INSERT OR REPLACE INTO minor_modes(minor, mode, window_ms, set_in) VALUES (?,?,?,?)",
			id, m.Mode, int64(m.WindowMs), m.SetIn); err != nil {
			return err
		}
	}
	return nil
}

func applyConversationOpens(tx *sql.Tx, st *fold.State) error {
	for _, id := range sortedKeys(st.ConversationOpens) {
		c := st.ConversationOpens[id]
		if c == nil {
			continue
		}
		if _, err := tx.Exec(
			"INSERT OR REPLACE INTO conversation_opens(conversation, open, commitment) VALUES (?,?,?)",
			id, c.Open, c.Commitment); err != nil {
			return err
		}
	}
	return nil
}
