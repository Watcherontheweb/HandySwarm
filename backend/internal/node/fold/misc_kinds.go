package fold

import (
	"fmt"
	"sort"

	"skeinworks/shim/internal/node/entry"
)

// The remaining non-grant authority kinds of Gate 3 (plan 4.1, 4.5 rule 7, 3.4, 11):
// agent_host.set binds an agent to a host node; policy.set changes a genesis
// policy parameter as a pending change; rollback.order orders a rollback as a
// pending change (consumed by Gate 6); device.background_mode_set and
// device.quit_policy_set set a device's background mode and quit policy.
//
// The kind strings themselves are declared in kinds_g3.go; this file owns the
// fold rules for them.
//
// Node records (client_started, client_stopped, presence_lost,
// presence_restored) are not authority: they are refused here with a clear
// error so that a later gate never has to fold them.
//
// agent_host.set follows rule 5's field-level handling: two concurrent edits of
// the same agent's host mark that field contested (recorded in st.Contested);
// the full contest/resolve machinery is G3-34, so this slice only records the
// conflict and refuses later edits of the contested field until it is resolved.

// Node record kinds: refused as authority kinds.
const (
	KindClientStarted    = "client_started"
	KindClientStopped    = "client_stopped"
	KindPresenceLost     = "presence_lost"
	KindPresenceRestored = "presence_restored"
)

// Events raised by this file. None carries a secret.
const (
	EventAgentHostSet         = "agent_host.set"
	EventAgentHostContested   = "agent_host.contested"
	EventPolicySetPending     = "policy.set.pending"
	EventRollbackOrderPending = "rollback.order.pending"
	EventDeviceBackgroundSet  = "device.background_mode_set"
	EventDeviceQuitPolicySet  = "device.quit_policy_set"
)

// ErrAgentHostContested refuses an edit of a contested agent-host field.
var ErrAgentHostContested = fmt.Errorf("%w: agent host field is contested", ErrConflict)

// ErrNodeRecordRefused refuses a node record presented as an authority kind.
var ErrNodeRecordRefused = fmt.Errorf("%w: node records are not authority kinds", ErrNotAuthorized)

// ErrGuardianNotYet is no longer returned (G3-38b enabled the guardian
// paths); kept so existing callers still compile.
var ErrGuardianNotYet = fmt.Errorf("%w: guardian path for minor-used devices lands in G3-38", ErrNotInGate2)

// AgentHostSetBody is the body of agent_host.set.
type AgentHostSetBody struct {
	Agent string `json:"agent"`
	Node  string `json:"node"`
}

// PolicySetBody is the body of policy.set.
type PolicySetBody struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// RollbackOrderBody is the body of rollback.order.
type RollbackOrderBody struct {
	Version string `json:"version"`
}

// DeviceSettingBody is the body of device.background_mode_set and
// device.quit_policy_set.
type DeviceSettingBody struct {
	Device string `json:"device"`
	Value  string `json:"value"`
}

// policyParamNames are the genesis policy parameters policy.set may change.
var policyParamNames = map[string]bool{
	"K":                 true,
	"pending_cap":       true,
	"idle_limit_min_ms": true,
	"idle_limit_max_ms": true,
}

// setKind installs the fold rule for a kind this file owns. kinds_g3.go may
// already list the kind string; this file owns its rule, so an existing
// registration is replaced rather than panicking.
func setKind(kind string, f kindFunc) {
	if _, dup := kinds[kind]; dup {
		kinds[kind] = f
		return
	}
	registerKind(kind, f)
}

func init() {
	setKind(KindAgentHostSet, applyAgentHostSet)
	setKind(KindPolicySet, applyPolicySet)
	setKind(KindRollbackOrder, applyRollbackOrder)
	setKind(KindDeviceBackgroundSet, applyDeviceBackgroundSet)
	setKind(KindDeviceQuitPolicySet, applyDeviceQuitPolicySet)
	for _, k := range []string{KindClientStarted, KindClientStopped, KindPresenceLost, KindPresenceRestored} {
		k := k
		setKind(k, func(*State, entry.Entry, string) ([]Event, error) {
			return nil, fmt.Errorf("%w: %s", ErrNodeRecordRefused, k)
		})
	}
}

func applyAgentHostSet(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b AgentHostSetBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	author, _, err := st.author(e)
	if err != nil {
		return nil, err
	}
	if author.AccountType != AccountHuman || !RankAtLeast(author.Rank, RankAdult) {
		return nil, fmt.Errorf("%w: only an adult human may bind an agent to a host", ErrNotAuthorized)
	}
	if b.Agent == "" || b.Node == "" {
		return nil, fmt.Errorf("%w: agent and node are required", ErrInvalidBody)
	}
	agent := st.Principals[b.Agent]
	if agent == nil || agent.AccountType != AccountAgent {
		return nil, fmt.Errorf("%w: unknown agent principal", ErrNotAuthorized)
	}
	node := st.Nodes[b.Node]
	if node == nil || node.Status != "" {
		return nil, fmt.Errorf("%w: unknown or inactive host node", ErrNotAuthorized)
	}

	// Field-level concurrency: if the agent's host field is contested, refuse.
	if rec, ok := st.Contested[b.Agent]; ok && rec.Kind == "agent_host" {
		return nil, ErrAgentHostContested
	}

	existing := st.AgentHosts[b.Agent]
	if existing != nil {
		// If the existing record was set by an entry not in the causal past,
		// the two edits are concurrent: mark the field contested.
		if existing.SetIn != st.Genesis && !st.isAncestor(existing.SetIn, depsOf(e)) {
			entries := []string{existing.SetIn, hash}
			sort.Strings(entries)
			st.Contested[b.Agent] = &ContestRecord{
				Kind:    "agent_host",
				Entries: entries,
				Locked:  []string{b.Agent},
			}
			return []Event{{Kind: EventAgentHostContested, Principal: author.ID, Subject: b.Agent}}, nil
		}
	}

	st.AgentHosts[b.Agent] = &AgentHostRecord{
		Agent: b.Agent,
		Host:  b.Node,
		SetIn: hash,
	}
	return []Event{{Kind: EventAgentHostSet, Principal: author.ID, Subject: b.Agent}}, nil
}

func applyPolicySet(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b PolicySetBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	author, cred, err := st.author(e)
	if err != nil {
		return nil, err
	}
	if !policyParamNames[b.Name] {
		return nil, fmt.Errorf("%w: unknown policy parameter %q", ErrInvalidBody, b.Name)
	}
	if b.Value == "" {
		return nil, fmt.Errorf("%w: value is required", ErrInvalidBody)
	}

	// Policy parameters are pending changes (plan 3.4). In solo mode the owner
	// applies at once.
	if !st.soloTop(author) {
		st.Pending[hash] = &PendingChange{
			Entry:            hash,
			Kind:             KindPolicySet,
			Author:           author.ID,
			AuthorCredential: cred.ID,
			AuthorPendingSeq: 0,
			Subject:          b.Name,
			Status:           PendingOpen,
		}
		return []Event{{Kind: EventPolicySetPending, Principal: author.ID, Subject: b.Name}}, nil
	}

	st.PolicyParams[b.Name] = &PolicyParamRecord{
		Key:   b.Name,
		Value: b.Value,
		SetIn: hash,
	}
	return []Event{
		{Kind: EventPolicySetPending, Principal: author.ID, Subject: b.Name},
		{Kind: EventSoloApplied, Principal: author.ID, Subject: b.Name},
	}, nil
}

func applyRollbackOrder(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b RollbackOrderBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	author, cred, err := st.author(e)
	if err != nil {
		return nil, err
	}
	if author.ID != st.Owner {
		return nil, fmt.Errorf("%w: only the owner may order a rollback", ErrNotAuthorized)
	}
	if b.Version == "" {
		return nil, fmt.Errorf("%w: version is required", ErrInvalidBody)
	}

	// Rollback orders are pending changes (plan 3.4). Gate 6 consumes them.
	st.Pending[hash] = &PendingChange{
		Entry:            hash,
		Kind:             KindRollbackOrder,
		Author:           author.ID,
		AuthorCredential: cred.ID,
		AuthorPendingSeq: 0,
		Subject:          b.Version,
		Status:           PendingOpen,
	}
	st.RollbackOrders[b.Version] = &RollbackOrderRecord{
		ID:        b.Version,
		Target:    b.Version,
		OrderedIn: hash,
	}
	return []Event{{Kind: EventRollbackOrderPending, Principal: author.ID, Subject: b.Version}}, nil
}

func applyDeviceBackgroundSet(st *State, e entry.Entry, hash string) ([]Event, error) {
	return applyDeviceSetting(st, e, hash, true)
}

func applyDeviceQuitPolicySet(st *State, e entry.Entry, hash string) ([]Event, error) {
	return applyDeviceSetting(st, e, hash, false)
}

func applyDeviceSetting(st *State, e entry.Entry, hash string, background bool) ([]Event, error) {
	var b DeviceSettingBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	author, _, err := st.author(e)
	if err != nil {
		return nil, err
	}
	if b.Device == "" || b.Value == "" {
		return nil, fmt.Errorf("%w: device and value are required", ErrInvalidBody)
	}
	// G6-14: the Gate 6 verifier rules (minor-used device, minor signer,
	// unregistered device, bad value) run before the fold applies anything.
	if err := verifyDeviceSetting(st, e, author, background, b.Value); err != nil {
		return nil, err
	}
	dev := st.Devices[b.Device]
	if dev == nil {
		return nil, fmt.Errorf("%w: unknown device", ErrNotAuthorized)
	}
	// The device must be personal to the signer, or the signer must be a
	// guardian of the minor the device belongs to (G3-38b).
	if dev.Principal != author.ID {
		minor := st.Principals[dev.Principal]
		if minor == nil || minor.Rank != RankMinor || !isGuardian(st, dev.Principal, author.ID) {
			return nil, fmt.Errorf("%w: only the device's personal principal or a guardian of its minor may set its settings", ErrNotAuthorized)
		}
	}

	if st.DeviceSettings == nil {
		st.DeviceSettings = &DeviceSettingsRecord{}
	}
	if background {
		st.DeviceSettings.BackgroundMode = b.Value
	} else {
		st.DeviceSettings.QuitPolicy = b.Value
	}
	st.DeviceSettings.SetIn = hash

	kind := EventDeviceBackgroundSet
	if !background {
		kind = EventDeviceQuitPolicySet
	}
	return []Event{{Kind: kind, Principal: author.ID, Subject: b.Device, Device: b.Device}}, nil
}
