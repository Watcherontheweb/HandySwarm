package fold

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"

	"skeinworks/shim/internal/node/canon"
	"skeinworks/shim/internal/node/genesis"
)

// Account types.
const (
	AccountHuman = "human"
	AccountAgent = "agent"
)

// Ranks, highest first (plan 4.5 rule 3). RankAgent is the only rank an agent
// principal carries; it is below every human rank and never approves.
const (
	RankOwner     = "owner"
	RankCoOwner   = "co_owner"
	RankAdmin     = "admin"
	RankAdult     = "adult"
	RankConverted = "converted"
	RankMinor     = "minor"
	RankAgent     = "agent"
)

var rankLevel = map[string]int{
	RankOwner:     6,
	RankCoOwner:   6,
	RankAdmin:     5,
	RankAdult:     4,
	RankConverted: 3,
	RankMinor:     2,
	RankAgent:     1,
}

// RankAtLeast reports whether rank a is equal to or above rank b. Unknown
// ranks are below everything.
func RankAtLeast(a, b string) bool {
	la, oka := rankLevel[a]
	lb, okb := rankLevel[b]
	return oka && okb && la >= lb
}

// Node tiers known to Gate 2.
const (
	TierTrusted = "trusted"
	TierShared  = "shared"
)

// Credential states.
const (
	CredActive  = "active"
	CredPending = "pending"
	CredRevoked = "revoked"
)

// Pending change states.
const (
	PendingOpen       = "pending"
	PendingApproved   = "approved"
	PendingWithdrawn  = "withdrawn"
	PendingSuperseded = "superseded"
	PendingDropped    = "dropped"
	PendingCleaned    = "cleaned"
)

// Principal is a person or an agent.
type Principal struct {
	ID                string `json:"id"`
	AccountType       string `json:"account_type"`
	Rank              string `json:"rank"`
	DisplayNameOpaque string `json:"display_name_opaque"`
	CreatedBy         string `json:"created_by"` // creator principal; empty for the owner
	CreatedIn         string `json:"created_in"` // entry hash
	// Imported marks an account brought in by an import (G2-23, G2-38): its
	// first device may only join through an onboarding offer.
	Imported bool `json:"imported,omitempty"`
}

// Node is an enrolled node key.
type Node struct {
	Key        string `json:"key"`
	Tier       string `json:"tier"`
	EnrolledBy string `json:"enrolled_by"` // principal; empty for the genesis node
	EnrolledIn string `json:"enrolled_in"` // entry hash
	// Status is empty for an active node, NodeRetired once its key is retired
	// (G2-29 re-enrolment) and NodeQuarantined after a checkpoint fault
	// (G2-25). RetiredIn is the entry that ended it and ReplacedBy the node
	// key that took its place, if any.
	Status     string `json:"status,omitempty"`
	RetiredIn  string `json:"retired_in,omitempty"`
	ReplacedBy string `json:"replaced_by,omitempty"`
}

// Node statuses. An empty Status is an active node.
const (
	NodeRetired     = "retired"
	NodeQuarantined = "quarantined"
)

// Credential is a passkey of a principal. Status is active, pending or revoked.
// AddedBy is the entry that added it and ActivatedBy the entry that made it
// active (the same entry for the genesis credential and for credentials bound
// by a sheet recovery, which are never pending).
type Credential struct {
	ID          string `json:"id"`
	Principal   string `json:"principal"`
	PubCOSE     []byte `json:"pub_cose"`
	Alg         int    `json:"alg"`
	Device      string `json:"device"`
	Status      string `json:"status"`
	AddedBy     string `json:"added_by"`
	ActivatedBy string `json:"activated_by"`
	SheetBound  bool   `json:"sheet_bound"`
	// NotIndependent is set for a credential added with independent_device
	// false (G2-24): it does not count as a separate device for recovery.
	NotIndependent bool `json:"not_independent,omitempty"`
}

// Device is a registered device (G2-22, G2-24): a node, or a passkey-bearing
// device of a principal on a node, with its tier and status. Devices are
// keyed by device id.
type Device struct {
	ID           string `json:"id,omitempty"`
	Node         string `json:"node,omitempty"`      // node key hex the device runs on, if any
	Principal    string `json:"principal,omitempty"` // owning principal, if personal
	Tier         string `json:"tier,omitempty"`
	Tag          string `json:"tag,omitempty"`
	Status       string `json:"status,omitempty"`
	RegisteredIn string `json:"registered_in,omitempty"` // entry hash
	PromotedIn   string `json:"promoted_in,omitempty"`   // entry hash of the last tier change
	Recovery     bool   `json:"recovery,omitempty"`      // registered by a sheet recovery
	// TailnetID is the tailnet stable node id the device enrolled with (G2-54). Whois resolves a caller to this
	// device only through it. Empty means the device is unbound, and no tailnet caller resolves to it.
	TailnetID string `json:"tailnet_id,omitempty"`
}

// Offer is an onboarding offer (G2-23): one-time codes, stored as hashes, that
// let new devices join an account. Used maps a code hash to the entry that
// spent it.
type Offer struct {
	ID               string            `json:"id,omitempty"`
	Account          string            `json:"account,omitempty"` // principal
	Issuer           string            `json:"issuer,omitempty"`  // principal, empty for the host
	IssuerCredential string            `json:"issuer_credential,omitempty"`
	AllowedTiers     []string          `json:"allowed_tiers,omitempty"`
	DeviceCount      int               `json:"device_count,omitempty"`
	ReplacesOfferID  string            `json:"replaces_offer_id,omitempty"`
	CodeHashes       []string          `json:"code_hashes,omitempty"`
	IssuedAtMs       int64             `json:"issued_at_ms,omitempty"`
	ExpiresAtMs      int64             `json:"expires_at_ms,omitempty"`
	OfferSeq         uint64            `json:"offer_seq,omitempty"`
	IssuedIn         string            `json:"issued_in,omitempty"` // entry hash
	Status           string            `json:"status,omitempty"`
	EndedIn          string            `json:"ended_in,omitempty"` // entry hash that revoked or superseded it
	Used             map[string]string `json:"used,omitempty"`
	HostMinted       bool              `json:"host_minted,omitempty"`
	CountersignedBy  string            `json:"countersigned_by,omitempty"` // owner credential
}

// SheetGeneration is one generation of the recovery sheet (G2-24).
type SheetGeneration struct {
	Generation   uint32          `json:"generation,omitempty"`
	SignPub      []byte          `json:"sign_pub,omitempty"`
	AgeRecipient []byte          `json:"age_recipient,omitempty"`
	Wraps        json.RawMessage `json:"wraps,omitempty"`
	Status       string          `json:"status,omitempty"`
	StartedIn    string          `json:"started_in,omitempty"` // entry hash
	RetiredIn    string          `json:"retired_in,omitempty"` // entry hash
	// Holder is the principal this generation was issued to (G3-FX16); empty means the owner.
	Holder string `json:"holder,omitempty"`
}

// DuplicatePair records two entries from one signer at one sequence number
// (G2-25). Anchored is the hash the household keeps.
type DuplicatePair struct {
	SignerKind string   `json:"signer_kind,omitempty"`
	SignerID   string   `json:"signer_id,omitempty"`
	SignerSeq  uint64   `json:"signer_seq,omitempty"`
	Hashes     []string `json:"hashes,omitempty"`
	Anchored   string   `json:"anchored,omitempty"`
	RecordedIn string   `json:"recorded_in,omitempty"`
}

// CheckpointFault records a node checkpoint gap, repeat or fork (G2-25).
type CheckpointFault struct {
	Node       string `json:"node,omitempty"`
	Reason     string `json:"reason,omitempty"`
	Seq        uint64 `json:"seq,omitempty"`
	RecordedIn string `json:"recorded_in,omitempty"`
}

// Freeze stops a signer after a duplicate (G2-25): its entries after AfterSeq
// are refused until UnfrozenIn is set.
type Freeze struct {
	SignerKind string `json:"signer_kind,omitempty"`
	SignerID   string `json:"signer_id,omitempty"`
	AfterSeq   uint64 `json:"after_seq,omitempty"`
	Pair       string `json:"pair,omitempty"` // key into DuplicatePairs
	UnfrozenIn string `json:"unfrozen_in,omitempty"`
}

// PendingChange is a change waiting for approval (plan 3.4). It never expires:
// it stays pending until approved, withdrawn, superseded or dropped by the
// per-author cap.
type PendingChange struct {
	Entry            string `json:"entry"` // hash of the pending entry
	Kind             string `json:"kind"`
	Author           string `json:"author"`            // principal
	AuthorCredential string `json:"author_credential"` // credential id that signed it
	AuthorPendingSeq uint64 `json:"author_pending_seq"`
	Subject          string `json:"subject"` // principal or credential the change is about
	Status           string `json:"status"`
	ResolvedBy       string `json:"resolved_by"` // entry hash that ended it, if any
}

// G3-01 record types. Every field carries omitempty so a state that never
// fills them marshals and hashes exactly as a Gate 2 state did. The owning
// slices fill them; nothing in this file reads or writes them.

// QuorumChangeRecord is a pending joint-consensus quorum change: the old and
// new sets, the hash of the change entry, one ack per member (member -> ack
// entry hash) and whether the change was withdrawn.
type QuorumChangeRecord struct {
	Old        []string          `json:"old,omitempty"`
	New        []string          `json:"new,omitempty"`
	ChangeHash string            `json:"change_hash,omitempty"`
	Acks       map[string]string `json:"acks,omitempty"`
	Withdrawn  bool              `json:"withdrawn,omitempty"`
}

// QuorumHistoryEntry is the active quorum set at one fold position; anchoring
// needs the set that was in force when an entry was folded.
type QuorumHistoryEntry struct {
	Pos uint64   `json:"pos,omitempty"`
	Set []string `json:"set,omitempty"`
}

// ContestRecord is a contested ownership or recovery claim: the kind
// (ownership or recovery), the competing entry hashes and the credentials
// locked while the contest runs.
type ContestRecord struct {
	Kind    string   `json:"kind,omitempty"`
	Entries []string `json:"entries,omitempty"`
	Locked  []string `json:"locked,omitempty"`
}

// AnnotationRecord is one append-only annotation: kind, subject, the entry
// that recorded it and a reason.
type AnnotationRecord struct {
	Kind    string `json:"kind,omitempty"`
	Subject string `json:"subject,omitempty"`
	Entry   string `json:"entry,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

// OwnerCardRecord is one owner card notice: kind, subject and the entry that
// raised it.
type OwnerCardRecord struct {
	Kind    string `json:"kind,omitempty"`
	Subject string `json:"subject,omitempty"`
	Entry   string `json:"entry,omitempty"`
}

// GrantRecord is a delegated grant: who it acts for, its scope, the parent
// grant it descends from and its generation.
type GrantRecord struct {
	ID         string          `json:"id,omitempty"`
	ActingFor  string          `json:"acting_for,omitempty"`
	Scope      map[string]bool `json:"scope,omitempty"`
	Parent     string          `json:"parent,omitempty"`
	Generation uint64          `json:"generation,omitempty"`
	IssuedIn   string          `json:"issued_in,omitempty"`
	RevokedIn  string          `json:"revoked_in,omitempty"`
}

// GrantUsageRecord rolls up a grant's use counters. Display only: it never
// authorises anything.
type GrantUsageRecord struct {
	Uses      map[string]uint64 `json:"uses,omitempty"`
	UpdatedIn string            `json:"updated_in,omitempty"`
}

// SetBTables is the set B mirror: one map per table, each keyed by row id.
type SetBTables struct {
	Workspaces        map[string]map[string]string `json:"workspaces,omitempty"`
	Members           map[string]map[string]string `json:"members,omitempty"`
	Roles             map[string]map[string]string `json:"roles,omitempty"`
	RolePermissions   map[string]map[string]string `json:"role_permissions,omitempty"`
	MemberRoles       map[string]map[string]string `json:"member_roles,omitempty"`
	Channels          map[string]map[string]string `json:"channels,omitempty"`
	ChannelRecipients map[string]map[string]string `json:"channel_recipients,omitempty"`
	ChannelAgents     map[string]map[string]string `json:"channel_agents,omitempty"`
	AgentProfiles     map[string]map[string]string `json:"agent_profiles,omitempty"`
	// AgentKeys holds every agent key ever set (G5-17, D121), keyed by the key.
	AgentKeys map[string]map[string]string `json:"agent_keys,omitempty"`
	// WorkspaceRoots holds signed workspace root trust (G5-26, D127), keyed by root.
	WorkspaceRoots map[string]map[string]string `json:"workspace_roots,omitempty"`
}

// AgentHostRecord binds an agent to a host.
type AgentHostRecord struct {
	Agent string `json:"agent,omitempty"`
	Host  string `json:"host,omitempty"`
	SetIn string `json:"set_in,omitempty"`
}

// PolicyParamRecord is one policy parameter and the entry that set it.
type PolicyParamRecord struct {
	Key   string `json:"key,omitempty"`
	Value string `json:"value,omitempty"`
	SetIn string `json:"set_in,omitempty"`
}

// RollbackOrderRecord is a rollback order and the entry that ordered it.
type RollbackOrderRecord struct {
	ID        string `json:"id,omitempty"`
	Target    string `json:"target,omitempty"`
	OrderedIn string `json:"ordered_in,omitempty"`
}

// DeviceSettingsRecord holds a device's background mode and quit policy.
type DeviceSettingsRecord struct {
	BackgroundMode string `json:"background_mode,omitempty"`
	QuitPolicy     string `json:"quit_policy,omitempty"`
	SetIn          string `json:"set_in,omitempty"`
}

// ContentKeyRecord tracks a principal's content key generations: the published
// and pending generation numbers and the per-credential wraps by credential id.
type ContentKeyRecord struct {
	Published uint32                     `json:"published,omitempty"`
	Pending   uint32                     `json:"pending,omitempty"`
	Wraps     map[string]json.RawMessage `json:"wraps,omitempty"`
}

// MinorModeRecord is a minor's mode (a, b or c) and its window.
type MinorModeRecord struct {
	Mode     string `json:"mode,omitempty"`
	WindowMs uint64 `json:"window_ms,omitempty"`
	SetIn    string `json:"set_in,omitempty"`
}

// ConversationOpenRecord is a conversation's open record hash and commitment.
type ConversationOpenRecord struct {
	Open       string `json:"open,omitempty"`
	Commitment string `json:"commitment,omitempty"`
}

// UnverifiedSheetRecord is a self-admitted sheet entry that is not yet covered
// by a checkpoint.
type UnverifiedSheetRecord struct {
	Entry        string `json:"entry,omitempty"`
	SelfAdmitted bool   `json:"self_admitted,omitempty"`
	Covered      bool   `json:"covered,omitempty"`
}

// SetBImport mirrors SetAImport for the set B import: the pinned snapshot
// digest, the row counts, the maximum sequence it covers and the entry that
// recorded it.
type SetBImport struct {
	Digest     string         `json:"digest,omitempty"`
	RowCounts  map[string]int `json:"row_counts,omitempty"`
	MaxSeq     uint64         `json:"max_seq,omitempty"`
	RecordedIn string         `json:"recorded_in,omitempty"`
}

// AppRecord is one installed app in the Gate 9 app store (G9-04). It is the
// audit record of the app's lifecycle: the entry hashes below name the entries
// that installed, enabled, disabled and re-granted it. There is no separate
// journal.
type AppRecord struct {
	AppID         string   `json:"app_id,omitempty"`
	Version       string   `json:"version,omitempty"`
	PackageSHA256 string   `json:"package_sha256,omitempty"`
	PublisherKey  string   `json:"publisher_key_id,omitempty"`
	Price         string   `json:"price,omitempty"`
	Models        []string `json:"models,omitempty"`
	// Enabled is false for a freshly installed app: installing never enables.
	Enabled bool `json:"enabled,omitempty"`
	// Status is installed, enabled or disabled.
	Status      string   `json:"status,omitempty"`
	Permissions []string `json:"permissions,omitempty"`
	// InstalledIn, EnabledIn, DisabledIn and GrantSetIn are entry hashes.
	InstalledIn string `json:"installed_in,omitempty"`
	EnabledIn   string `json:"enabled_in,omitempty"`
	DisabledIn  string `json:"disabled_in,omitempty"`
	GrantSetIn  string `json:"grant_set_in,omitempty"`
}

// State is the folded authority state. Exported fields are the state proper
// and are covered by Hash; unexported fields are fold bookkeeping (the entry
// graph) and are not.
type State struct {
	Household   string                    `json:"household"`
	Genesis     string                    `json:"genesis"`
	Owner       string                    `json:"owner"`
	Mode        string                    `json:"mode"`
	Policy      genesis.Policy            `json:"policy"`
	Quorum      []string                  `json:"quorum"`
	Sheet       genesis.SheetRef          `json:"sheet"`
	Principals  map[string]*Principal     `json:"principals"`
	Nodes       map[string]*Node          `json:"nodes"`
	Credentials map[string]*Credential    `json:"credentials"`
	CreatedBy   map[string]string         `json:"created_by"` // created principal -> creator principal
	Pending     map[string]*PendingChange `json:"pending"`    // by pending entry hash
	Rejected    map[string]string         `json:"rejected"`   // entry hash -> reason
	Applied     uint64                    `json:"applied"`

	// Added in G2-FX4. Every field is omitted while empty, so states without
	// them hash as before.
	Devices           map[string]*Device          `json:"devices,omitempty"`             // G2-22, G2-24: by device id
	Offers            map[string]*Offer           `json:"offers,omitempty"`              // G2-23: by offer id
	OfferSeq          uint64                      `json:"offer_seq,omitempty"`           // G2-23: offers issued so far
	RevokedSessions   map[string]string           `json:"revoked_sessions,omitempty"`    // G2-23, G2-25: session id -> entry hash
	SessionsRevokedAt map[string]uint64           `json:"sessions_revoked_at,omitempty"` // G2-23: principal -> fold position of its last revoke-all
	RecoveryNotices   map[string]*RecoveryNotice  `json:"recovery_notices,omitempty"`    // G3-FX21: entry/admin -> notice
	CoSheets          map[string]*SheetGeneration `json:"co_sheets,omitempty"`           // G3-FX17: each co-owner's own backupKey generations, by holder/generation
	SheetHistory      map[string]*SheetGeneration `json:"sheet_history,omitempty"`       // G2-24: by decimal generation
	RecoveryHead      string                      `json:"recovery_head,omitempty"`       // G2-24: hash of the last recovery entry
	RecoveryKeys      map[string][]string         `json:"recovery_keys,omitempty"`       // G2-24, G2-25: "generation/previous_hash" -> recovery entries
	DuplicatePairs    map[string]*DuplicatePair   `json:"duplicate_pairs,omitempty"`     // G2-25
	CheckpointFaults  map[string]*CheckpointFault `json:"checkpoint_faults,omitempty"`   // G2-25
	Frozen            map[string]*Freeze          `json:"frozen,omitempty"`              // G2-25: by signer

	// Added in G3-01. Every field is omitted while empty, so a Gate 2 state
	// hashes exactly as before. The owning slices fill them; this slice adds no
	// behaviour.
	QuorumChange      *QuorumChangeRecord                `json:"quorum_change,omitempty"`      // G3: pending joint-consensus change
	QuorumHistory     []QuorumHistoryEntry               `json:"quorum_history,omitempty"`     // G3: active set per fold position
	Ranks             map[string]string                  `json:"ranks,omitempty"`              // G3: principal -> rank
	Tenure            map[string]string                  `json:"tenure,omitempty"`             // G3: principal -> entry that started the current tenure at that rank
	Released          map[string]string                  `json:"released,omitempty"`           // G3: created principal -> releasing entry hash
	Contested         map[string]*ContestRecord          `json:"contested,omitempty"`          // G3: target principal -> contest record
	Annotations       []AnnotationRecord                 `json:"annotations,omitempty"`        // G3: append-only
	OwnerCards        []OwnerCardRecord                  `json:"owner_cards,omitempty"`        // G3: append-only
	Grants            map[string]*GrantRecord            `json:"grants,omitempty"`             // G3: by grant id
	GrantUsage        map[string]*GrantUsageRecord       `json:"grant_usage,omitempty"`        // G3: by grant id, display only
	SetB              *SetBTables                        `json:"set_b,omitempty"`              // G3: set B mirror
	AgentHosts        map[string]*AgentHostRecord        `json:"agent_hosts,omitempty"`        // G3: by agent id
	PolicyParams      map[string]*PolicyParamRecord      `json:"policy_params,omitempty"`      // G3: by key
	RollbackOrders    map[string]*RollbackOrderRecord    `json:"rollback_orders,omitempty"`    // G3: by order id
	DeviceSettings    *DeviceSettingsRecord              `json:"device_settings,omitempty"`    // G3: background mode, quit policy
	ContentKeys       map[string]*ContentKeyRecord       `json:"content_keys,omitempty"`       // G3: principal -> generations
	GuardianLinks     map[string][]string                `json:"guardian_links,omitempty"`     // G3: minor -> guardians
	MinorModes        map[string]*MinorModeRecord        `json:"minor_modes,omitempty"`        // G3: minor -> mode and window
	ConversationOpens map[string]*ConversationOpenRecord `json:"conversation_opens,omitempty"` // G3: conversation id -> open record
	UnverifiedSheet   map[string]*UnverifiedSheetRecord  `json:"unverified_sheet,omitempty"`   // G3: entry hash -> self-admitted, not yet covered
	ExportSeq         uint64                             `json:"export_seq,omitempty"`         // G3: last witness export sequence seen
	SetBImport        *SetBImport                        `json:"set_b_import,omitempty"`       // G3: mirror of SetAImport
	// ImportedApprovals is the read-only archive of the set B approvals rows
	// (G3-52b, D35): id -> non-secret columns. It has no authority effect.
	ImportedApprovals map[string]map[string]string `json:"imported_approvals,omitempty"`
	// CatalogModels is the approved model catalog (G8-06): model id -> record.
	// Omitted while empty, so earlier states hash as before.
	CatalogModels map[string]CatalogRecord `json:"catalog_models,omitempty"`
	// AppStore is the Gate 9 app store (G9-04): app id -> record. It is the
	// only place app store state lives; it is written copy-on-write and never
	// through a package-level table. Omitted while empty, so earlier states
	// hash as before.
	AppStore map[string]AppRecord `json:"app_store,omitempty"`

	deps map[string][]string // entry hash -> parents (Parents and admission parents)
	idx  map[string]int      // entry hash -> place in the fold order (applied or rejected)
	pos  map[string]uint64   // applied entry hash -> position after it
	// ancIdx is the causal ancestry index (G3-02): entry hash -> the set of
	// entry hashes in its causal past. Declared here so later slices only fill
	// it; it is fold bookkeeping and is not covered by Hash.
	ancIdx map[string]map[string]bool

	// ckptSrc is the checkpoint source bound to this state (G3-FX9,
	// G3-FX11): fold bookkeeping, not covered by Hash.
	ckptSrc CheckpointSource

	// side holds the fold's other per-state side tables (G3-FX12): fold
	// bookkeeping, not covered by Hash.
	side sideTables
}

// sideTables are the per-state side tables of the fold, kept as a State field
// (G3-FX12, the FX11 pattern) instead of package-level maps keyed by *State.
// A refold's *st = *ns carries them; scratchFor clears them, as a copy never
// had entries in the old maps.
type sideTables struct {
	cover        coverFunc             // covering-checkpoint hook (causal.go)
	facts        factHistory           // fact history for views (causal.go)
	ctxView      *View                 // view of the entry being applied (causal.go)
	grantScopes  map[string]GrantScope // grants.go
	grantIssuers map[string]string     // grants.go
	idleLimits   map[string]IdleLimit  // idlelimit.go
	setAImport   *SetAImport           // import.go
	replace      ReplaceSource         // replace.go
	rv           *rvTrack              // revocation.go
	seed         func(*State)          // revocation.go (tests only)
}

// NewState returns an empty state, ready for a genesis entry.
func NewState() *State {
	return &State{
		Quorum:      []string{},
		Principals:  map[string]*Principal{},
		Nodes:       map[string]*Node{},
		Credentials: map[string]*Credential{},
		CreatedBy:   map[string]string{},
		Pending:     map[string]*PendingChange{},
		Rejected:    map[string]string{},

		Devices:           map[string]*Device{},
		Offers:            map[string]*Offer{},
		RevokedSessions:   map[string]string{},
		SessionsRevokedAt: map[string]uint64{},
		SheetHistory:      map[string]*SheetGeneration{},
		CoSheets:          map[string]*SheetGeneration{},
		RecoveryNotices:   map[string]*RecoveryNotice{},
		RecoveryKeys:      map[string][]string{},
		DuplicatePairs:    map[string]*DuplicatePair{},
		CheckpointFaults:  map[string]*CheckpointFault{},
		Frozen:            map[string]*Freeze{},

		Ranks:             map[string]string{},
		Tenure:            map[string]string{},
		Released:          map[string]string{},
		Contested:         map[string]*ContestRecord{},
		Grants:            map[string]*GrantRecord{},
		GrantUsage:        map[string]*GrantUsageRecord{},
		AgentHosts:        map[string]*AgentHostRecord{},
		PolicyParams:      map[string]*PolicyParamRecord{},
		RollbackOrders:    map[string]*RollbackOrderRecord{},
		ContentKeys:       map[string]*ContentKeyRecord{},
		GuardianLinks:     map[string][]string{},
		MinorModes:        map[string]*MinorModeRecord{},
		ConversationOpens: map[string]*ConversationOpenRecord{},
		UnverifiedSheet:   map[string]*UnverifiedSheetRecord{},

		deps:   map[string][]string{},
		idx:    map[string]int{},
		pos:    map[string]uint64{},
		ancIdx: map[string]map[string]bool{},
	}
}

// Hash is SHA-256 over the canonical JSON of the whole state (map keys
// sorted), as lower case hex. Two states with the same Hash are the same state.
func (st *State) Hash() (string, error) {
	raw, err := canon.Marshal(st)
	if err != nil {
		return "", fmt.Errorf("fold: state hash: %w", err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// PosOf returns the position after an applied entry.
func (st *State) PosOf(hash string) (uint64, bool) {
	p, ok := st.pos[hash]
	return p, ok
}

// activeCredential reports whether p has at least one active credential.
func (st *State) activeCredential(principal string) bool {
	for _, c := range st.Credentials {
		if c.Principal == principal && c.Status == CredActive {
			return true
		}
	}
	return false
}

// CanApprove reports whether a principal could ever act as an approver: a
// human of adult rank or above with an active, non-pending credential. An
// agent is never an approver, whatever its rank says.
func (st *State) CanApprove(principal string) bool {
	p := st.Principals[principal]
	if p == nil || p.AccountType != AccountHuman || !RankAtLeast(p.Rank, RankAdult) {
		return false
	}
	return st.activeCredential(principal)
}

// Approvers lists, sorted, every principal for which CanApprove is true.
func (st *State) Approvers() []string {
	out := []string{}
	for id := range st.Principals {
		if st.CanApprove(id) {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// isAncestor reports whether entry anc is in the causal past of an entry with
// the given parents. The walk skips entries placed before anc in the fold
// order: they cannot descend from it.
func (st *State) isAncestor(anc string, parents []string) bool {
	ai, ok := st.idx[anc]
	if !ok {
		return false
	}
	seen := map[string]bool{}
	stack := append([]string(nil), parents...)
	for len(stack) > 0 {
		x := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if x == anc {
			return true
		}
		if seen[x] {
			continue
		}
		seen[x] = true
		if xi, ok := st.idx[x]; !ok || xi < ai {
			continue
		}
		stack = append(stack, st.deps[x]...)
	}
	return false
}
