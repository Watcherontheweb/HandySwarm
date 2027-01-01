// Package protocol parses and validates canonical-JSON, Ed25519-signed
// protocol files. A protocol file is data only: it describes roles, rounds,
// a winner rule and a stop rule. It carries no code, no commands and no way
// to disable, skip or weaken the injection guard. Verification takes trusted
// public keys from the caller; nothing here signs on the server's behalf.
package protocol

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"skeinworks/shim/internal/node/canon"
)

// FormatVersion is the protocol file format version this package writes.
const FormatVersion = 1

// MaxBytes is the largest protocol file accepted.
const MaxBytes = 1 << 20

// Role kinds a protocol may name.
var roleKinds = []string{
	"worker", "drafter", "member", "checker", "verifier", "judge", "chair", "aggregator",
}

// Winner rules a protocol may name.
var winnerRules = []string{
	"single", "checker_accept", "verifier_pass", "majority",
	"peer_rank", "judge_pick", "chair_compile", "user_pick",
}

// Round visibilities a protocol may name.
var visibilities = []string{"blind", "open"}

// Stop conditions a protocol may name.
var stopConditions = []string{"accepted", "consensus", "rounds_done"}

// Forbidden field-name tokens. Any field whose name contains one of these,
// under any casing, is refused: a protocol file may not carry a guard,
// override, disable, skip or duration-based stop or unlock record, whatever
// it is called.
var forbiddenTokens = []string{
	"guard", "override", "disable", "skip", "bypass", "unlock",
	"timer", "sleep", "duration", "timeout", "delay", "ttl",
	"expire", "expiry", "deadline", "wait",
	"after", "until", "elapsed", "clock", "time",
	"second", "minute", "hour", "milli", "micro", "nano",
	"_ms", "ms_", "secs", "when",
}

// Refusal errors.
var (
	ErrMalformed      = errors.New("protocol: malformed file")
	ErrNotCanonical   = errors.New("protocol: file is not canonical JSON")
	ErrUnknownField   = errors.New("protocol: unknown field")
	ErrForbiddenField = errors.New("protocol: forbidden field")
	ErrUnknownKind    = errors.New("protocol: unknown kind")
	ErrCountOverBound = errors.New("protocol: count is over the bound")
	ErrLimitsLooser   = errors.New("protocol: limits are looser than household caps")
	ErrBuiltinKey     = errors.New("protocol: builtin claimed by a non-release key")
	ErrBadSignature   = errors.New("protocol: signature does not verify")
	ErrUnknownAuthor  = errors.New("protocol: author key is not trusted")
	ErrDowngrade      = errors.New("protocol: version is a downgrade")
)

// Role is one role a protocol defines.
type Role struct {
	ID                  string `json:"id"`
	Kind                string `json:"kind"`
	Count               int    `json:"count"`
	Category            string `json:"category"`
	DifferentFamilyFrom string `json:"different_family_from,omitempty"`
	PinnedModel         string `json:"pinned_model,omitempty"`
}

// Round is one round of a protocol. Input is exactly one of Task or
// FromRounds: an input task, or the outputs of earlier rounds.
type Round struct {
	ID           string   `json:"id"`
	Participants []string `json:"participants"`
	Task         string   `json:"task,omitempty"`
	FromRounds   []string `json:"from_rounds,omitempty"`
	Visibility   string   `json:"visibility"`
}

// Stop is the stop rule. Only counts and a condition; no duration.
type Stop struct {
	MaxRounds    int    `json:"max_rounds"`
	MaxRevisions int    `json:"max_revisions"`
	Condition    string `json:"condition"`
}

// Limits are optional protocol limits. They may only be stricter than the
// household caps; a looser limit is refused.
type Limits struct {
	MaxRounds       int `json:"max_rounds,omitempty"`
	MaxRevisions    int `json:"max_revisions,omitempty"`
	MaxParticipants int `json:"max_participants,omitempty"`
}

// File is a protocol file. Signature is the hex Ed25519 signature over the
// canonical bytes of the file with this field omitted.
type File struct {
	ID          string  `json:"id"`
	Version     int     `json:"version"`
	Name        string  `json:"name"`
	Description string  `json:"description"`
	AuthorKey   string  `json:"author_key"`
	Builtin     bool    `json:"builtin"`
	Roles       []Role  `json:"roles"`
	Rounds      []Round `json:"rounds"`
	Winner      string  `json:"winner"`
	Stop        Stop    `json:"stop"`
	Limits      *Limits `json:"limits,omitempty"`
	Signature   string  `json:"signature"`
}

// Caps are the household caps a protocol file is checked against.
type Caps struct {
	RoleCount    int
	Participants int
	Rounds       int
	MaxRounds    int
	MaxRevisions int
}

// Trust holds the trusted public keys the caller supplies. Authors maps a
// hex author key to its trusted public key; Release maps hex keys that may
// claim builtin; Known maps a protocol id to the latest version accepted.
type Trust struct {
	Authors map[string]ed25519.PublicKey
	Release map[string]ed25519.PublicKey
	Known   map[string]int
}

// SigningBytes returns the canonical bytes signed for f: the canonical JSON
// of f with the signature field omitted.
func SigningBytes(f File) ([]byte, error) {
	f.Signature = ""
	return canon.Marshal(f)
}

// Sign signs f with priv and returns the file with its signature set.
func Sign(f File, priv ed25519.PrivateKey) (File, error) {
	b, err := SigningBytes(f)
	if err != nil {
		return File{}, err
	}
	f.Signature = hex.EncodeToString(ed25519.Sign(priv, b))
	return f, nil
}

// Parse checks that raw is canonical JSON, carries no forbidden field, and
// is structurally valid against caps. It does not check the signature or
// trust; use Verify for that.
func Parse(raw []byte, caps Caps) (File, error) {
	if len(raw) == 0 || len(raw) > MaxBytes {
		return File{}, ErrMalformed
	}
	// Syntax first, so that a file that parses but is not in canonical form
	// is always reported as non-canonical rather than as malformed.
	var probe any
	syn := json.NewDecoder(bytes.NewReader(raw))
	syn.UseNumber()
	if err := syn.Decode(&probe); err != nil {
		return File{}, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if syn.More() {
		return File{}, fmt.Errorf("%w: trailing data", ErrMalformed)
	}
	canonBytes, err := canon.Canonicalize(raw)
	if err != nil {
		return File{}, fmt.Errorf("%w: %v", ErrNotCanonical, err)
	}
	if !bytes.Equal(canonBytes, raw) {
		return File{}, ErrNotCanonical
	}
	if err := scanForbidden(probe); err != nil {
		return File{}, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var f File
	if err := dec.Decode(&f); err != nil {
		if strings.Contains(err.Error(), "unknown field") {
			return File{}, fmt.Errorf("%w: %v", ErrUnknownField, err)
		}
		return File{}, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if dec.More() {
		return File{}, fmt.Errorf("%w: trailing data", ErrMalformed)
	}
	if err := validate(f, caps); err != nil {
		return File{}, err
	}
	return f, nil
}

// Verify parses raw and then checks the Ed25519 signature against the
// trusted author keys, refuses a builtin claim by a non-release key, and
// refuses a downgrade to a lower version of a known id.
func Verify(raw []byte, trust Trust, caps Caps) (File, error) {
	f, err := Parse(raw, caps)
	if err != nil {
		return File{}, err
	}
	pub, ok := trust.Authors[f.AuthorKey]
	if !ok {
		return File{}, fmt.Errorf("%w: %s", ErrUnknownAuthor, f.AuthorKey)
	}
	preimage, err := SigningBytes(f)
	if err != nil {
		return File{}, err
	}
	sig, err := hex.DecodeString(f.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return File{}, ErrBadSignature
	}
	if !ed25519.Verify(pub, preimage, sig) {
		return File{}, ErrBadSignature
	}
	if f.Builtin {
		rel, ok := trust.Release[f.AuthorKey]
		if !ok || !pub.Equal(rel) {
			return File{}, ErrBuiltinKey
		}
	}
	if latest, ok := trust.Known[f.ID]; ok && f.Version < latest {
		return File{}, fmt.Errorf("%w: %s is version %d, latest is %d", ErrDowngrade, f.ID, f.Version, latest)
	}
	return f, nil
}

func scanForbidden(v any) error {
	switch t := v.(type) {
	case map[string]any:
		for k, child := range t {
			lk := strings.ToLower(k)
			for _, tok := range forbiddenTokens {
				if strings.Contains(lk, tok) {
					return fmt.Errorf("%w: %q", ErrForbiddenField, k)
				}
			}
			if err := scanForbidden(child); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range t {
			if err := scanForbidden(child); err != nil {
				return err
			}
		}
	}
	return nil
}

func validate(f File, caps Caps) error {
	if f.ID == "" {
		return fmt.Errorf("%w: id is empty", ErrMalformed)
	}
	if f.Version < 1 {
		return fmt.Errorf("%w: version must be a positive integer", ErrMalformed)
	}
	if f.Name == "" {
		return fmt.Errorf("%w: name is empty", ErrMalformed)
	}
	if f.Description == "" {
		return fmt.Errorf("%w: description is empty", ErrMalformed)
	}
	ak, err := hex.DecodeString(f.AuthorKey)
	if err != nil || len(ak) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: author_key is not a 32-byte hex key", ErrMalformed)
	}
	sig, err := hex.DecodeString(f.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: signature is not a 64-byte hex signature", ErrMalformed)
	}
	if len(f.Roles) == 0 {
		return fmt.Errorf("%w: a protocol needs at least one role", ErrMalformed)
	}
	roleIDs := map[string]bool{}
	for _, r := range f.Roles {
		if r.ID == "" || roleIDs[r.ID] {
			return fmt.Errorf("%w: role id is empty or duplicated", ErrMalformed)
		}
		roleIDs[r.ID] = true
		if !known(roleKinds, r.Kind) {
			return fmt.Errorf("%w: role kind %q", ErrUnknownKind, r.Kind)
		}
		if r.Count < 1 || r.Count > caps.RoleCount {
			return fmt.Errorf("%w: role %q count", ErrCountOverBound, r.ID)
		}
		if r.Category == "" {
			return fmt.Errorf("%w: role %q has no model category", ErrMalformed, r.ID)
		}
		if r.DifferentFamilyFrom != "" && r.DifferentFamilyFrom == r.ID {
			return fmt.Errorf("%w: role %q must not differ from itself", ErrMalformed, r.ID)
		}
	}
	if len(f.Rounds) == 0 {
		return fmt.Errorf("%w: a protocol needs at least one round", ErrMalformed)
	}
	if len(f.Rounds) > caps.Rounds {
		return ErrCountOverBound
	}
	earlier := map[string]bool{}
	for _, rd := range f.Rounds {
		if rd.ID == "" || earlier[rd.ID] {
			return fmt.Errorf("%w: round id is empty or duplicated", ErrMalformed)
		}
		if !known(visibilities, rd.Visibility) {
			return fmt.Errorf("%w: visibility %q", ErrUnknownKind, rd.Visibility)
		}
		if len(rd.Participants) == 0 {
			return fmt.Errorf("%w: round %q has no participants", ErrMalformed, rd.ID)
		}
		if len(rd.Participants) > caps.Participants {
			return ErrCountOverBound
		}
		for _, p := range rd.Participants {
			if !roleIDs[p] {
				return fmt.Errorf("%w: participant %q is not a role", ErrMalformed, p)
			}
		}
		hasTask := rd.Task != ""
		hasRounds := len(rd.FromRounds) > 0
		if hasTask == hasRounds {
			return fmt.Errorf("%w: round %q needs exactly one input", ErrMalformed, rd.ID)
		}
		if hasRounds {
			for _, src := range rd.FromRounds {
				if !earlier[src] {
					return fmt.Errorf("%w: round %q input %q is not an earlier round", ErrMalformed, rd.ID, src)
				}
			}
		}
		earlier[rd.ID] = true
	}
	if !known(winnerRules, f.Winner) {
		return fmt.Errorf("%w: winner %q", ErrUnknownKind, f.Winner)
	}
	if f.Stop.MaxRounds < 1 || f.Stop.MaxRounds > caps.MaxRounds {
		return ErrCountOverBound
	}
	if f.Stop.MaxRevisions < 1 || f.Stop.MaxRevisions > caps.MaxRevisions {
		return ErrCountOverBound
	}
	if !known(stopConditions, f.Stop.Condition) {
		return fmt.Errorf("%w: stop condition %q", ErrUnknownKind, f.Stop.Condition)
	}
	if f.Limits != nil {
		if f.Limits.MaxRounds != 0 && (f.Limits.MaxRounds < 1 || f.Limits.MaxRounds > caps.MaxRounds) {
			return ErrLimitsLooser
		}
		if f.Limits.MaxRevisions != 0 && (f.Limits.MaxRevisions < 1 || f.Limits.MaxRevisions > caps.MaxRevisions) {
			return ErrLimitsLooser
		}
		if f.Limits.MaxParticipants != 0 && (f.Limits.MaxParticipants < 1 || f.Limits.MaxParticipants > caps.Participants) {
			return ErrLimitsLooser
		}
	}
	return nil
}

func known(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}
