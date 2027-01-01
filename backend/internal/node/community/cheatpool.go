// Package community: pooled cheat flags.
//
// Pooled cheat flags are INCOMING suggestions only. They arrive inside a
// recommendation file whose signatures already verified, they are held as
// suggestions marked Pooled, and they never change ranking until an admin
// confirms them with a signed action. Outgoing sharing of cheat flags is not
// built: the proposed default O19 is not shared, so OutgoingCheatFlags refuses
// at every sharing level.
package community

import (
	"errors"

	"skeinworks/shim/internal/node/cheatflag"
)

// ErrNotShared is returned for every outgoing cheat flag request. Cheat flags
// are incoming suggestions only; nothing here is shared at any level.
var ErrNotShared = errors.New("community: cheat flags are not shared at any level")

// ErrUnverifiedFile is returned when pooled flags are offered from a
// recommendation file whose signatures have not verified.
var ErrUnverifiedFile = errors.New("community: pooled cheat flags need a verified recommendation file")

// ErrBadFamily is returned when a pooled flag names no auditor family.
var ErrBadFamily = errors.New("community: a pooled cheat flag names no auditor family")

// ErrBadStatus is returned when a pooled flag carries no status.
var ErrBadStatus = errors.New("community: a pooled cheat flag carries no status")

// ErrBadEvidence is returned when a pooled flag carries no evidence.
var ErrBadEvidence = errors.New("community: a pooled cheat flag carries no evidence")

// ErrBadOrigin is returned when a suggestion names an origin this node does not
// know.
var ErrBadOrigin = errors.New("community: a cheat flag suggestion names an unknown origin")

// Origin says where a cheat flag suggestion came from.
type Origin string

const (
	// OriginLocal is a flag this node raised itself.
	OriginLocal Origin = "local"
	// OriginPooled is a flag that arrived in a verified recommendation file.
	OriginPooled Origin = "pooled"
)

// KnownOrigin reports whether o is an origin this node recognises.
func KnownOrigin(o Origin) bool { return o == OriginLocal || o == OriginPooled }

// PooledFlag is one cheat flag carried by a verified recommendation file.
type PooledFlag struct {
	// Family is the auditor family that raised the flag. When empty the file
	// level family is used.
	Family string
	// Status is the cheat flag status as reported by the file.
	Status cheatflag.Status
	// Evidence is the synthetic evidence string carried with the flag.
	Evidence string
}

// PooledFile is the cheat flag part of a recommendation file.
type PooledFile struct {
	// Verified is set by the caller only after the file's signatures verified.
	// Pooled flags from an unverified file are refused.
	Verified bool
	// Family is the auditor family of the file, used for flags that name none.
	Family string
	// Flags are the pooled flags the file carries.
	Flags []PooledFlag
}

// Suggestion is a cheat flag suggestion held by the node. A suggestion marked
// OriginPooled never changes ranking until Confirmed is set by an admin signed
// action.
type Suggestion struct {
	Family    string
	Status    cheatflag.Status
	Evidence  string
	Origin    Origin
	Confirmed bool
}

// AffectsRanking reports whether this suggestion is allowed to move ranking.
// Only an admin confirmed suggestion does.
func (s Suggestion) AffectsRanking() bool { return s.Confirmed }

// OutgoingCheatFlags never returns flags. Cheat flags are incoming suggestions
// only and the proposed default O19 is not shared, so this refuses at every
// sharing level, signed opt-in or not.
func OutgoingCheatFlags(s Settings) ([]Suggestion, error) {
	_ = s
	return nil, ErrNotShared
}

// IncomingPooled turns the cheat flags of a verified recommendation file into
// suggestions marked Pooled. The file must already be verified by the caller;
// an unverified file is refused. The returned suggestions are never confirmed
// and never change ranking on their own.
func IncomingPooled(file PooledFile) ([]Suggestion, error) {
	if !file.Verified {
		return nil, ErrUnverifiedFile
	}
	if file.Family == "" {
		return nil, ErrBadFamily
	}
	out := make([]Suggestion, 0, len(file.Flags))
	for _, f := range file.Flags {
		family := f.Family
		if family == "" {
			family = file.Family
		}
		if family == "" {
			return nil, ErrBadFamily
		}
		if f.Status == "" {
			return nil, ErrBadStatus
		}
		if f.Evidence == "" {
			return nil, ErrBadEvidence
		}
		out = append(out, Suggestion{
			Family:    family,
			Status:    f.Status,
			Evidence:  f.Evidence,
			Origin:    OriginPooled,
			Confirmed: false,
		})
	}
	return out, nil
}

// Confirm lifts a suggestion so that it may move ranking. Only a signed admin
// action does this: an unsigned call leaves the suggestion unconfirmed, and an
// unknown origin is refused.
func Confirm(s Suggestion, adminSigned bool) (Suggestion, error) {
	if !KnownOrigin(s.Origin) {
		return Suggestion{}, ErrBadOrigin
	}
	status, err := cheatflag.AdminConfirm(s.Status, adminSigned)
	if err != nil {
		return Suggestion{}, err
	}
	s.Status = status
	s.Confirmed = adminSigned
	return s, nil
}

// Counted returns the suggestions that are allowed to move ranking. Pooled
// suggestions are absent from it until an admin confirms them.
func Counted(suggestions []Suggestion) []Suggestion {
	var out []Suggestion
	for _, s := range suggestions {
		if s.AffectsRanking() {
			out = append(out, s)
		}
	}
	return out
}

// Pooled returns the suggestions that arrived in a verified recommendation
// file, confirmed or not.
func Pooled(suggestions []Suggestion) []Suggestion {
	var out []Suggestion
	for _, s := range suggestions {
		if s.Origin == OriginPooled {
			out = append(out, s)
		}
	}
	return out
}

// RankEffect sums the penalty of the confirmed suggestions only. Unconfirmed
// pooled suggestions contribute nothing, so a pooled flag never changes
// ranking until an admin confirms it.
func RankEffect(suggestions []Suggestion) (float64, error) {
	var total float64
	for _, s := range suggestions {
		if !s.AffectsRanking() {
			continue
		}
		p, err := cheatflag.Penalty(s.Status)
		if err != nil {
			return 0, err
		}
		total += p
	}
	return total, nil
}

// Pool holds the cheat flag suggestions the node currently carries. Nothing in
// a Pool is ever shared outward.
type Pool struct {
	suggestions []Suggestion
}

// NewPool returns an empty pool.
func NewPool() *Pool { return &Pool{} }

// Add stores a suggestion. A suggestion that is already confirmed on the way in
// is refused: only Confirm, with a signed admin action, lifts a suggestion.
func (p *Pool) Add(s Suggestion) error {
	if !KnownOrigin(s.Origin) {
		return ErrBadOrigin
	}
	if s.Confirmed {
		return ErrBadStatus
	}
	p.suggestions = append(p.suggestions, s)
	return nil
}

// Suggestions returns a copy of everything the pool holds.
func (p *Pool) Suggestions() []Suggestion {
	return append([]Suggestion(nil), p.suggestions...)
}

// Pooled returns a copy of the suggestions that came from a recommendation file.
func (p *Pool) Pooled() []Suggestion { return Pooled(p.suggestions) }

// Confirm lifts the suggestion at index i with a signed admin action.
func (p *Pool) Confirm(i int, adminSigned bool) error {
	if i < 0 || i >= len(p.suggestions) {
		return ErrBadOrigin
	}
	lifted, err := Confirm(p.suggestions[i], adminSigned)
	if err != nil {
		return err
	}
	p.suggestions[i] = lifted
	return nil
}

// RankEffect is the ranking effect of the confirmed suggestions in the pool.
func (p *Pool) RankEffect() (float64, error) { return RankEffect(p.suggestions) }

// Share is never available: cheat flags do not leave the node.
func (p *Pool) Share(_ Settings) ([]Suggestion, error) { return nil, ErrNotShared }
