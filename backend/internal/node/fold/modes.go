package fold

// G3-28: multi-user mode and templates (plan 0.1, 3.4, 4.8), and the one
// place where the Gate 2 ErrNotInGate2 refusals become mode checks.
//
// mode.switch {mode, template}: in solo mode the owner switches multi-user
// mode on at once (no peer exists, R2), naming a template (household,
// company or other). Switching back to solo is a pending change that needs an
// independent peer's approval (peer.approve, G3-31, completes it through
// CompleteModeSwitch); it is refused while any principal other than the
// owner holds adult rank or above (flag 1 default).
//
// The mode and template are kept in State.Mode as "solo" or
// "multi/<template>", so they are part of the state hash; Gate 2 code that
// compares State.Mode with genesis.ModeSolo keeps working.
//
// In solo mode every multi-user path stays refused with ErrNotInSoloMode
// (the same error as ErrNotInGate2). In multi mode the path is handed to the
// rule a later slice registers with RegisterMultiRule (rank.change G3-29,
// peer approval G3-31, ...); with no rule registered yet it is refused with
// ErrNotYet. Nothing here reads a clock.

import (
	"fmt"
	"strings"
	"sync"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/genesis"
)

// Modes, templates and features.
const (
	ModeSolo  = genesis.ModeSolo
	ModeMulti = "multi"

	TemplateHousehold = "household"
	TemplateCompany   = "company"
	TemplateOther     = "other"

	// FeatureMultiUser is every multi-user path (any template).
	FeatureMultiUser = "multi_user"
	// FeatureHousehold is the household paths: minor and converted ranks,
	// guardians and minor modes (household template only).
	FeatureHousehold = "household"
)

// Names of the multi-mode rules the Gate 2 refusals hand over to. rank.change
// and peer.approve use their kind names.
const (
	MultiOwnership     = "principal.create/ownership" // creating an owner or co-owner
	MultiHouseholdRank = "principal.create/household" // creating a minor or converted principal
	MultiPeerApproval  = "peer_approval"              // a pending change that needs an independent peer
	MultiOtherPerson   = "other_person"               // acting on another person's credential
)

// Events of this file.
const (
	EventModeSwitched      = "mode.switched"
	EventModeSwitchPending = "mode.switch_pending"
)

// ErrNotInSoloMode refuses a multi-user path in solo mode. It is the Gate 2
// ErrNotInGate2 under its Gate 3 name, so either matches with errors.Is.
var ErrNotInSoloMode = ErrNotInGate2

// ErrNotInTemplate refuses a feature the household's template does not enable.
var ErrNotInTemplate = fmt.Errorf("%w: the household template does not enable this", ErrNotAuthorized)

// ErrIdleNeverInMulti refuses an idle limit of never in multi-user mode.
var ErrIdleNeverInMulti = fmt.Errorf("%w: an idle limit of never is not available in multi-user mode", ErrNotAuthorized)

// ModeSwitchBody is the body of mode.switch.
type ModeSwitchBody struct {
	Mode     string `json:"mode"`
	Template string `json:"template,omitempty"`
}

// MultiRule is the rule a later slice registers for a multi-user path.
type MultiRule func(st *State, e entry.Entry, hash string) ([]Event, error)

var (
	multiMu    sync.Mutex
	multiRules = map[string]MultiRule{}
)

// RegisterMultiRule registers the multi-mode rule for name. Register at init
// time; a name is registered once.
func RegisterMultiRule(name string, fn MultiRule) {
	multiMu.Lock()
	defer multiMu.Unlock()
	if _, dup := multiRules[name]; dup {
		panic("fold: multi-user rule registered twice: " + name)
	}
	multiRules[name] = fn
}

// setMultiRule replaces the rule for name and returns a function that puts
// the previous one back (tests).
func setMultiRule(name string, fn MultiRule) func() {
	multiMu.Lock()
	prev, had := multiRules[name]
	multiRules[name] = fn
	multiMu.Unlock()
	return func() {
		multiMu.Lock()
		defer multiMu.Unlock()
		if had {
			multiRules[name] = prev
		} else {
			delete(multiRules, name)
		}
	}
}

// passMulti is the mode check that replaces an ErrNotInGate2 refusal: in
// solo mode the refusal stays; in multi mode the rule registered for name
// decides.
func passMulti(st *State, name string, e entry.Entry, hash, what string) ([]Event, error) {
	if !Multi(st) {
		return nil, fmt.Errorf("%w: %s", ErrNotInSoloMode, what)
	}
	multiMu.Lock()
	fn := multiRules[name]
	multiMu.Unlock()
	if fn == nil {
		return nil, fmt.Errorf("%w: multi-user rule %s", ErrNotYet, name)
	}
	return fn(st, e, hash)
}

// Multi reports whether the household is in multi-user mode.
func Multi(st *State) bool { return strings.HasPrefix(st.Mode, ModeMulti+"/") }

// Template returns the multi-user template, or empty in solo mode.
func Template(st *State) string {
	if !Multi(st) {
		return ""
	}
	return strings.TrimPrefix(st.Mode, ModeMulti+"/")
}

// Household reports whether the household runs the household template.
func Household(st *State) bool { return Template(st) == TemplateHousehold }

// TemplateAllows reports whether the household's mode and template enable
// feature.
func TemplateAllows(st *State, feature string) bool {
	switch feature {
	case FeatureMultiUser:
		return Multi(st)
	case FeatureHousehold:
		return Household(st)
	}
	return false
}

var validTemplates = map[string]bool{TemplateHousehold: true, TemplateCompany: true, TemplateOther: true}

func init() {
	registerKind(KindModeSwitch, applyModeSwitch)
	RegisterAdmissionCheck(func(_ *View, st *State, e entry.Entry) error {
		if e.Kind != KindSessionIdleLimit || !Multi(st) {
			return nil
		}
		var b IdleLimitBody
		if decodeStrict(e.Body, &b) == nil && b.Never {
			return ErrIdleNeverInMulti
		}
		return nil
	})
}

// otherAdults reports whether a principal other than the owner holds adult
// rank or above.
func otherAdults(st *State) bool {
	for id, p := range st.Principals {
		if id != st.Owner && p.AccountType == AccountHuman && RankAtLeast(p.Rank, RankAdult) {
			return true
		}
	}
	return false
}

func applyModeSwitch(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b ModeSwitchBody
	bad := func(why string) error {
		if !Multi(st) {
			// Gate 2 refused every mode.switch: an invalid one in solo mode
			// is still that refusal as well as an invalid body.
			return fmt.Errorf("%w: %w: %s", ErrNotInSoloMode, ErrInvalidBody, why)
		}
		return fmt.Errorf("%w: %s", ErrInvalidBody, why)
	}
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, bad(err.Error())
	}
	switch b.Mode {
	case ModeMulti:
		if !validTemplates[b.Template] {
			return nil, bad("multi-user mode needs a template: household, company or other")
		}
	case ModeSolo:
		if b.Template != "" {
			return nil, bad("solo mode has no template")
		}
	default:
		return nil, bad("unknown mode")
	}
	author, cred, err := st.author(e)
	if err != nil {
		return nil, err
	}
	if author.ID != st.Owner || author.AccountType != AccountHuman {
		return nil, fmt.Errorf("%w: only the owner switches the mode", ErrNotAuthorized)
	}
	if b.Mode == ModeMulti {
		if Multi(st) {
			return nil, fmt.Errorf("%w: already in multi-user mode", ErrConflict)
		}
		st.Mode = ModeMulti + "/" + b.Template
		return []Event{
			{Kind: EventModeSwitched, Principal: author.ID, Subject: st.Mode},
			{Kind: EventSoloApplied, Principal: author.ID, Subject: st.Mode},
		}, nil
	}
	if !Multi(st) {
		return nil, fmt.Errorf("%w: already in solo mode", ErrConflict)
	}
	if otherAdults(st) {
		return nil, fmt.Errorf("%w: another adult or higher exists; demote or revoke them first", ErrConflict)
	}
	for _, p := range st.Pending {
		if p.Kind == KindModeSwitch && p.Status == PendingOpen {
			return nil, fmt.Errorf("%w: a mode switch is already pending", ErrConflict)
		}
	}
	st.Pending[hash] = &PendingChange{Entry: hash, Kind: KindModeSwitch, Author: author.ID, AuthorCredential: cred.ID, Subject: ModeSolo, Status: PendingOpen}
	return []Event{{Kind: EventModeSwitchPending, Principal: author.ID, Subject: ModeSolo}}, nil
}

// CompleteModeSwitch applies an approved pending switch back to solo mode: the
// peer approval rule (G3-31) calls it with the approving entry's hash.
func CompleteModeSwitch(st *State, pending, by string) error {
	p := st.Pending[pending]
	if p == nil || p.Kind != KindModeSwitch || p.Status != PendingOpen {
		return fmt.Errorf("%w: not a pending mode switch", ErrConflict)
	}
	if otherAdults(st) {
		return fmt.Errorf("%w: another adult or higher exists", ErrConflict)
	}
	st.Mode = ModeSolo
	p.Status = PendingApproved
	p.ResolvedBy = by
	return nil
}
