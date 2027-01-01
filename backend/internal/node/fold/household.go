package fold

import (
	"encoding/json"
	"fmt"
	"sort"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/expiry"
)

// G3-38: the household template's authority rules (plan 4.8, 4.6, 3.7,
// 6.4a A1, owner ruling 8).
//
//   - guardian.link / guardian.unlink {minor, guardian}: by the owner or an
//     existing guardian of the minor.
//   - minor.mode_set {minor, mode, scope, not_after_ms, claimed_ms}: mode a
//     (a cap below high-risk), b (a guardian-signed window ending at
//     not_after_ms, at most the policy maximum, default 7 days; it begins when
//     admitted and has no start bound, ruled flag 1) or c. One guardian's
//     passkey, in force at once.
//   - minor.convert {minor, confirm_phrase_hash}: one guardian's passkey, in
//     force at once; converted rank, the minor's sessions reset, standing
//     grants for the minor suspended, a push to every adult.
//
// Never self-grantable: a mode or conversion whose author is the subject, not
// a guardian of the subject, signed by a pending credential, not from the
// guardian's personal device, or from a minor-used client is refused.
//
// A1: from a minor-used client only grant.reduce and grant.revoke of a grant
// acting for the author (the minor itself) are accepted.

const (
	MinorModeA = "a"
	MinorModeB = "b"
	MinorModeC = "c"

	// MinorModeBMaxMs is the default policy maximum of a mode b window.
	MinorModeBMaxMs = int64(7 * 24 * 60 * 60 * 1000)

	AnnotationGrantSuspended = "household.grant_suspended"

	// G3-38c: a guardian edit of a minor (link, unlink, mode_set, convert);
	// Subject the minor, Entry the edit, Reason its author.
	AnnotationGuardianEdit = "household.guardian_edit"

	// ContestGuardian is the G3-34 contest kind of concurrent guardian edits.
	ContestGuardian = "guardian"

	EventGuardianContested = "household.guardian_contested"

	EventGuardianLinked   = "household.guardian_linked"
	EventGuardianUnlinked = "household.guardian_unlinked"
	EventMinorModeSet     = "household.minor_mode_set"
	EventMinorConverted   = "household.minor_converted"
)

// GuardianLinkBody is the body of guardian.link and guardian.unlink.
type GuardianLinkBody struct {
	Minor    string `json:"minor"`
	Guardian string `json:"guardian"`
}

// MinorModeSetBody is the body of minor.mode_set. There is no start field.
type MinorModeSetBody struct {
	Minor      string   `json:"minor"`
	Mode       string   `json:"mode"`
	Scope      []string `json:"scope,omitempty"`
	NotAfterMs int64    `json:"not_after_ms,omitempty"`
	ClaimedMs  int64    `json:"claimed_ms,omitempty"`
}

// MinorConvertBody is the body of minor.convert.
type MinorConvertBody struct {
	Minor             string `json:"minor"`
	ConfirmPhraseHash string `json:"confirm_phrase_hash"`
}

func init() {
	registerKind(KindGuardianLink, applyGuardianLink)
	registerKind(KindGuardianUnlink, applyGuardianUnlink)
	registerKind(KindMinorModeSet, applyMinorModeSet)
	registerKind(KindMinorConvert, applyMinorConvert)
	RegisterAdmissionCheck(householdA1)
}

// hhContest runs before a guardian edit's effects (G3-38c). Edits of the
// same minor by another author that are not in this edit's causal past
// contest: the minor is locked (Contested, kind guardian) until an
// ownership.resolve picks the edit that stands. An edit that already sees
// the whole contest is refused while it lasts; one concurrent with it joins.
func hhContest(st *State, e entry.Entry, hash, minor, author string) ([]Event, error) {
	deps := depsOf(e)
	rec := st.Contested[minor]
	if rec != nil && rec.Kind != ContestGuardian {
		return nil, ErrContested
	}
	if rec != nil {
		sees := true
		for _, h := range rec.Entries {
			if !st.isAncestor(h, deps) {
				sees = false
			}
		}
		if sees {
			return nil, ErrContested
		}
	}
	var rivals []string
	for _, a := range st.Annotations {
		if a.Kind == AnnotationGuardianEdit && a.Subject == minor && a.Reason != author && !st.isAncestor(a.Entry, deps) {
			rivals = append(rivals, a.Entry)
		}
	}
	st.Annotations = append(st.Annotations, AnnotationRecord{Kind: AnnotationGuardianEdit, Subject: minor, Entry: hash, Reason: author})
	if len(rivals) == 0 && rec == nil {
		return nil, nil
	}
	if rec == nil {
		rec = &ContestRecord{Kind: ContestGuardian}
		st.Contested[minor] = rec
	}
	for _, h := range append(rivals, hash) {
		if !contains(rec.Entries, h) {
			rec.Entries = append(rec.Entries, h)
		}
	}
	sort.Strings(rec.Entries)
	return []Event{{Kind: EventGuardianContested, Principal: author, Subject: minor}}, nil
}

// ResolveGuardianContest makes the winning edit stand (G3-38c, called from
// contest.go's ownership.resolve): its mode, or its link or unlink. A
// conversion is never undone (its rank, session reset and suspensions stay).
func ResolveGuardianContest(st *State, winner entry.Entry, hash string) error {
	switch winner.Kind {
	case KindMinorModeSet:
		var b MinorModeSetBody
		if err := decodeStrict(winner.Body, &b); err != nil {
			return err
		}
		rec := &MinorModeRecord{Mode: b.Mode, SetIn: hash}
		if b.Mode == MinorModeB {
			rec.WindowMs = uint64(b.NotAfterMs)
		}
		st.MinorModes[b.Minor] = rec
	case KindGuardianLink, KindGuardianUnlink:
		var b GuardianLinkBody
		if err := decodeStrict(winner.Body, &b); err != nil {
			return err
		}
		gs := without(st.GuardianLinks[b.Minor], b.Guardian)
		if winner.Kind == KindGuardianLink {
			gs = append(gs, b.Guardian)
			sort.Strings(gs)
		}
		if len(gs) == 0 {
			delete(st.GuardianLinks, b.Minor)
		} else {
			st.GuardianLinks[b.Minor] = gs
		}
	case KindMinorConvert:
	default:
		return fmt.Errorf("%w: not a guardian edit", ErrInvalidBody)
	}
	return nil
}

func isGuardian(st *State, minor, p string) bool {
	return contains(st.GuardianLinks[minor], p)
}

func hhMinor(st *State, id string) (*Principal, error) {
	p := st.Principals[id]
	if p == nil || p.AccountType != AccountHuman || p.Rank != RankMinor {
		return nil, fmt.Errorf("%w: %s is not a minor", ErrInvalidBody, id)
	}
	return p, nil
}

func hhLinkCommon(st *State, e entry.Entry) (*Principal, GuardianLinkBody, error) {
	var b GuardianLinkBody
	if !Multi(st) {
		return nil, b, fmt.Errorf("%w: guardian links", ErrNotInSoloMode)
	}
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, b, err
	}
	if b.Minor == "" || b.Guardian == "" {
		return nil, b, fmt.Errorf("%w: a link names a minor and a guardian", ErrInvalidBody)
	}
	if _, err := hhMinor(st, b.Minor); err != nil {
		return nil, b, err
	}
	author, _, err := st.author(e)
	if err != nil {
		return nil, b, err
	}
	if author.ID == b.Minor {
		return nil, b, fmt.Errorf("%w: a minor never edits its own guardians", ErrNotAuthorized)
	}
	if author.ID != st.Owner && !isGuardian(st, b.Minor, author.ID) {
		return nil, b, fmt.Errorf("%w: only the owner or a guardian of the minor edits its guardians", ErrNotAuthorized)
	}
	return author, b, nil
}

func applyGuardianLink(st *State, e entry.Entry, hash string) ([]Event, error) {
	author, b, err := hhLinkCommon(st, e)
	if err != nil {
		return nil, err
	}
	g := st.Principals[b.Guardian]
	if g == nil || g.AccountType != AccountHuman || !RankAtLeast(g.Rank, RankAdult) {
		return nil, fmt.Errorf("%w: a guardian is an adult person", ErrInvalidBody)
	}
	if isGuardian(st, b.Minor, b.Guardian) {
		return nil, fmt.Errorf("%w: already a guardian", ErrConflict)
	}
	cev, err := hhContest(st, e, hash, b.Minor, author.ID)
	if err != nil {
		return nil, err
	}
	gs := append(append([]string{}, st.GuardianLinks[b.Minor]...), b.Guardian)
	sort.Strings(gs)
	st.GuardianLinks[b.Minor] = gs
	return append(cev, Event{Kind: EventGuardianLinked, Principal: author.ID, Subject: b.Minor}), nil
}

func applyGuardianUnlink(st *State, e entry.Entry, hash string) ([]Event, error) {
	author, b, err := hhLinkCommon(st, e)
	if err != nil {
		return nil, err
	}
	if !isGuardian(st, b.Minor, b.Guardian) {
		return nil, fmt.Errorf("%w: not a guardian", ErrConflict)
	}
	cev, err := hhContest(st, e, hash, b.Minor, author.ID)
	if err != nil {
		return nil, err
	}
	st.GuardianLinks[b.Minor] = without(st.GuardianLinks[b.Minor], b.Guardian)
	if len(st.GuardianLinks[b.Minor]) == 0 {
		delete(st.GuardianLinks, b.Minor)
	}
	return append(cev, Event{Kind: EventGuardianUnlinked, Principal: author.ID, Subject: b.Minor}), nil
}

// hhGuardianAct checks a mode or conversion: multi mode, the author an
// active guardian of the minor (never the minor), from the author's personal
// device, never from a minor-used client.
func hhGuardianAct(st *State, e entry.Entry, minor string) (*Principal, error) {
	if !Multi(st) {
		return nil, fmt.Errorf("%w: minor modes", ErrNotInSoloMode)
	}
	if _, err := hhMinor(st, minor); err != nil {
		return nil, err
	}
	if e.Signer.Kind == entry.SignerCredential {
		if c := st.Credentials[e.Signer.ID]; c != nil && c.Principal == minor {
			return nil, fmt.Errorf("%w: never self-grantable", ErrNotAuthorized)
		}
	}
	author, _, err := st.author(e)
	if err != nil {
		return nil, err
	}
	if author.ID == minor {
		return nil, fmt.Errorf("%w: never self-grantable", ErrNotAuthorized)
	}
	if !isGuardian(st, minor, author.ID) {
		return nil, fmt.Errorf("%w: only a guardian of the minor", ErrNotAuthorized)
	}
	if minorUsedClient(st, e) {
		return nil, fmt.Errorf("%w: not from a minor-used device", ErrNotAuthorized)
	}
	if err := RequirePersonalDevice(st, e); err != nil {
		return nil, err
	}
	return author, nil
}

// hhSuspend resets the minor's sessions and suspends its standing grants.
func hhSuspend(st *State, minor, hash string) {
	st.SessionsRevokedAt[minor] = st.Applied + 1
	var ids []string
	for id, g := range st.Grants {
		if g.ActingFor == minor && g.RevokedIn == "" {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	for _, id := range ids {
		st.Annotations = append(st.Annotations, AnnotationRecord{Kind: AnnotationGrantSuspended, Subject: id, Entry: hash, Reason: minor})
	}
}

func applyMinorModeSet(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b MinorModeSetBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	author, err := hhGuardianAct(st, e, b.Minor)
	if err != nil {
		return nil, err
	}
	rec := &MinorModeRecord{Mode: b.Mode, SetIn: hash}
	switch b.Mode {
	case MinorModeA, MinorModeC:
		if b.NotAfterMs != 0 {
			return nil, fmt.Errorf("%w: only mode b has a window", ErrInvalidBody)
		}
	case MinorModeB:
		if b.NotAfterMs <= 0 || b.ClaimedMs <= 0 || len(b.Scope) == 0 {
			return nil, fmt.Errorf("%w: mode b needs a scope, an end and the claimed admission time", ErrInvalidBody)
		}
		if expiry.ExpiredForReduce(b.NotAfterMs, b.ClaimedMs, 0) {
			return nil, fmt.Errorf("%w: the mode b window has already ended", ErrConflict)
		}
		if b.NotAfterMs-b.ClaimedMs > MinorModeBMaxMs {
			return nil, fmt.Errorf("%w: a mode b window is at most the policy maximum", ErrInvalidBody)
		}
		rec.WindowMs = uint64(b.NotAfterMs)
	default:
		return nil, fmt.Errorf("%w: mode is a, b or c", ErrInvalidBody)
	}
	cev, err := hhContest(st, e, hash, b.Minor, author.ID)
	if err != nil {
		return nil, err
	}
	st.MinorModes[b.Minor] = rec
	if b.Mode == MinorModeC {
		hhSuspend(st, b.Minor, hash)
	}
	return append(cev, Event{Kind: EventMinorModeSet, Principal: author.ID, Subject: b.Minor}), nil
}

func applyMinorConvert(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b MinorConvertBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if !isLowerHex(b.ConfirmPhraseHash, 64) {
		return nil, fmt.Errorf("%w: conversion needs the typed confirmation phrase", ErrInvalidBody)
	}
	author, err := hhGuardianAct(st, e, b.Minor)
	if err != nil {
		return nil, err
	}
	cev, err := hhContest(st, e, hash, b.Minor, author.ID)
	if err != nil {
		return nil, err
	}
	st.setRank(st.Principals[b.Minor], RankConverted, hash)
	hhSuspend(st, b.Minor, hash)
	events := append(cev, Event{Kind: EventSessionsRevoked, Principal: author.ID, Subject: b.Minor})
	var adults []string
	for id, p := range st.Principals {
		if p.AccountType == AccountHuman && RankAtLeast(p.Rank, RankAdult) {
			adults = append(adults, id)
		}
	}
	sort.Strings(adults)
	for _, id := range adults {
		events = append(events, Event{Kind: EventMinorConverted, Principal: author.ID, Subject: id})
	}
	return events, nil
}

// householdA1 refuses every authority entry from a minor-used client except
// grant.reduce and grant.revoke whose author is the grant's acting-for
// principal.
func householdA1(_ *View, st *State, e entry.Entry) error {
	if !minorUsedClient(st, e) {
		return nil
	}
	if e.Kind == KindGrantReduce || e.Kind == KindGrantRevoke {
		var b struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(e.Body, &b)
		g := st.Grants[b.ID]
		if c := st.Credentials[e.Signer.ID]; e.Signer.Kind == entry.SignerCredential && c != nil && g != nil && g.ActingFor == c.Principal {
			return nil
		}
	}
	return fmt.Errorf("%w: from a minor-used device only the minor's own power-reducing grant entries are accepted", ErrNotAuthorized)
}
