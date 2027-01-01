package fold

import (
	"fmt"
	"sort"
	"strings"

	"skeinworks/shim/internal/node/entry"
)

// G3-27b: owner.recheck {heads}. After a restore with no witness, the owner
// re-checks the restored credentials and revocations and signs that with an
// owner passkey. The entry names the restored heads it covers. Lifting the
// restored-solo banner and high-risk refusal is a signed act through the fold;
// restore.Gate reads OwnerRechecks and has no unsigned way to lift it.

// KindOwnerRecheck is the owner credential re-check entry (G3-27b).
const KindOwnerRecheck = "owner.recheck"

// AnnotationOwnerRecheck marks an applied owner.recheck. Subject is the
// signing principal, Entry the entry hash, Reason the covered heads joined
// with commas in sorted order.
const AnnotationOwnerRecheck = "owner.recheck"

// EventOwnerRecheck is raised when an owner.recheck applies.
const EventOwnerRecheck = "owner.rechecked"

// OwnerRecheckBody names the restored heads the owner re-checked.
type OwnerRecheckBody struct {
	Heads []string `json:"heads"`
}

// OwnerRecheck is one applied owner.recheck.
type OwnerRecheck struct {
	Principal string
	Entry     string
	Heads     []string
}

// OwnerRechecks lists the applied owner.recheck entries in fold order.
func (st *State) OwnerRechecks() []OwnerRecheck {
	if st == nil {
		return nil
	}
	var out []OwnerRecheck
	for _, a := range st.Annotations {
		if a.Kind != AnnotationOwnerRecheck {
			continue
		}
		out = append(out, OwnerRecheck{Principal: a.Subject, Entry: a.Entry, Heads: strings.Split(a.Reason, ",")})
	}
	return out
}

func init() { registerKind(KindOwnerRecheck, applyOwnerRecheck) }

func applyOwnerRecheck(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b OwnerRecheckBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	heads := append([]string(nil), b.Heads...)
	sort.Strings(heads)
	if len(heads) == 0 {
		return nil, fmt.Errorf("%w: an owner re-check names the restored heads it covers", ErrInvalidBody)
	}
	for i, h := range heads {
		if h == "" || strings.Contains(h, ",") || (i > 0 && heads[i-1] == h) {
			return nil, fmt.Errorf("%w: head %q", ErrInvalidBody, h)
		}
	}
	// Signed by the signer itself: a lifted restriction is never unsigned.
	signed := false
	for _, s := range e.Signatures {
		if s.Signer == e.Signer && len(s.Sig) > 0 {
			signed = true
		}
	}
	if !signed {
		return nil, fmt.Errorf("%w: an owner re-check carries the signer's own signature", ErrNotAuthorized)
	}
	// author refuses node keys, sessions and credentials that are not active
	// (a revoked owner credential included).
	p, _, err := st.author(e)
	if err != nil {
		return nil, err
	}
	if p.AccountType != AccountHuman || (p.ID != st.Owner && p.Rank != RankCoOwner) {
		return nil, fmt.Errorf("%w: only an owner passkey signs a re-check", ErrNotAuthorized)
	}
	// D66: the signer must have seen every head it vouches for.
	for _, h := range heads {
		if !st.isAncestor(h, depsOf(e)) {
			return nil, fmt.Errorf("%w: head %s is not in the re-check's causal past", ErrNotAuthorized, h)
		}
	}
	st.Annotations = append(st.Annotations, AnnotationRecord{Kind: AnnotationOwnerRecheck, Subject: p.ID, Entry: hash, Reason: strings.Join(heads, ",")})
	return []Event{{Kind: EventOwnerRecheck, Principal: p.ID, Subject: hash}}, nil
}
