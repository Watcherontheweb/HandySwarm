package fold

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"

	"skeinworks/shim/internal/node/entry"
)

// G3-41: content-key generations and per-credential wraps (plan 4.9, 3.4).
//
// Generation starts are derived, not appended (flag 1 default): a person's
// next generation is started by any revocation for cause of the person's
// sessions (session.revoke_all, a peer-recovery bind, a conversion: anything
// that moves SessionsRevokedAt), by a sheet.recover for the owner (a
// post-apply hook, G3-41b) or by the revocation of one of the person's
// credentials that held a wrap, when it comes after the last publish.
// Starting is idempotent: at most one unpublished generation. Signing out one
// session (session.revoke) or a session expiring starts nothing.
//
//   - contentkey.publish {principal, generation, public_key}: the next
//     generation, by an active credential of that person or the sheet. The
//     first generation needs no start; a later one needs a started one.
//   - contentkey.wrap {principal, generation, credential_id, wrapped}: the
//     content private key wrapped to an active credential of the person
//     (ciphertext only), to the published generation only while none is
//     started. A pending credential receives no wrap.
//   - recovery.bind may carry {generation, public_key, wrap}: when it names
//     the next generation, that entry publishes it and wraps it to the bound
//     credential.
//   - contentkey.generation_start is refused: the fold derives it.
//
// Every value is a pure function of the log: no clock is read.

const (
	AnnotationContentKeyPublished = "contentkey.published"
	AnnotationContentKeyWrapped   = "contentkey.wrapped"
	AnnotationContentKeyStarted   = "contentkey.started"

	EventContentKeyPublished = "contentkey.published"
	EventContentKeyWrapped   = "contentkey.wrapped"
	EventContentKeyStarted   = "contentkey.started"
)

// ContentKeyGenerationStartBody is the body of contentkey.generation_start
// (kept for the projection; nodes do not append it).
type ContentKeyGenerationStartBody struct {
	Principal  string `json:"principal"`
	Generation uint32 `json:"generation"`
	Cause      string `json:"cause"`
}

// ContentKeyPublishBody is the body of contentkey.publish.
type ContentKeyPublishBody struct {
	Principal  string `json:"principal"`
	Generation uint32 `json:"generation"`
	PublicKey  string `json:"public_key"`
}

// ContentKeyWrapBody is the body of contentkey.wrap.
type ContentKeyWrapBody struct {
	Principal    string `json:"principal"`
	Generation   uint32 `json:"generation"`
	CredentialID string `json:"credential_id"`
	Wrapped      []byte `json:"wrapped"`
}

// CarriedContentKey is the content_key a recovery.bind may carry.
type CarriedContentKey struct {
	Generation uint32 `json:"generation"`
	PublicKey  string `json:"public_key"`
	Wrap       []byte `json:"wrap"`
}

func init() {
	registerKind(KindContentKeyGenerationStart, applyContentKeyStart)
	registerKind(KindContentKeyPublish, applyContentKeyPublish)
	registerKind(KindContentKeyWrap, applyContentKeyWrap)
	registerAfterKind(KindSheetRecover, ckSheetRecovered)
}

// ckSheetRecovered starts the owner's next generation after a sheet.recover
// (G3-41b). The sheet then publishes it and wraps it to the recovered
// credential with contentkey.publish and contentkey.wrap.
func ckSheetRecovered(st *State, e entry.Entry, hash string) []Event {
	if st.Owner == "" {
		return nil
	}
	st.Annotations = append(st.Annotations, AnnotationRecord{Kind: AnnotationContentKeyStarted, Subject: st.Owner, Entry: hash, Reason: KindSheetRecover})
	return []Event{{Kind: EventContentKeyStarted, Principal: st.Owner, Subject: st.Owner}}
}

// ckView is the derived content-key state of one person.
type ckView struct {
	published uint32
	pubPos    uint64
	pending   bool
	wraps     map[string]uint32 // credential -> generation
}

type ckPublish struct {
	pos   uint64
	gen   uint32
	cred  string // carried: the bound credential that gets the wrap
	carry bool
}

func ckDerive(st *State, p string) ckView {
	var pubs []ckPublish
	var started uint64
	wrapPos := map[string]uint64{}
	out := ckView{wraps: map[string]uint32{}}
	for _, a := range st.Annotations {
		switch a.Kind {
		case AnnotationContentKeyPublished:
			if a.Subject != p {
				continue
			}
			g, err := strconv.ParseUint(a.Reason, 10, 32)
			pos, ok := st.PosOf(a.Entry)
			if err == nil && ok {
				pubs = append(pubs, ckPublish{pos: pos, gen: uint32(g)})
			}
		case AnnotationContentKeyStarted:
			if pos, ok := st.PosOf(a.Entry); ok && a.Subject == p && pos > started {
				started = pos
			}
		case AnnotationContentKeyWrapped:
			c := st.Credentials[a.Subject]
			g, err := strconv.ParseUint(a.Reason, 10, 32)
			pos, ok := st.PosOf(a.Entry)
			if c == nil || c.Principal != p || err != nil || !ok {
				continue
			}
			out.wraps[a.Subject] = uint32(g)
			if _, seen := wrapPos[a.Subject]; !seen || pos < wrapPos[a.Subject] {
				wrapPos[a.Subject] = pos
			}
		case AnnotationRecoveryBind:
			x, ok := track(st).byHash[a.Entry]
			var b RecoveryBindBody
			if !ok || decodeStrict(x.Body, &b) != nil || b.Target != p || len(b.ContentKey) == 0 {
				continue
			}
			var ck CarriedContentKey
			if decodeStrict(b.ContentKey, &ck) != nil || ck.Generation == 0 || len(ck.Wrap) == 0 {
				continue
			}
			if pos, ok := st.PosOf(a.Entry); ok {
				pubs = append(pubs, ckPublish{pos: pos, gen: ck.Generation, cred: b.CredentialID, carry: true})
			}
		}
	}
	sort.Slice(pubs, func(i, j int) bool { return pubs[i].pos < pubs[j].pos })
	for _, x := range pubs {
		if x.gen != out.published+1 {
			continue // a carried generation that is not the next one publishes nothing
		}
		out.published, out.pubPos = x.gen, x.pos
		if x.carry {
			out.wraps[x.cred] = x.gen
		}
	}
	if out.published == 0 {
		return out
	}
	cause := max(st.SessionsRevokedAt[p], started)
	for cid, r := range track(st).revokedBy {
		c := st.Credentials[cid]
		wp, held := wrapPos[cid]
		if c == nil || c.Principal != p || !held {
			continue
		}
		if pos, ok := st.PosOf(r.Entry); ok && pos > wp && pos > cause {
			cause = pos
		}
	}
	out.pending = cause > out.pubPos
	return out
}

// CurrentGeneration is the person's published content-key generation (0:
// none yet).
func CurrentGeneration(v *View, p string) uint32 {
	return ckDerive(v.State(), p).published
}

// PendingGeneration is the started, unpublished generation (0: none).
func PendingGeneration(v *View, p string) uint32 {
	d := ckDerive(v.State(), p)
	if !d.pending {
		return 0
	}
	return d.published + 1
}

// Wrappable reports whether wraps may be made: a generation is published and
// none is started. While one is started the slots stay empty and the UI says
// "unlock on a trusted device".
func Wrappable(v *View, p string) bool {
	d := ckDerive(v.State(), p)
	return d.published > 0 && !d.pending
}

// HasWrap reports whether cred holds a wrap of the current generation.
func HasWrap(v *View, p, cred string) bool {
	d := ckDerive(v.State(), p)
	return d.published > 0 && d.wraps[cred] == d.published
}

func applyContentKeyStart(st *State, e entry.Entry, hash string) ([]Event, error) {
	return nil, fmt.Errorf("%w: content-key generation starts are derived by the fold, not appended", ErrInvalidBody)
}

// ckSigner checks that p's active credential or the sheet signs e.
func ckSigner(st *State, e entry.Entry, p string) (string, error) {
	if e.Signer.Kind != entry.SignerCredential {
		if st.activeSheetSigned(e) {
			return "sheet", nil
		}
		return "", fmt.Errorf("%w: a credential of the person or the sheet signs", ErrNotAuthorized)
	}
	author, _, err := st.author(e)
	if err != nil {
		return "", err
	}
	if author.ID != p {
		return "", fmt.Errorf("%w: only the person's own credential or the sheet", ErrNotAuthorized)
	}
	return author.ID, nil
}

func ckRefresh(st *State, p string) {
	d := ckDerive(st, p)
	rec := st.ContentKeys[p]
	if rec == nil {
		rec = &ContentKeyRecord{}
		st.ContentKeys[p] = rec
	}
	rec.Published, rec.Pending = d.published, 0
	if d.pending {
		rec.Pending = d.published + 1
	}
}

func applyContentKeyPublish(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b ContentKeyPublishBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if b.Principal == "" || b.Generation == 0 || !isLowerHex(b.PublicKey, 64) {
		return nil, fmt.Errorf("%w: publish names a person, a generation and a public key", ErrInvalidBody)
	}
	if p := st.Principals[b.Principal]; p == nil {
		return nil, fmt.Errorf("%w: unknown principal", ErrConflict)
	}
	by, err := ckSigner(st, e, b.Principal)
	if err != nil {
		return nil, err
	}
	d := ckDerive(st, b.Principal)
	if b.Generation != d.published+1 {
		return nil, fmt.Errorf("%w: the next generation is %d", ErrConflict, d.published+1)
	}
	if d.published > 0 && !d.pending {
		return nil, fmt.Errorf("%w: no generation is started", ErrConflict)
	}
	st.Annotations = append(st.Annotations, AnnotationRecord{Kind: AnnotationContentKeyPublished, Subject: b.Principal, Entry: hash, Reason: strconv.FormatUint(uint64(b.Generation), 10)})
	ckRefresh(st, b.Principal)
	return []Event{{Kind: EventContentKeyPublished, Principal: by, Subject: b.Principal}}, nil
}

func applyContentKeyWrap(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b ContentKeyWrapBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if b.Principal == "" || b.Generation == 0 || b.CredentialID == "" || len(b.Wrapped) == 0 {
		return nil, fmt.Errorf("%w: wrap names a person, a generation, a credential and the ciphertext", ErrInvalidBody)
	}
	c := st.Credentials[b.CredentialID]
	if c == nil || c.Principal != b.Principal {
		return nil, fmt.Errorf("%w: the credential is not the person's", ErrNotAuthorized)
	}
	if c.Status != CredActive {
		return nil, fmt.Errorf("%w: a %s credential receives no wrap", ErrNotAuthorized, c.Status)
	}
	by, err := ckSigner(st, e, b.Principal)
	if err != nil {
		return nil, err
	}
	d := ckDerive(st, b.Principal)
	if d.published == 0 || d.pending {
		return nil, fmt.Errorf("%w: no wrappable generation (unlock on a trusted device)", ErrConflict)
	}
	if b.Generation != d.published {
		return nil, fmt.Errorf("%w: wraps go to the current generation %d only", ErrConflict, d.published)
	}
	rec := st.ContentKeys[b.Principal]
	if rec == nil {
		rec = &ContentKeyRecord{}
		st.ContentKeys[b.Principal] = rec
	}
	if rec.Wraps == nil {
		rec.Wraps = map[string]json.RawMessage{}
	}
	raw, err := json.Marshal(map[string]any{"generation": b.Generation, "wrapped": b.Wrapped})
	if err != nil {
		return nil, err
	}
	rec.Wraps[b.CredentialID] = raw
	st.Annotations = append(st.Annotations, AnnotationRecord{Kind: AnnotationContentKeyWrapped, Subject: b.CredentialID, Entry: hash, Reason: strconv.FormatUint(uint64(b.Generation), 10)})
	ckRefresh(st, b.Principal)
	return []Event{{Kind: EventContentKeyWrapped, Principal: by, Subject: b.CredentialID}}, nil
}
