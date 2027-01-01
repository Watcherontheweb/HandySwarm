package api

import (
	"errors"
	"net/http"
	"sort"
	"strings"
	"sync"

	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/session"
)

// PendingNotice is one notice or banner the node shows a principal. It carries
// no secret, no code, no key and no message body: only an id, a kind, display
// text and whether it is a banner shown on every node.
type PendingNotice struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Text   string `json:"text"`
	Banner bool   `json:"banner"`
}

// PendingService is the node-side service the pending endpoints need. The
// handler decides nothing: it lists what the fold already says the session's
// principal may approve, and hands the rest to the existing signing flow.
//
// PendingState returns the live fold state. PendingNotices returns the notices
// and banners routed to principal. PendingPrincipal names the principal of a
// session and SessionTier its device tier; both answer false for an unknown or
// ended session. VerifyPoP checks a proof of possession, as the passkey
// endpoints do.
type PendingService interface {
	PendingState() *fold.State
	PendingNotices(principal string) []PendingNotice
	PendingPrincipal(sessionID string) (string, bool)
	SessionTier(sessionID string) (string, bool)
	VerifyPoP(sessionID, nonce, method, target string, sig []byte) error
}

// pendingPath is the list endpoint and the PoP target it is bound to.
const pendingPath = "/v1/pending/list"

// pendingPoPMethod names the pending family in a proof of possession, so a
// proof made for another endpoint is refused here.
const pendingPoPMethod = "pending"

var pendingRegistry sync.Map // *Server -> PendingService

// RegisterPending wires svc into s. The server's ServeHTTP sends
// IsPendingPath paths to PendingHandler(s); until that line lands, tests drive
// the handler directly.
func RegisterPending(s *Server, svc PendingService) {
	if s == nil {
		return
	}
	pendingRegistry.Store(s, svc)
}

// PendingHandler returns the pending handler wired into s, or a handler that
// answers 503 when no service is wired.
func PendingHandler(s *Server) http.Handler {
	if s != nil {
		if v, ok := pendingRegistry.Load(s); ok {
			if svc, ok := v.(PendingService); ok {
				return NewPendingHandler(svc)
			}
		}
	}
	return NewPendingHandler(nil)
}

// IsPendingPath reports whether path is one of the pending endpoints.
func IsPendingPath(path string) bool { return strings.HasPrefix(path, "/v1/pending/") }

// NewPendingHandler serves the pending endpoints over svc: POST
// /v1/pending/list. Every call needs a proof of possession for this path.
func NewPendingHandler(svc PendingService) http.Handler { return &pendingAPI{svc: svc} }

type pendingAPI struct{ svc PendingService }

// pendingChangeView is one pending change the caller may approve. OffersSince
// is the age of the change as a count of offers issued since it was authored:
// never a time, never a duration.
type pendingChangeView struct {
	Entry       string `json:"entry"`
	Kind        string `json:"kind"`
	Author      string `json:"author"`
	Subject     string `json:"subject"`
	OffersSince uint64 `json:"offers_since"`
}

type pendingResponse struct {
	Changes      []pendingChangeView `json:"changes"`
	Notices      []PendingNotice     `json:"notices"`
	SharedDevice bool                `json:"shared_device"`
}

func (a *pendingAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writePasskeyErr(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	if a.svc == nil {
		writePasskeyErr(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	switch r.URL.Path {
	case pendingPath:
		a.list(w, r)
	default:
		writePasskeyErr(w, http.StatusNotFound, "not_found")
	}
}

func (a *pendingAPI) list(w http.ResponseWriter, r *http.Request) {
	var body struct {
		SessionID string `json:"session_id"`
		Nonce     string `json:"nonce"`
		Sig       string `json:"sig"`
	}
	if e := decodePasskeyBody(r, &body); e != nil {
		writePasskeyErr(w, e.stat, e.code)
		return
	}
	if body.SessionID == "" || body.Nonce == "" || body.Sig == "" {
		writePasskeyErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	sig, err := b64decode(body.Sig)
	if err != nil {
		writePasskeyErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	// The proof of possession is checked before anything is read out of the
	// fold: an unproven caller learns neither the pending list nor the notices.
	if err := a.svc.VerifyPoP(body.SessionID, body.Nonce, pendingPoPMethod, pendingPath, sig); err != nil {
		switch {
		case errors.Is(err, session.ErrSessionUnknown):
			writePasskeyErr(w, http.StatusNotFound, "unknown_session")
		case errors.Is(err, session.ErrSessionEnded), errors.Is(err, session.ErrSessionExpired),
			errors.Is(err, session.ErrSessionRevoked), errors.Is(err, session.ErrSessionReplaced):
			writePasskeyErr(w, http.StatusUnauthorized, "session_ended")
		default:
			writePasskeyErr(w, http.StatusUnauthorized, "pop_refused")
		}
		return
	}
	principal, ok := a.svc.PendingPrincipal(body.SessionID)
	if !ok || principal == "" {
		writePasskeyErr(w, http.StatusUnauthorized, "session_ended")
		return
	}
	st := a.svc.PendingState()
	if st == nil {
		writePasskeyErr(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	shared, _ := a.svc.SessionTier(body.SessionID)
	resp := pendingResponse{
		Changes:      pendingEligible(st, principal),
		Notices:      a.svc.PendingNotices(principal),
		SharedDevice: shared == fold.TierShared,
	}
	if resp.Changes == nil {
		resp.Changes = []pendingChangeView{}
	}
	if resp.Notices == nil {
		resp.Notices = []PendingNotice{}
	}
	writeJSON(w, resp)
}

// pendingEligible lists, sorted by entry hash, the open pending changes the
// fold says approver may approve. Eligibility is computed here, by the node,
// from the fold: no request field can widen it.
func pendingEligible(st *fold.State, approver string) []pendingChangeView {
	out := []pendingChangeView{}
	if st == nil || approver == "" {
		return out
	}
	hashes := make([]string, 0, len(st.Pending))
	for h, p := range st.Pending {
		if p == nil || p.Status != fold.PendingOpen {
			continue
		}
		hashes = append(hashes, h)
	}
	sort.Strings(hashes)
	view := fold.HeadView(st)
	for _, h := range hashes {
		p := st.Pending[h]
		if approver == p.Author {
			// The author's own passkey approves its own change only when no eligible peer exists, the rule
			// prepare applies; the list offers it on the same terms.
			if anyEligibleApprover(view, p) {
				continue
			}
		} else if ok, _ := fold.Eligible(view, approver, p); !ok {
			continue
		}
		out = append(out, pendingChangeView{
			Entry:       p.Entry,
			Kind:        p.Kind,
			Author:      p.Author,
			Subject:     p.Subject,
			OffersSince: PendingOffersSince(st, h),
		})
	}
	return out
}

// PendingOffersSince is the age of a pending change as the count of offers
// issued after it was folded. It reads no clock: an offer counts when the entry
// that issued it landed after the pending entry in the fold order. A change the
// state does not place yet has no known age and answers 0.
func PendingOffersSince(st *fold.State, entryHash string) uint64 {
	if st == nil {
		return uint64(0)
	}
	pos, ok := st.PosOf(entryHash)
	if !ok {
		return uint64(0)
	}
	var n uint64
	for _, o := range st.Offers {
		if o == nil || o.IssuedIn == "" {
			continue
		}
		if p, ok := st.PosOf(o.IssuedIn); ok && p > pos {
			n++
		}
	}
	return n
}
