package api

import (
	"net/http"

	"skeinworks/shim/internal/node/convlog"
)

// The sealing step of G3-49w. The browser half (frontend/src/lib/contentSign.ts)
// signs the inner record with the session key of the live session and signs the
// envelope with the epoch signing key the person's browser holds; the node
// holds the epoch content key of a live session and therefore seals. The node
// never signs the inner record and never signs the envelope for a human: the
// envelope it returns here carries no signature at all, and POST /v1/conv/post
// refuses an envelope that arrives without the browser's epoch signature.
//
// Two round trips, no more: seal, then post. Nothing here is logged and no
// error string carries a key, a ciphertext or a message body.

// ConvSealService is the node's sealing step: it encrypts an inner record the
// browser already signed under the epoch content key the node holds for this
// session and returns the unsigned envelope. It must not append a signature.
type ConvSealService interface {
	Seal(sessionID, conversation string, epoch uint64, in convlog.Inner, sig convlog.Signature) (convlog.Entry, error)
}

// ConvSealCerts is the read-only part of the authority projection the seal
// endpoint needs: the session certificate of an inner author.
type ConvSealCerts interface {
	InnerCert(principal string) (convlog.InnerCert, bool)
}

// ConvSealPrincipals binds a live session to its principal. When the handler is
// given one, an inner record whose author is not the session's principal is
// refused: the proof of possession proves the session, not the author.
type ConvSealPrincipals interface {
	SessionPrincipal(sessionID string) (string, bool)
}

// convSealBody is the POST /v1/conv/seal request.
type convSealBody struct {
	convPoPFields
	Conversation string            `json:"conversation"`
	Epoch        uint64            `json:"epoch"`
	Inner        convlog.Inner     `json:"inner"`
	InnerSig     convlog.Signature `json:"inner_sig"`
}

// seal verifies the proof of possession, verifies the browser's inner signature
// against the session certificate of the inner author, and seals. The envelope
// it returns is unsigned.
func (a *convAPI) seal(w http.ResponseWriter, r *http.Request) {
	var body convSealBody
	if e := decodeConvBody(r, &body); e != nil {
		convErr(w, e.stat, e.code)
		return
	}
	if !a.pop(w, &body.convPoPFields, http.MethodPost, convPrefix+"seal") {
		return
	}
	if a.cfg.Seal == nil || a.cfg.Certs == nil {
		convErr(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	if body.Conversation == "" || body.Epoch == 0 {
		convErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	if a.cfg.Principals != nil {
		principal, ok := a.cfg.Principals.SessionPrincipal(body.SessionID)
		if !ok {
			convErr(w, http.StatusForbidden, "session_unknown")
			return
		}
		if principal != body.Inner.Author {
			convErr(w, http.StatusForbidden, "inner_author_refused")
			return
		}
	}
	cert, ok := a.cfg.Certs.InnerCert(body.Inner.Author)
	if !ok {
		convErr(w, http.StatusForbidden, "no_session_cert")
		return
	}
	if err := convlog.VerifyInner(body.Inner, body.InnerSig, cert); err != nil {
		convErr(w, http.StatusForbidden, "inner_refused")
		return
	}
	e, err := a.cfg.Seal.Seal(body.SessionID, body.Conversation, body.Epoch, body.Inner, body.InnerSig)
	if err != nil {
		convErr(w, convStatus(err), convCode(err))
		return
	}
	writeJSON(w, map[string]any{"entry": e})
}

// postEnvelope appends an envelope the browser sealed and signed with its own
// epoch key. The node holds no epoch signing key, so it cannot check that
// signature: the service does, against the epoch join the recipient published.
func (a *convAPI) postEnvelope(w http.ResponseWriter, body *convPostBody) {
	if body.EpochSig == nil || len(body.EpochSig.Sig) == 0 {
		convErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	p, ok := a.cfg.Svc.(ConvEnvelopePoster)
	if !ok {
		convErr(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	seq, err := p.PostEnvelope(body.SessionID, *body.Envelope, *body.EpochSig)
	if err != nil {
		convErr(w, convStatus(err), convCode(err))
		return
	}
	writeJSON(w, map[string]any{"seq": seq})
}
