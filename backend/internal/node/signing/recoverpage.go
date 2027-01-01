package signing

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"

	"skeinworks/shim/internal/node/peer"
	"skeinworks/shim/internal/node/sheet"
	"skeinworks/shim/internal/node/wauthn"
)

// RecoverPagePath is the page path of sheet recovery (plan 3.9, ruling (b)): GET serves the page
// (page_recover_sheet.js), POST runs its phases. The page reads the words, derives the old sheet key, proves it on
// RecoverSheetPath for a recovery credential, generates the new sheet, registers a passkey here and signs the
// sheet.recover the node builds. No word, seed or private key is ever part of a request: the body has no field for
// one and unknown fields are refused.
const RecoverPagePath = "/recover/sheet/page"

const (
	recoverPageAsset      = "/static/page_recover_sheet.js"
	recoverPageSheetAsset = "/static/page_sheet.js"
	recoverPageWordsAsset = "/static/page_sheet_words.js"
	recoverPageMaxBody    = 16 * 1024
)

// RecoverPageCeremony is the node side of the page path; *recovery.PageCeremony satisfies it. The client node comes
// from the peer identity, never from the page.
type RecoverPageCeremony interface {
	Head() (household string, generation uint32, err error)
	Open(generation uint32, clientNode, tab string) (ceremonyID string, challenge []byte, err error)
	Register(ctx context.Context, ceremonyID, clientNode, tab, deviceTag string, clientDataJSON, attestationObject, newSignPub, newAgeRecipient []byte) (entryJSON []byte, err error)
	Sign(ceremonyID, clientNode, tab string, sig []byte) (foldPos uint64, err error)
}

type recoverPageRequest struct {
	Phase             string `json:"phase"`
	TabSessionID      string `json:"tab_session_id"`
	Credential        string `json:"credential,omitempty"`
	CeremonyID        string `json:"ceremony_id,omitempty"`
	DeviceTag         string `json:"device_tag,omitempty"`
	ClientDataJSON    string `json:"client_data_json,omitempty"`
	AttestationObject string `json:"attestation_object,omitempty"`
	NewSignPub        string `json:"new_sign_pub,omitempty"`
	NewAgeRecipient   string `json:"new_age_recipient,omitempty"`
	Sig               string `json:"sig,omitempty"`
}

type recoverPageHead struct {
	Household  string `json:"household"`
	Generation uint32 `json:"generation"`
}

type recoverPageOpen struct {
	CeremonyID    string `json:"ceremony_id"`
	ChallengeType string `json:"challenge_type"`
	Challenge     string `json:"challenge"`
	RPID          string `json:"rp_id"`
	UserID        string `json:"user_id"`
}

type recoverPageEntry struct {
	Entry string `json:"entry"`
}

type recoverPageDone struct {
	FoldPos uint64 `json:"fold_pos"`
}

var (
	sheetWordsOnce sync.Once
	sheetWordsJS   []byte
)

// pageSheetWordsJS is the word list as a script: it attaches to globalThis as skeinSheetWords.
func pageSheetWordsJS() []byte {
	sheetWordsOnce.Do(func() {
		list, _ := json.Marshal(sheet.WordList())
		sheetWordsJS = append(append([]byte("globalThis.skeinSheetWords = Object.freeze("), list...), ");\n"...)
	})
	return sheetWordsJS
}

// countSet counts the non-empty fields.
func countSet(fields ...string) int {
	n := 0
	for _, f := range fields {
		if f != "" {
			n++
		}
	}
	return n
}

// serveRecoverPage handles POST RecoverPagePath below the peer, flood and host layers. Nothing here logs a request
// field. A refused credential counts toward the peer's failure delay on RecoverSheetPath.
func (h *handler) serveRecoverPage(rw http.ResponseWriter, r *http.Request) {
	node := peer.PeerFrom(r.Context()).NodeID
	if node == "" {
		writeJSONError(rw, http.StatusForbidden, "forbidden")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(rw, r.Body, recoverPageMaxBody))
	if err != nil {
		writeJSONError(rw, http.StatusRequestEntityTooLarge, "request body too large")
		return
	}
	var req recoverPageRequest
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSONError(rw, http.StatusBadRequest, "bad request body")
		return
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		writeJSONError(rw, http.StatusBadRequest, "bad request body")
		return
	}
	if req.TabSessionID == "" || len(req.TabSessionID) > maxTabSessionIDLen {
		writeJSONError(rw, http.StatusBadRequest, "bad request body")
		return
	}
	set := countSet(req.Credential, req.CeremonyID, req.DeviceTag, req.ClientDataJSON, req.AttestationObject, req.NewSignPub, req.NewAgeRecipient, req.Sig)
	switch req.Phase {
	case "head":
		if set != 0 {
			writeJSONError(rw, http.StatusBadRequest, "bad request body")
			return
		}
		hh, gen, err := h.recoverPage.Head()
		if err != nil {
			writeJSONError(rw, http.StatusServiceUnavailable, "unavailable")
			return
		}
		writeJSON(rw, http.StatusOK, recoverPageHead{Household: hh, Generation: gen})
	case "open":
		if req.Credential == "" || set != 1 {
			writeJSONError(rw, http.StatusBadRequest, "bad request body")
			return
		}
		gen, err := h.recover.RedeemCredential(req.Credential, node, req.TabSessionID)
		if err != nil {
			h.recover.fail(rw, node, http.StatusForbidden)
			return
		}
		id, chal, err := h.recoverPage.Open(gen, node, req.TabSessionID)
		if err != nil {
			writeJSONError(rw, http.StatusForbidden, "refused")
			return
		}
		uid := sha256.Sum256(append([]byte("skein-recover-user-v1\x00"), chal...))
		writeJSON(rw, http.StatusOK, recoverPageOpen{
			CeremonyID:    id,
			ChallengeType: string(wauthn.SheetRecoverRegister),
			Challenge:     base64.RawURLEncoding.EncodeToString(chal),
			RPID:          h.wcfg.RPID,
			UserID:        base64.RawURLEncoding.EncodeToString(uid[:recoverUserIDBytes]),
		})
	case "register":
		cd, err1 := base64.RawURLEncoding.DecodeString(req.ClientDataJSON)
		att, err2 := base64.RawURLEncoding.DecodeString(req.AttestationObject)
		pub, err3 := base64.StdEncoding.DecodeString(req.NewSignPub)
		rcpt, err4 := base64.StdEncoding.DecodeString(req.NewAgeRecipient)
		if req.CeremonyID == "" || req.Credential != "" || req.Sig != "" || errors.Join(err1, err2, err3, err4) != nil ||
			len(cd) == 0 || len(att) == 0 || len(pub) == 0 || len(rcpt) == 0 {
			writeJSONError(rw, http.StatusBadRequest, "bad request body")
			return
		}
		raw, err := h.recoverPage.Register(r.Context(), req.CeremonyID, node, req.TabSessionID, req.DeviceTag, cd, att, pub, rcpt)
		if err != nil {
			writeJSONError(rw, http.StatusForbidden, "refused")
			return
		}
		writeJSON(rw, http.StatusOK, recoverPageEntry{Entry: string(raw)})
	case "sign":
		sig, err := base64.StdEncoding.DecodeString(req.Sig)
		if req.CeremonyID == "" || req.Sig == "" || set != 2 || err != nil {
			writeJSONError(rw, http.StatusBadRequest, "bad request body")
			return
		}
		pos, err := h.recoverPage.Sign(req.CeremonyID, node, req.TabSessionID, sig)
		if err != nil {
			writeJSONError(rw, http.StatusForbidden, "refused")
			return
		}
		writeJSON(rw, http.StatusOK, recoverPageDone{FoldPos: pos})
	default:
		writeJSONError(rw, http.StatusBadRequest, "bad request body")
	}
}
