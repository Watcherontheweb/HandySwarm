package signing

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"skeinworks/shim/internal/node/peer"
	"skeinworks/shim/internal/node/wauthn"
)

// RecoverRegisterPath is the sheet recovery registration step (plan 3.9): GET serves the page (page_recover.js),
// POST runs its two phases. The ceremony token from the terminal's address fragment authorises it; the words, the
// seed and the sheet key never come here.
const RecoverRegisterPath = "/recover/sheet/register"

const (
	recoverRegisterAsset   = "/static/page_recover.js"
	recoverRegisterMaxBody = 16 * 1024
	recoverUserIDBytes     = 16
)

// RecoverRegistrar is the node side of the registration step; recovery.Board satisfies it. The client node comes
// from the peer identity, never from the page. An error refuses the call and the page is told nothing more.
type RecoverRegistrar interface {
	Challenge(token, clientNode, tab string) ([]byte, error)
	Register(token, clientNode, tab, deviceTag string, clientDataJSON, attestationObject []byte) (code string, err error)
}

// recoverRegisterRequest is the only body the route accepts; unknown fields are refused.
type recoverRegisterRequest struct {
	Phase             string `json:"phase"`
	Token             string `json:"token"`
	TabSessionID      string `json:"tab_session_id"`
	DeviceTag         string `json:"device_tag,omitempty"`
	ClientDataJSON    string `json:"client_data_json,omitempty"`
	AttestationObject string `json:"attestation_object,omitempty"`
}

type recoverChallengeResponse struct {
	ChallengeType string `json:"challenge_type"`
	Challenge     string `json:"challenge"`
	RPID          string `json:"rp_id"`
	UserID        string `json:"user_id"`
}

type recoverCodeResponse struct {
	Code string `json:"code"`
}

// serveRecoverRegister handles POST RecoverRegisterPath below the peer, flood and host layers. Nothing here logs a
// request field.
func (h *handler) serveRecoverRegister(rw http.ResponseWriter, r *http.Request) {
	node := peer.PeerFrom(r.Context()).NodeID
	if node == "" {
		writeJSONError(rw, http.StatusForbidden, "forbidden")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(rw, r.Body, recoverRegisterMaxBody))
	if err != nil {
		writeJSONError(rw, http.StatusRequestEntityTooLarge, "request body too large")
		return
	}
	var req recoverRegisterRequest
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
	if req.Token == "" || req.TabSessionID == "" || len(req.TabSessionID) > maxTabSessionIDLen {
		writeJSONError(rw, http.StatusBadRequest, "bad request body")
		return
	}
	switch req.Phase {
	case "challenge":
		if req.DeviceTag != "" || req.ClientDataJSON != "" || req.AttestationObject != "" {
			writeJSONError(rw, http.StatusBadRequest, "bad request body")
			return
		}
		chal, err := h.recoverReg.Challenge(req.Token, node, req.TabSessionID)
		if err != nil {
			writeJSONError(rw, http.StatusForbidden, "refused")
			return
		}
		uid := sha256.Sum256(append([]byte("skein-recover-user-v1\x00"), chal...))
		writeJSON(rw, http.StatusOK, recoverChallengeResponse{
			ChallengeType: string(wauthn.SheetRecoverRegister),
			Challenge:     base64.RawURLEncoding.EncodeToString(chal),
			RPID:          h.wcfg.RPID,
			UserID:        base64.RawURLEncoding.EncodeToString(uid[:recoverUserIDBytes]),
		})
	case "register":
		cd, err1 := base64.RawURLEncoding.DecodeString(req.ClientDataJSON)
		att, err2 := base64.RawURLEncoding.DecodeString(req.AttestationObject)
		if err1 != nil || err2 != nil || len(cd) == 0 || len(att) == 0 {
			writeJSONError(rw, http.StatusBadRequest, "bad request body")
			return
		}
		code, err := h.recoverReg.Register(req.Token, node, req.TabSessionID, req.DeviceTag, cd, att)
		if err != nil {
			writeJSONError(rw, http.StatusForbidden, "refused")
			return
		}
		writeJSON(rw, http.StatusOK, recoverCodeResponse{Code: code})
	default:
		writeJSONError(rw, http.StatusBadRequest, "bad request body")
	}
}
