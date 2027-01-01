// Live skein-node wiring for local voice (speech-in & talk-back):
// mounts /v1/voice routes behind session proof-of-possession checks, persists
// user voice settings under <stateDir>/voice, serves the license-clean curated
// catalog (MIT/Apache-2.0/CC0-1.0 only, never bundled), and forwards bounded
// audio/text requests to configured local Whisper/OpenAI-compatible endpoints.
package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strings"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/session"
	"skeinworks/shim/internal/node/voice"
)

const (
	voicePrefix           = "/v1/voice"
	voiceLocalFileMaxBody = 64 << 20  // uploaded local voice files
	voiceJSONMaxBody      = 256 << 10 // 256 KiB for config/speak JSON bodies
	voiceMultipartPad     = 256 << 10 // multipart framing headroom above audio cap
	voiceSessionHeader    = "X-Skein-Session"
	voiceNonceHeader      = "X-Skein-Pop-Nonce"
	voiceSigHeader        = "X-Skein-Pop-Sig"
)

type voiceWiring struct {
	state  func() *fold.State
	sess   gate89Session
	store  *voice.Store
	client *voice.Client
	tiny   *voice.TinyASR
}

func registerVoice(p *nodeProc, stateDir string) error {
	if p == nil || p.api == nil || p.committer == nil {
		return errors.New("skein-node: no node API to mount /v1/voice routes on")
	}
	dir := ""
	if strings.TrimSpace(stateDir) != "" {
		dir = filepath.Join(stateDir, "voice")
	}
	st, err := voice.OpenStore(dir)
	if err != nil {
		return err
	}
	vw := &voiceWiring{
		state:  p.committer.State,
		sess:   &nodePending{state: p.committer.State, signIns: p.signIns},
		store:  st,
		client: voice.NewClient(voice.ClientConfig{}),
	}
	tinyDir := ""
	if dir != "" {
		tinyDir = filepath.Join(dir, "tinyasr")
	}
	vw.tiny = voice.NewTinyASR(tinyDir)
	if err := api.Mount(p.api, voicePrefix, vw); err != nil {
		return err
	}
	p.voice = vw
	return nil
}

func (v *voiceWiring) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/v1/voice/catalog":
		v.handleCatalog(w, r)
	case "/v1/voice/choices":
		v.handleChoices(w, r)
	case "/v1/voice/import":
		v.handleBYOVImport(w, r)
	case "/v1/voice/local-files":
		v.handleLocalVoice(w, r)
	case "/v1/voice/config":
		v.handleConfig(w, r)
	case "/v1/voice/transcribe":
		v.handleTranscribe(w, r)
	case "/v1/voice/speak":
		v.handleSpeak(w, r)
	case "/v1/voice/tinyasr":
		v.handleTinyASRStatus(w, r)
	case "/v1/voice/tinyasr/install":
		v.handleTinyASRInstall(w, r)
	default:
		writeVoiceErr(w, refuse(http.StatusNotFound, "not_found"))
	}
}

func (v *voiceWiring) verifyPoPValues(method, path, sid, nonce, sigB64 string) (string, error) {
	if sid == "" || nonce == "" || sigB64 == "" {
		return "", refuse(http.StatusUnauthorized, "pop_required")
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(sigB64)
	if err != nil {
		return "", refuse(http.StatusBadRequest, "bad_request")
	}
	if err := v.sess.VerifyPoP(sid, nonce, method, path, sig); err != nil {
		switch {
		case errors.Is(err, session.ErrSessionUnknown):
			return "", refuse(http.StatusNotFound, "unknown_session")
		case errors.Is(err, session.ErrSessionEnded), errors.Is(err, session.ErrSessionExpired),
			errors.Is(err, session.ErrSessionRevoked), errors.Is(err, session.ErrSessionReplaced):
			return "", refuse(http.StatusUnauthorized, "session_ended")
		default:
			return "", refuse(http.StatusUnauthorized, "pop_refused")
		}
	}
	principal, ok := v.sess.PendingPrincipal(sid)
	if !ok || principal == "" {
		return "", refuse(http.StatusUnauthorized, "unknown_principal")
	}
	return principal, nil
}

func (v *voiceWiring) authenticateHeaders(r *http.Request) (string, error) {
	if principal, ok := guiBridgePrincipal(r); ok {
		return principal, nil
	}
	return v.verifyPoPValues(
		r.Method,
		r.URL.Path,
		strings.TrimSpace(r.Header.Get(voiceSessionHeader)),
		strings.TrimSpace(r.Header.Get(voiceNonceHeader)),
		strings.TrimSpace(r.Header.Get(voiceSigHeader)),
	)
}

// authenticateJSON accepts PoP either in X-Skein-* headers (setb convention) or
// in JSON body fields {session, nonce, sig} (swarmwire/gate89 convention).
func (v *voiceWiring) authenticateJSON(r *http.Request) (string, []byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, voiceJSONMaxBody+1))
	if err != nil || len(raw) > voiceJSONMaxBody {
		return "", nil, refuse(http.StatusRequestEntityTooLarge, "body_too_large")
	}
	if principal, ok := guiBridgePrincipal(r); ok {
		return principal, raw, nil
	}
	sid := strings.TrimSpace(r.Header.Get(voiceSessionHeader))
	nonce := strings.TrimSpace(r.Header.Get(voiceNonceHeader))
	sigB64 := strings.TrimSpace(r.Header.Get(voiceSigHeader))
	if sid == "" && nonce == "" && sigB64 == "" {
		var envelope struct {
			Session string `json:"session"`
			Nonce   string `json:"nonce"`
			Sig     string `json:"sig"`
		}
		if err := json.Unmarshal(raw, &envelope); err != nil {
			return "", nil, refuse(http.StatusBadRequest, "bad_request")
		}
		sid, nonce, sigB64 = envelope.Session, envelope.Nonce, envelope.Sig
	}
	principal, err := v.verifyPoPValues(r.Method, r.URL.Path, sid, nonce, sigB64)
	if err != nil {
		return "", nil, err
	}
	return principal, raw, nil
}

func (v *voiceWiring) handleCatalog(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeVoiceErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
		return
	}
	if _, err := v.authenticateHeaders(r); err != nil {
		writeVoiceErr(w, err)
		return
	}
	writeVoiceJSON(w, http.StatusOK, voice.DefaultCatalogResponse())
}

func (v *voiceWiring) handleConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if _, err := v.authenticateHeaders(r); err != nil {
			writeVoiceErr(w, err)
			return
		}
		writeVoiceJSON(w, http.StatusOK, v.store.Get())
	case http.MethodPost:
		_, raw, err := v.authenticateJSON(r)
		if err != nil {
			writeVoiceErr(w, err)
			return
		}
		var patch voice.ConfigPatch
		if err := json.Unmarshal(raw, &patch); err != nil {
			writeVoiceErr(w, refuse(http.StatusBadRequest, "bad_request"))
			return
		}
		updated, err := v.store.Update(patch)
		if err != nil {
			writeVoiceErr(w, refuse(http.StatusBadRequest, err.Error()))
			return
		}
		writeVoiceJSON(w, http.StatusOK, updated)
	default:
		writeVoiceErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
	}
}

func (v *voiceWiring) handleTranscribe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeVoiceErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
		return
	}
	if _, err := v.authenticateHeaders(r); err != nil {
		writeVoiceErr(w, err)
		return
	}

	maxAudio := v.client.MaxAudioUploadBytes()
	ct := strings.TrimSpace(r.Header.Get("Content-Type"))

	var req voice.TranscribeRequest
	if strings.HasPrefix(strings.ToLower(ct), "multipart/form-data") {
		r.Body = http.MaxBytesReader(w, r.Body, maxAudio+voiceMultipartPad)
		if err := r.ParseMultipartForm(maxAudio); err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeVoiceErr(w, refuse(http.StatusRequestEntityTooLarge, "audio_too_large"))
				return
			}
			writeVoiceErr(w, refuse(http.StatusBadRequest, "bad_multipart"))
			return
		}
		defer func() {
			if r.MultipartForm != nil {
				_ = r.MultipartForm.RemoveAll()
			}
		}()
		f, hdr, err := r.FormFile("file")
		if err != nil {
			writeVoiceErr(w, refuse(http.StatusBadRequest, "missing_audio_file"))
			return
		}
		defer f.Close()
		audioBytes, err := io.ReadAll(io.LimitReader(f, maxAudio+1))
		if err != nil {
			writeVoiceErr(w, refuse(http.StatusBadRequest, "read_audio_failed"))
			return
		}
		if int64(len(audioBytes)) > maxAudio {
			writeVoiceErr(w, refuse(http.StatusRequestEntityTooLarge, "audio_too_large"))
			return
		}
		partCT := strings.TrimSpace(hdr.Header.Get("Content-Type"))
		if partCT == "" {
			partCT = strings.TrimSpace(r.FormValue("content_type"))
		}
		req = voice.TranscribeRequest{
			Audio:       audioBytes,
			ContentType: partCT,
			Filename:    hdr.Filename,
			Language:    r.FormValue("language"),
			Model:       r.FormValue("model"),
		}
	} else {
		audioBytes, err := io.ReadAll(io.LimitReader(r.Body, maxAudio+1))
		if err != nil {
			writeVoiceErr(w, refuse(http.StatusBadRequest, "read_audio_failed"))
			return
		}
		if int64(len(audioBytes)) > maxAudio {
			writeVoiceErr(w, refuse(http.StatusRequestEntityTooLarge, "audio_too_large"))
			return
		}
		req = voice.TranscribeRequest{
			Audio:       audioBytes,
			ContentType: ct,
			Language:    r.URL.Query().Get("language"),
			Model:       r.URL.Query().Get("model"),
		}
	}

	cfg := v.store.GetInternal()
	if cfg.STTEngine == voice.STTEngineTinyASR {
		lang := strings.TrimSpace(req.Language)
		if lang == "" {
			lang = cfg.STTLanguage
		}
		res, err := v.tiny.TranscribeAudio(r.Context(), req.Audio, lang)
		if err != nil {
			writeVoiceClientErr(w, err)
			return
		}
		writeVoiceJSON(w, http.StatusOK, res)
		return
	}
	res, err := v.client.Transcribe(r.Context(), cfg, req)
	if err != nil {
		writeVoiceClientErr(w, err)
		return
	}
	writeVoiceJSON(w, http.StatusOK, res)
}

func (v *voiceWiring) handleSpeak(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeVoiceErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
		return
	}
	_, raw, err := v.authenticateJSON(r)
	if err != nil {
		writeVoiceErr(w, err)
		return
	}
	var req voice.SpeakRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		writeVoiceErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	cfg := v.store.GetInternal()
	handled, res, err := v.speakLocalVoice(r.Context(), req)
	if !handled {
		res, err = v.client.Speak(r.Context(), cfg, req)
	} else if err != nil {
		writeVoiceJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err != nil {
		writeVoiceClientErr(w, err)
		return
	}
	if res.Fallback != "" {
		w.Header().Set("X-Skein-Voice-Mode", "browser_fallback")
		writeVoiceJSON(w, http.StatusOK, res)
		return
	}
	w.Header().Set("Content-Type", res.ContentType)
	w.Header().Set("X-Skein-Voice-Mode", "local_tts")
	w.Header().Set("X-Skein-Voice-ID", res.VoiceID)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(res.Audio)
}

// handleTinyASRStatus reports whether the TinyASR model files are installed.
func (v *voiceWiring) handleTinyASRStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeVoiceErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
		return
	}
	if _, err := v.authenticateHeaders(r); err != nil {
		writeVoiceErr(w, err)
		return
	}
	st := v.tiny.Status()
	st.Engine = v.store.GetInternal().STTEngine
	writeVoiceJSON(w, http.StatusOK, st)
}

// handleTinyASRInstall downloads the TinyASR model files (about 35 MiB) from
// Hugging Face into the node's voice state directory and verifies checksums.
func (v *voiceWiring) handleTinyASRInstall(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeVoiceErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
		return
	}
	if _, _, err := v.authenticateJSON(r); err != nil {
		writeVoiceErr(w, err)
		return
	}
	if err := v.tiny.Install(r.Context()); err != nil {
		writeVoiceJSON(w, http.StatusBadGateway, map[string]string{"error": "tinyasr_download_failed", "detail": err.Error()})
		return
	}
	st := v.tiny.Status()
	st.Engine = v.store.GetInternal().STTEngine
	writeVoiceJSON(w, http.StatusOK, st)
}

func writeVoiceClientErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, voice.ErrTinyASRNotInstalled):
		writeVoiceErr(w, refuse(http.StatusServiceUnavailable, "tinyasr_not_installed"))
	case errors.Is(err, voice.ErrTinyASRLanguage):
		writeVoiceErr(w, refuse(http.StatusBadRequest, "tinyasr_language_unsupported"))
	case errors.Is(err, voice.ErrTinyASRFailed):
		writeVoiceErr(w, refuse(http.StatusInternalServerError, "tinyasr_failed"))
	case errors.Is(err, voice.ErrSTTNotConfigured):
		writeVoiceErr(w, refuse(http.StatusServiceUnavailable, "stt_not_configured"))
	case errors.Is(err, voice.ErrAudioEmpty), errors.Is(err, voice.ErrTextEmpty), errors.Is(err, voice.ErrInvalidSpeed):
		writeVoiceErr(w, refuse(http.StatusBadRequest, err.Error()))
	case errors.Is(err, voice.ErrAudioTooLarge), errors.Is(err, voice.ErrTextTooLong):
		writeVoiceErr(w, refuse(http.StatusRequestEntityTooLarge, err.Error()))
	case errors.Is(err, voice.ErrUnsupportedAudio):
		writeVoiceErr(w, refuse(http.StatusUnsupportedMediaType, "unsupported_audio_type"))
	case errors.Is(err, voice.ErrEndpointDisallowed):
		writeVoiceErr(w, refuse(http.StatusForbidden, "endpoint_disallowed"))
	case errors.Is(err, voice.ErrUpstreamUnreachable), errors.Is(err, voice.ErrUpstreamRejected), errors.Is(err, voice.ErrUpstreamTooLarge):
		writeVoiceErr(w, refuse(http.StatusBadGateway, "voice_upstream_error"))
	default:
		writeVoiceErr(w, refuse(http.StatusInternalServerError, "voice_error"))
	}
}

func writeVoiceJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeVoiceErr(w http.ResponseWriter, err error) {
	status := http.StatusInternalServerError
	code := "voice_error"
	var ge *errGate89
	if errors.As(err, &ge) {
		status = ge.status
		code = ge.code
	}
	writeVoiceJSON(w, status, map[string]string{"error": code})
}

// handleChoices lists the voices a bot can use: the built-in voice, voices the
// configured voice server reports, the bring-your-own voice ID, and local voice files.
func (v *voiceWiring) handleChoices(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeVoiceErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
		return
	}
	if _, err := v.authenticateHeaders(r); err != nil {
		writeVoiceErr(w, err)
		return
	}
	cfg := v.store.GetInternal()
	out := voice.ChoicesResponse{Default: cfg.SelectedVoiceID, Voices: []voice.Choice{}, LocalFiles: []voice.Choice{}}
	for _, e := range voice.DefaultCatalog() {
		if e.Engine == voice.EngineBrowser {
			out.Voices = append(out.Voices, voice.Choice{ID: e.ID, Name: e.Name, Source: "catalog"})
		}
	}
	if strings.TrimSpace(cfg.TTSEndpoint) != "" {
		out.ServerConfigured = true
		list, err := v.client.ListServerVoices(r.Context(), cfg)
		if err != nil || len(list) == 0 {
			out.ServerVoices = "unavailable"
			for _, e := range voice.DefaultCatalog() {
				if e.Engine == voice.EngineKokoro || e.Engine == voice.EnginePiper {
					out.Voices = append(out.Voices, voice.Choice{ID: e.ID, Name: e.Name, Source: "catalog"})
				}
			}
		} else {
			out.ServerVoices = "listed"
			out.Voices = append(out.Voices, list...)
		}
	} else {
		out.ServerVoices = "none"
	}
	if byo := strings.TrimSpace(cfg.BYOVoiceID); byo != "" && !strings.HasPrefix(byo, byovPrefix) {
		out.Voices = append(out.Voices, voice.Choice{ID: byo, Name: byo, Source: "byo"})
	}
	for _, lv := range voice.LoadLocalVoices(v.store.Dir()) {
		out.LocalFiles = append(out.LocalFiles, voice.Choice{ID: byovID(lv.Path), Name: lv.Name, Source: "local"})
	}
	writeVoiceJSON(w, http.StatusOK, out)
}

// handleLocalVoice records a local voice file: {"path": "..."} for a file on this
// computer, or {"name": "...", "data": "<base64>"} for a file picked in the browser.
func (v *voiceWiring) handleLocalVoice(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeVoiceErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
		return
	}
	if _, ok := guiBridgePrincipal(r); !ok {
		if _, err := v.authenticateHeaders(r); err != nil {
			writeVoiceErr(w, err)
			return
		}
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, voiceLocalFileMaxBody+1))
	if err != nil || len(raw) > voiceLocalFileMaxBody {
		writeVoiceErr(w, refuse(http.StatusRequestEntityTooLarge, "body_too_large"))
		return
	}
	var req struct {
		Path string `json:"path"`
		Name string `json:"name"`
		Data string `json:"data"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeVoiceErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	var lv voice.LocalVoice
	if strings.TrimSpace(req.Path) != "" {
		lv, err = voice.AddLocalVoicePath(v.store.Dir(), req.Path)
	} else {
		data, derr := base64.StdEncoding.DecodeString(req.Data)
		if derr != nil {
			writeVoiceErr(w, refuse(http.StatusBadRequest, "bad_request"))
			return
		}
		lv, err = voice.SaveLocalVoiceCopy(v.store.Dir(), req.Name, data)
	}
	if err != nil {
		writeVoiceJSON(w, http.StatusBadRequest, map[string]string{"error": "local_voice_rejected", "detail": err.Error()})
		return
	}
	writeVoiceJSON(w, http.StatusOK, lv)
}
