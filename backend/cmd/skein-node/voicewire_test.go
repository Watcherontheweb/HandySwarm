package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/session"
	"skeinworks/shim/internal/node/voice"
)

func newVoiceTestHandler(t *testing.T) *voiceWiring {
	t.Helper()
	st := g89State()
	vs, err := voice.OpenStore(t.TempDir())
	if err != nil {
		t.Fatalf("voice.OpenStore: %v", err)
	}
	return &voiceWiring{
		state:  func() *fold.State { return st },
		sess:   &voiceTestSess{},
		store:  vs,
		client: voice.NewClient(voice.ClientConfig{}),
	}
}

func addVoicePoPHeaders(req *http.Request, sid, sig string) {
	if sid != "" {
		req.Header.Set(voiceSessionHeader, sid)
		req.Header.Set(voiceNonceHeader, "n-voice-1")
		req.Header.Set(voiceSigHeader, base64.RawURLEncoding.EncodeToString([]byte(sig)))
	}
}

func TestVoiceWire_AuthAndCatalog(t *testing.T) {
	vw := newVoiceTestHandler(t)

	// Missing PoP -> 401.
	rec := httptest.NewRecorder()
	vw.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/voice/catalog", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without PoP, got %d", rec.Code)
	}

	// Bad PoP -> 401.
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1/voice/catalog", nil)
	addVoicePoPHeaders(req, "s-owner", "bad-sig")
	vw.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with bad sig, got %d", rec.Code)
	}

	// Valid PoP -> 200 with license-clean unbundled catalog.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/v1/voice/catalog", nil)
	addVoicePoPHeaders(req, "s-owner", "good")
	vw.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 catalog, got %d: %s", rec.Code, rec.Body.String())
	}
	var cat voice.CatalogResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &cat); err != nil {
		t.Fatalf("decode catalog: %v", err)
	}
	if cat.BundledCount != 0 || len(cat.Voices) < 4 {
		t.Fatalf("unexpected catalog: bundled=%d voices=%d", cat.BundledCount, len(cat.Voices))
	}
	if err := voice.ValidateCatalog(cat.Voices); err != nil {
		t.Fatalf("catalog failed ValidateCatalog: %v", err)
	}
}

func TestVoiceWire_ConfigTranscribeAndSpeak(t *testing.T) {
	whisperSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/audio/transcriptions" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"text": "check status", "language": "en"})
	}))
	defer whisperSrv.Close()

	ttsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/audio/speech" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "audio/mpeg")
		_, _ = w.Write([]byte("MP3:" + body["voice"].(string)))
	}))
	defer ttsSrv.Close()

	vw := newVoiceTestHandler(t)

	// 1. Transcribe before STT configured -> 503 fail-closed.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/voice/transcribe", bytes.NewReader([]byte("RIFF0000")))
	req.Header.Set("Content-Type", "audio/wav")
	addVoicePoPHeaders(req, "s-owner", "good")
	vw.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 stt_not_configured, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. Speak before TTS configured -> 200 browser_speech_synthesis fallback.
	speakBody, _ := json.Marshal(map[string]any{"text": "Hello from node"})
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/voice/speak", bytes.NewReader(speakBody))
	addVoicePoPHeaders(req, "s-owner", "good")
	vw.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("X-Skein-Voice-Mode") != "browser_fallback" {
		t.Fatalf("expected browser fallback, got %d hdr=%q body=%s", rec.Code, rec.Header().Get("X-Skein-Voice-Mode"), rec.Body.String())
	}

	// 3. Reject non-loopback endpoint in POST /v1/voice/config.
	badCfg, _ := json.Marshal(map[string]any{
		"session":      "s-owner",
		"nonce":        "n-1",
		"sig":          base64.RawURLEncoding.EncodeToString([]byte("good")),
		"tts_endpoint": "http://192.0.2.50:8000",
	})
	rec = httptest.NewRecorder()
	vw.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/voice/config", bytes.NewReader(badCfg)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-loopback tts_endpoint, got %d", rec.Code)
	}

	// 4. Configure local loopback STT + TTS + BYO voice + redacted header via JSON-body PoP.
	goodCfg, _ := json.Marshal(map[string]any{
		"session":           "s-owner",
		"nonce":             "n-2",
		"sig":               base64.RawURLEncoding.EncodeToString([]byte("good")),
		"listen_mode":       "wake_word",
		"wake_word":         "hey bench",
		"selected_voice_id": "byo-custom",
		"byo_voice_id":      "my-custom-voice",
		"stt_endpoint":      whisperSrv.URL,
		"tts_endpoint":      ttsSrv.URL,
		"byo_headers":       map[string]string{"Authorization": "Bearer local-secret"},
	})
	rec = httptest.NewRecorder()
	vw.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/voice/config", bytes.NewReader(goodCfg)))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 config update, got %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "local-secret") {
		t.Fatalf("config response leaked BYO header secret: %s", rec.Body.String())
	}

	// 5. GET /v1/voice/config reflects persisted values with redacted header names only.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/v1/voice/config", nil)
	addVoicePoPHeaders(req, "s-owner", "good")
	vw.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 GET config, got %d", rec.Code)
	}
	var gotCfg voice.Config
	if err := json.Unmarshal(rec.Body.Bytes(), &gotCfg); err != nil {
		t.Fatalf("decode config: %v", err)
	}
	if gotCfg.ListenMode != voice.ListenModeWakeWord || gotCfg.WakeWord != "hey bench" || len(gotCfg.BYOHeadersRedacted) != 1 || gotCfg.BYOHeadersRedacted[0] != "Authorization" {
		t.Fatalf("unexpected GET config: %+v", gotCfg)
	}

	// 6. Multipart audio upload to POST /v1/voice/transcribe succeeds.
	var mb bytes.Buffer
	mw := multipart.NewWriter(&mb)
	h := make(textproto.MIMEHeader)
	h.Set("Content-Disposition", `form-data; name="file"; filename="clip.webm"`)
	h.Set("Content-Type", "audio/webm")
	part, _ := mw.CreatePart(h)
	_, _ = io.WriteString(part, "WEBM-MOCK-AUDIO")
	_ = mw.Close()

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/voice/transcribe", &mb)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	addVoicePoPHeaders(req, "s-owner", "good")
	vw.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 multipart transcribe, got %d: %s", rec.Code, rec.Body.String())
	}
	var tr voice.TranscribeResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &tr); err != nil {
		t.Fatalf("decode transcribe: %v", err)
	}
	if tr.Text != "check status" {
		t.Fatalf("expected text 'check status', got %q", tr.Text)
	}

	// 7. POST /v1/voice/speak forwards to local BYO TTS server and streams audio back.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/voice/speak", bytes.NewReader(speakBody))
	addVoicePoPHeaders(req, "s-owner", "good")
	vw.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("X-Skein-Voice-Mode") != "local_tts" || rec.Body.String() != "MP3:my-custom-voice" {
		t.Fatalf("unexpected local TTS speak: code=%d mode=%q body=%q", rec.Code, rec.Header().Get("X-Skein-Voice-Mode"), rec.Body.String())
	}
}

type voiceTestSess struct{}

func (f *voiceTestSess) PendingPrincipal(sid string) (string, bool) {
	if sid == "s-owner" {
		return "owner-1", true
	}
	return "", false
}

func (f *voiceTestSess) VerifyPoP(sid, _, method, _ string, sig []byte) error {
	if _, ok := f.PendingPrincipal(sid); !ok {
		return session.ErrSessionUnknown
	}
	if (method != http.MethodGet && method != http.MethodPost) || string(sig) != "good" {
		return errors.New("bad pop")
	}
	return nil
}
