package voice

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDefaultCatalogIsLicenseCleanAndUnbundled(t *testing.T) {
	cat := DefaultCatalog()
	if err := ValidateCatalog(cat); err != nil {
		t.Fatalf("DefaultCatalog failed ValidateCatalog: %v", err)
	}
	resp := DefaultCatalogResponse()
	if resp.BundledCount != 0 {
		t.Fatalf("expected BundledCount=0, got %d", resp.BundledCount)
	}
	var hasBrowser, hasCurated, hasBYO bool
	for _, v := range resp.Voices {
		if v.Bundled {
			t.Fatalf("voice %q must never be bundled", v.ID)
		}
		switch v.Engine {
		case EngineBrowser:
			hasBrowser = true
		case EngineBYO:
			hasBYO = true
		default:
			hasCurated = true
			if !IsPermissiveCuratedLicense(v.License) {
				t.Fatalf("curated voice %q has disallowed license %q", v.ID, v.License)
			}
		}
	}
	if !hasBrowser || !hasCurated || !hasBYO {
		t.Fatalf("expected browser=%v curated=%v byo=%v all true", hasBrowser, hasCurated, hasBYO)
	}
}

func TestValidateCatalogRejectsBundledAndNonPermissive(t *testing.T) {
	badCases := []struct {
		name  string
		entry VoiceEntry
	}{
		{
			name:  "bundled weight",
			entry: VoiceEntry{ID: "x", Engine: EnginePiper, License: LicenseMIT, Bundled: true},
		},
		{
			name:  "GPL voice",
			entry: VoiceEntry{ID: "x", Engine: EnginePiper, License: "GPL-3.0", Bundled: false},
		},
		{
			name:  "LGPL voice",
			entry: VoiceEntry{ID: "x", Engine: EnginePiper, License: "LGPL-2.1", Bundled: false},
		},
		{
			name:  "CC-BY-NC voice",
			entry: VoiceEntry{ID: "x", Engine: EngineKokoro, License: "CC-BY-NC-4.0", Bundled: false},
		},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateCatalog([]VoiceEntry{tc.entry}); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestValidateEndpointURL_LoopbackAndSSRF(t *testing.T) {
	okCases := []struct {
		url     string
		allowed []string
	}{
		{"", nil},
		{"http://127.0.0.1:8000", nil},
		{"http://127.0.0.1:8000/v1/audio/speech", nil},
		{"http://localhost:8080/v1/audio/transcriptions", nil},
		{"http://[::1]:9000", nil},
		{"http://192.0.2.10:8000", []string{"192.0.2.10:8000"}},
		{"https://198.51.100.5:8443/v1/audio/speech", []string{"https://198.51.100.5:8443"}},
	}
	for _, tc := range okCases {
		if _, err := ValidateEndpointURL(tc.url, tc.allowed); err != nil {
			t.Errorf("expected %q (allowed=%v) valid, got %v", tc.url, tc.allowed, err)
		}
	}

	badCases := []struct {
		url     string
		allowed []string
	}{
		{"http://192.0.2.10:8000", nil},                                          // non-loopback without allowlist
		{"https://example.com/v1/audio/speech", nil},                             // external cloud without allowlist
		{"http://169.254.169.254/latest/meta-data", []string{"169.254.169.254"}}, // link-local metadata blocked even if allowlisted
		{"http://0.0.0.0:8000", []string{"0.0.0.0:8000"}},                        // unspecified IP blocked
		{"file:///etc/passwd", nil},                                              // non-http scheme
		{"ftp://127.0.0.1:21", nil},                                              // non-http scheme
		{"http://user:pass@127.0.0.1:8000", nil},                                 // userinfo rejected
		{"http://127.0.0.1:8000/#frag", nil},                                     // fragment rejected
	}
	for _, tc := range badCases {
		if _, err := ValidateEndpointURL(tc.url, tc.allowed); err == nil {
			t.Errorf("expected %q (allowed=%v) rejected, got nil", tc.url, tc.allowed)
		}
	}
}

func TestStorePersistenceAndHeaderRedaction(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "voice")
	st, err := OpenStore(dir)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}

	def := st.Get()
	if def.ListenMode != ListenModePTT || def.SelectedVoiceID != DefaultVoiceID || def.Muted {
		t.Fatalf("unexpected default config: %+v", def)
	}

	mode := ListenModeWakeWord
	wake := "hey forge"
	muted := true
	voiceID := "byo-custom"
	byoVoice := "my-private-voice-v1"
	tts := "http://127.0.0.1:8880"
	stt := "http://127.0.0.1:8881"
	headers := map[string]string{"Authorization": "Bearer secret-local-token", "X-Custom": "abc"}

	pub, err := st.Update(ConfigPatch{
		ListenMode:      &mode,
		WakeWord:        &wake,
		Muted:           &muted,
		SelectedVoiceID: &voiceID,
		BYOVoiceID:      &byoVoice,
		TTSEndpoint:     &tts,
		STTEndpoint:     &stt,
		BYOHeaders:      &headers,
	})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if len(pub.BYOHeaders) != 0 {
		t.Fatalf("PublicView must never expose BYOHeaders, got %v", pub.BYOHeaders)
	}
	if len(pub.BYOHeadersRedacted) != 2 || pub.BYOHeadersRedacted[0] != "Authorization" || pub.BYOHeadersRedacted[1] != "X-Custom" {
		t.Fatalf("unexpected BYOHeadersRedacted: %v", pub.BYOHeadersRedacted)
	}

	// Verify file permissions are 0600 and reload works.
	info, err := os.Stat(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatalf("stat config.json: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 perms on config.json, got %o", info.Mode().Perm())
	}

	reloaded, err := OpenStore(dir)
	if err != nil {
		t.Fatalf("reload OpenStore: %v", err)
	}
	gotPub := reloaded.Get()
	if gotPub.ListenMode != ListenModeWakeWord || gotPub.WakeWord != "hey forge" || !gotPub.Muted || gotPub.BYOVoiceID != byoVoice {
		t.Fatalf("reloaded public mismatch: %+v", gotPub)
	}
	if len(gotPub.BYOHeaders) != 0 {
		t.Fatalf("reloaded public view leaked BYOHeaders")
	}
	gotInt := reloaded.GetInternal()
	if gotInt.BYOHeaders["Authorization"] != "Bearer secret-local-token" {
		t.Fatalf("reloaded internal view lost BYOHeaders: %+v", gotInt.BYOHeaders)
	}
}

func TestClientTranscribe_SuccessAndBounds(t *testing.T) {
	var gotModel, gotLang, gotFilename, gotAuth string
	var gotAudio []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/audio/transcriptions" {
			t.Errorf("unexpected path %q", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		gotAuth = r.Header.Get("X-Local-Key")
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			t.Errorf("ParseMultipartForm: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		gotModel = r.FormValue("model")
		gotLang = r.FormValue("language")
		f, hdr, err := r.FormFile("file")
		if err != nil {
			t.Errorf("FormFile: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		defer f.Close()
		gotFilename = hdr.Filename
		gotAudio, _ = io.ReadAll(f)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"text":     "hello workshop",
			"language": "en",
		})
	}))
	defer srv.Close()

	client := NewClient(ClientConfig{MaxAudioUploadBytes: 64, RequestTimeout: 5 * time.Second})
	cfg := DefaultConfig()

	// Unconfigured STT -> fail closed.
	if _, err := client.Transcribe(context.Background(), cfg, TranscribeRequest{Audio: []byte("RIFF"), ContentType: "audio/wav"}); !errors.Is(err, ErrSTTNotConfigured) {
		t.Fatalf("expected ErrSTTNotConfigured, got %v", err)
	}

	// Oversized audio -> rejected.
	cfg.STTEndpoint = srv.URL
	cfg.BYOHeaders = map[string]string{"X-Local-Key": "local-test-key"}
	if _, err := client.Transcribe(context.Background(), cfg, TranscribeRequest{Audio: make([]byte, 65), ContentType: "audio/wav"}); !errors.Is(err, ErrAudioTooLarge) {
		t.Fatalf("expected ErrAudioTooLarge, got %v", err)
	}

	// Unsupported MIME -> rejected.
	if _, err := client.Transcribe(context.Background(), cfg, TranscribeRequest{Audio: []byte("abc"), ContentType: "application/octet-stream"}); !errors.Is(err, ErrUnsupportedAudio) {
		t.Fatalf("expected ErrUnsupportedAudio, got %v", err)
	}

	// Valid audio with codec parameter -> succeeds.
	resp, err := client.Transcribe(context.Background(), cfg, TranscribeRequest{
		Audio:       []byte("RIFF0000WAVE"),
		ContentType: "audio/webm; codecs=opus",
		Language:    "en",
	})
	if err != nil {
		t.Fatalf("Transcribe failed: %v", err)
	}
	if resp.Text != "hello workshop" || resp.Language != "en" {
		t.Fatalf("unexpected transcribe response: %+v", resp)
	}
	if gotModel != DefaultSTTModel || gotLang != "en" || gotFilename != "speech.webm" || string(gotAudio) != "RIFF0000WAVE" || gotAuth != "local-test-key" {
		t.Fatalf("unexpected forwarded multipart: model=%q lang=%q file=%q audio=%q auth=%q", gotModel, gotLang, gotFilename, string(gotAudio), gotAuth)
	}
}

func TestClientSpeak_FallbackLocalTTSAndBYO(t *testing.T) {
	var gotPayload map[string]any
	var gotHeader string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/audio/speech" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		gotHeader = r.Header.Get("X-Voice-Token")
		_ = json.NewDecoder(r.Body).Decode(&gotPayload)
		w.Header().Set("Content-Type", "audio/mpeg")
		_, _ = w.Write([]byte("ID3-MOCK-MP3"))
	}))
	defer srv.Close()

	client := NewClient(ClientConfig{MaxSpeakTextChars: 50, MaxSpeakAudioBytes: 32, RequestTimeout: 5 * time.Second})
	cfg := DefaultConfig()

	// No TTS endpoint -> clean fallback to browser speechSynthesis.
	fb, err := client.Speak(context.Background(), cfg, SpeakRequest{Text: "All systems green."})
	if err != nil {
		t.Fatalf("Speak fallback failed: %v", err)
	}
	if fb.Fallback != FallbackBrowserSpeechSynthesis || len(fb.Audio) != 0 {
		t.Fatalf("expected browser fallback, got %+v", fb)
	}

	// Text too long -> rejected.
	if _, err := client.Speak(context.Background(), cfg, SpeakRequest{Text: strings.Repeat("a", 51)}); !errors.Is(err, ErrTextTooLong) {
		t.Fatalf("expected ErrTextTooLong, got %v", err)
	}

	// Invalid speed -> rejected.
	if _, err := client.Speak(context.Background(), cfg, SpeakRequest{Text: "hi", Speed: 9.0}); !errors.Is(err, ErrInvalidSpeed) {
		t.Fatalf("expected ErrInvalidSpeed, got %v", err)
	}

	// Local BYO voice -> forwards custom voice ID and custom header.
	cfg.TTSEndpoint = srv.URL
	cfg.SelectedVoiceID = "byo-custom"
	cfg.BYOVoiceID = "custom-narrator-42"
	cfg.BYOHeaders = map[string]string{"X-Voice-Token": "tok-123"}

	res, err := client.Speak(context.Background(), cfg, SpeakRequest{Text: "Ready to roll.", Speed: 1.1})
	if err != nil {
		t.Fatalf("Speak BYO failed: %v", err)
	}
	if res.Fallback != "" || string(res.Audio) != "ID3-MOCK-MP3" || res.ContentType != "audio/mpeg" || res.VoiceID != "custom-narrator-42" {
		t.Fatalf("unexpected BYO speak response: %+v", res)
	}
	if gotPayload["voice"] != "custom-narrator-42" || gotPayload["input"] != "Ready to roll." || gotHeader != "tok-123" {
		t.Fatalf("unexpected forwarded TTS payload=%v header=%q", gotPayload, gotHeader)
	}

	// Redirect from upstream -> rejected fail-closed.
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL+"/v1/audio/speech", http.StatusFound)
	}))
	defer redirSrv.Close()
	cfg.TTSEndpoint = redirSrv.URL
	if _, err := client.Speak(context.Background(), cfg, SpeakRequest{Text: "No redirects."}); !errors.Is(err, ErrUpstreamUnreachable) {
		t.Fatalf("expected redirect to fail closed with ErrUpstreamUnreachable, got %v", err)
	}
}
