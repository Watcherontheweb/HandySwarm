package voice

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"strings"
	"time"
)

// Bounded limits and timeouts (proposed defaults).
const (
	DefaultMaxAudioUploadBytes    = 10 << 20 // 10 MiB (proposed default)
	DefaultMaxTranscribeRespBytes = 1 << 20  // 1 MiB (proposed default)
	DefaultMaxSpeakTextChars      = 4000     // 4,000 runes (proposed default)
	DefaultMaxSpeakAudioBytes     = 10 << 20 // 10 MiB (proposed default)
	DefaultRequestTimeout         = 30 * time.Second
	DefaultDialTimeout            = 5 * time.Second
)

// Sentinel errors returned by Client methods so HTTP handlers can map status codes cleanly.
var (
	ErrSTTNotConfigured    = errors.New("voice: stt_endpoint is not configured")
	ErrAudioEmpty          = errors.New("voice: audio payload is empty")
	ErrAudioTooLarge       = errors.New("voice: audio payload exceeds size cap")
	ErrUnsupportedAudio    = errors.New("voice: unsupported audio content type")
	ErrTextEmpty           = errors.New("voice: speak text is empty")
	ErrTextTooLong         = errors.New("voice: speak text exceeds character cap")
	ErrInvalidSpeed        = errors.New("voice: speed must be between 0.25 and 4.0")
	ErrEndpointDisallowed  = errors.New("voice: endpoint rejected by loopback/allowlist policy")
	ErrUpstreamUnreachable = errors.New("voice: upstream voice server unreachable")
	ErrUpstreamRejected    = errors.New("voice: upstream voice server returned an error")
	ErrUpstreamTooLarge    = errors.New("voice: upstream response exceeded size cap")
)

var allowedAudioMIMEs = map[string]string{
	"audio/wav":   ".wav",
	"audio/x-wav": ".wav",
	"audio/wave":  ".wav",
	"audio/webm":  ".webm",
	"audio/ogg":   ".ogg",
	"audio/mpeg":  ".mp3",
	"audio/mp3":   ".mp3",
	"audio/mp4":   ".m4a",
	"audio/m4a":   ".m4a",
	"audio/x-m4a": ".m4a",
	"audio/flac":  ".flac",
	"audio/aac":   ".aac",
}

// NormalizeAudioContentType strips MIME parameters and validates the audio type.
func NormalizeAudioContentType(ct string) (mediaType string, ext string, ok bool) {
	if strings.TrimSpace(ct) == "" {
		return "", "", false
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return "", "", false
	}
	mt = strings.ToLower(strings.TrimSpace(mt))
	ext, ok = allowedAudioMIMEs[mt]
	return mt, ext, ok
}

// ClientConfig tunes size caps and timeouts for local STT/TTS forwarding.
type ClientConfig struct {
	MaxAudioUploadBytes    int64
	MaxTranscribeRespBytes int64
	MaxSpeakTextChars      int
	MaxSpeakAudioBytes     int64
	RequestTimeout         time.Duration
}

// Client forwards bounded speech-in and talk-back requests to configured local
// Whisper-compatible and OpenAI-compatible servers.
type Client struct {
	cfg ClientConfig
}

// NewClient constructs a Client with safe proposed defaults for zero fields.
func NewClient(cfg ClientConfig) *Client {
	if cfg.MaxAudioUploadBytes <= 0 {
		cfg.MaxAudioUploadBytes = DefaultMaxAudioUploadBytes
	}
	if cfg.MaxTranscribeRespBytes <= 0 {
		cfg.MaxTranscribeRespBytes = DefaultMaxTranscribeRespBytes
	}
	if cfg.MaxSpeakTextChars <= 0 {
		cfg.MaxSpeakTextChars = DefaultMaxSpeakTextChars
	}
	if cfg.MaxSpeakAudioBytes <= 0 {
		cfg.MaxSpeakAudioBytes = DefaultMaxSpeakAudioBytes
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = DefaultRequestTimeout
	}
	return &Client{cfg: cfg}
}

// MaxAudioUploadBytes returns the configured audio upload cap.
func (c *Client) MaxAudioUploadBytes() int64 {
	return c.cfg.MaxAudioUploadBytes
}

// TranscribeRequest holds bounded audio bytes and metadata for local Whisper STT.
type TranscribeRequest struct {
	Audio       []byte
	ContentType string
	Filename    string
	Language    string
	Model       string
}

// TranscribeResponse is returned by Client.Transcribe.
type TranscribeResponse struct {
	Text       string `json:"text"`
	Language   string `json:"language,omitempty"`
	Model      string `json:"model"`
	DurationMs int64  `json:"duration_ms"`
}

// SpeakRequest holds text and voice options for talk-back.
type SpeakRequest struct {
	Text       string  `json:"text"`
	VoiceID    string  `json:"voice_id,omitempty"`
	BYOVoiceID string  `json:"byo_voice_id,omitempty"`
	Provider   string  `json:"provider,omitempty"`
	Speed      float64 `json:"speed,omitempty"`
	Format     string  `json:"format,omitempty"`
}

// SpeakResponse holds either synthesized audio bytes from a local TTS server or
// a clean fallback instruction for built-in OS/browser speechSynthesis.
type SpeakResponse struct {
	Audio       []byte `json:"-"`
	ContentType string `json:"content_type,omitempty"`
	VoiceID     string `json:"voice_id"`
	Text        string `json:"text,omitempty"`
	Fallback    string `json:"fallback,omitempty"`
}

// FallbackBrowserSpeechSynthesis signals that the frontend should speak via
// the device's built-in speechSynthesis API.
const FallbackBrowserSpeechSynthesis = "browser_speech_synthesis"

// Transcribe forwards bounded audio to the configured local Whisper-compatible
// /v1/audio/transcriptions endpoint, failing closed when unconfigured or unreachable.
func (c *Client) Transcribe(ctx context.Context, cfg Config, req TranscribeRequest) (TranscribeResponse, error) {
	if len(req.Audio) == 0 {
		return TranscribeResponse{}, ErrAudioEmpty
	}
	if int64(len(req.Audio)) > c.cfg.MaxAudioUploadBytes {
		return TranscribeResponse{}, ErrAudioTooLarge
	}
	mediaType, ext, ok := NormalizeAudioContentType(req.ContentType)
	if !ok {
		return TranscribeResponse{}, fmt.Errorf("%w: %q", ErrUnsupportedAudio, req.ContentType)
	}
	if strings.TrimSpace(cfg.STTEndpoint) == "" {
		return TranscribeResponse{}, ErrSTTNotConfigured
	}
	targetURL, err := resolveEndpoint(cfg.STTEndpoint, "/v1/audio/transcriptions", cfg.AllowedEndpoints)
	if err != nil {
		return TranscribeResponse{}, fmt.Errorf("%w: %v", ErrEndpointDisallowed, err)
	}

	model := strings.TrimSpace(req.Model)
	if model == "" {
		model = strings.TrimSpace(cfg.STTModel)
	}
	if model == "" {
		model = DefaultSTTModel
	}
	filename := strings.TrimSpace(req.Filename)
	if filename == "" {
		filename = "speech" + ext
	}

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	partHeader := make(textproto.MIMEHeader)
	partHeader.Set("Content-Disposition", fmt.Sprintf(`form-data; name="file"; filename="%s"`, sanitizeFilename(filename)))
	partHeader.Set("Content-Type", mediaType)
	fw, err := mw.CreatePart(partHeader)
	if err != nil {
		return TranscribeResponse{}, err
	}
	if _, err := fw.Write(req.Audio); err != nil {
		return TranscribeResponse{}, err
	}
	if err := mw.WriteField("model", model); err != nil {
		return TranscribeResponse{}, err
	}
	if lang := strings.TrimSpace(req.Language); lang != "" {
		if err := mw.WriteField("language", lang); err != nil {
			return TranscribeResponse{}, err
		}
	}
	if err := mw.Close(); err != nil {
		return TranscribeResponse{}, err
	}

	start := time.Now()
	httpClient := c.hardenedHTTPClient(targetURL, cfg.AllowedEndpoints)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL.String(), &body)
	if err != nil {
		return TranscribeResponse{}, err
	}
	httpReq.Header.Set("Content-Type", mw.FormDataContentType())
	httpReq.Header.Set("Accept", "application/json, text/plain")
	applyBYOHeaders(httpReq.Header, cfg.BYOHeaders)

	resp, err := httpClient.Do(httpReq)
	if err != nil {
		return TranscribeResponse{}, fmt.Errorf("%w: %v", ErrUpstreamUnreachable, err)
	}
	defer resp.Body.Close()

	raw, err := readBounded(resp.Body, c.cfg.MaxTranscribeRespBytes)
	if err != nil {
		return TranscribeResponse{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return TranscribeResponse{}, fmt.Errorf("%w: status %d", ErrUpstreamRejected, resp.StatusCode)
	}

	var parsed struct {
		Text     string `json:"text"`
		Language string `json:"language"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		// Some local Whisper servers return plain text when response_format=text.
		parsed.Text = strings.TrimSpace(string(raw))
	}
	return TranscribeResponse{
		Text:       strings.TrimSpace(parsed.Text),
		Language:   parsed.Language,
		Model:      model,
		DurationMs: time.Since(start).Milliseconds(),
	}, nil
}

// Speak synthesizes speech via a configured local OpenAI-compatible
// /v1/audio/speech server, or returns a clean fallback to built-in OS/browser
// speechSynthesis when no local TTS server is configured or browser-default is chosen.
func (c *Client) Speak(ctx context.Context, cfg Config, req SpeakRequest) (SpeakResponse, error) {
	text := strings.TrimSpace(req.Text)
	if text == "" {
		return SpeakResponse{}, ErrTextEmpty
	}
	if len([]rune(text)) > c.cfg.MaxSpeakTextChars {
		return SpeakResponse{}, ErrTextTooLong
	}
	speed := req.Speed
	if speed == 0 {
		speed = 1.0
	}
	if speed < 0.25 || speed > 4.0 {
		return SpeakResponse{}, ErrInvalidSpeed
	}

	voiceID := strings.TrimSpace(req.VoiceID)
	if voiceID == "" {
		voiceID = cfg.SelectedVoiceID
	}
	if voiceID == "" {
		voiceID = DefaultVoiceID
	}

	// Built-in browser voice or unconfigured local TTS server -> clean fallback.
	if voiceID == DefaultVoiceID || strings.TrimSpace(cfg.TTSEndpoint) == "" {
		return SpeakResponse{
			VoiceID:  voiceID,
			Text:     text,
			Fallback: FallbackBrowserSpeechSynthesis,
		}, nil
	}

	// Resolve BYO custom voice ID when requested.
	effectiveVoice := voiceID
	if voiceID == "byo-custom" {
		if v := strings.TrimSpace(req.BYOVoiceID); v != "" {
			effectiveVoice = v
		} else if v := strings.TrimSpace(cfg.BYOVoiceID); v != "" {
			effectiveVoice = v
		}
	}

	targetURL, err := resolveEndpoint(cfg.TTSEndpoint, "/v1/audio/speech", cfg.AllowedEndpoints)
	if err != nil {
		return SpeakResponse{}, fmt.Errorf("%w: %v", ErrEndpointDisallowed, err)
	}

	model := strings.TrimSpace(cfg.TTSModel)
	if model == "" {
		model = DefaultTTSModel
	}
	format := strings.TrimSpace(strings.ToLower(req.Format))
	switch format {
	case "", "mp3", "opus", "aac", "flac", "wav", "pcm":
		if format == "" {
			format = "mp3"
		}
	default:
		format = "mp3"
	}

	payload, err := json.Marshal(map[string]any{
		"model":           model,
		"input":           text,
		"voice":           effectiveVoice,
		"speed":           speed,
		"response_format": format,
	})
	if err != nil {
		return SpeakResponse{}, err
	}

	httpClient := c.hardenedHTTPClient(targetURL, cfg.AllowedEndpoints)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL.String(), bytes.NewReader(payload))
	if err != nil {
		return SpeakResponse{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "audio/*")
	applyBYOHeaders(httpReq.Header, cfg.BYOHeaders)

	resp, err := httpClient.Do(httpReq)
	if err != nil {
		return SpeakResponse{}, fmt.Errorf("%w: %v", ErrUpstreamUnreachable, err)
	}
	defer resp.Body.Close()

	audioBytes, err := readBounded(resp.Body, c.cfg.MaxSpeakAudioBytes)
	if err != nil {
		return SpeakResponse{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return SpeakResponse{}, fmt.Errorf("%w: status %d", ErrUpstreamRejected, resp.StatusCode)
	}
	ct := strings.TrimSpace(resp.Header.Get("Content-Type"))
	if ct == "" {
		ct = defaultAudioMIMEForFormat(format)
	}
	return SpeakResponse{
		Audio:       audioBytes,
		ContentType: ct,
		VoiceID:     effectiveVoice,
	}, nil
}

func resolveEndpoint(raw, defaultPath string, allowed []string) (*url.URL, error) {
	u, err := ValidateEndpointURL(raw, allowed)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return nil, errors.New("empty endpoint")
	}
	clone := *u
	if clone.Path == "" || clone.Path == "/" {
		clone.Path = defaultPath
	}
	return &clone, nil
}

// hardenedHTTPClient enforces loopback/allowlist checks on resolved IPs at dial
// time (blocking DNS rebinding) and disables redirects fail-closed.
func (c *Client) hardenedHTTPClient(target *url.URL, allowed []string) *http.Client {
	dialer := &net.Dialer{Timeout: DefaultDialTimeout}
	allowNonLoopback := isAllowedHost(target, allowed)
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil || len(ips) == 0 {
				return nil, fmt.Errorf("resolve %q failed: %w", host, err)
			}
			var chosen net.IP
			for _, ipAddr := range ips {
				ip := ipAddr.IP
				if isBlockedIP(ip) {
					return nil, fmt.Errorf("resolved IP %s is blocked", ip.String())
				}
				if !ip.IsLoopback() && !allowNonLoopback {
					return nil, fmt.Errorf("resolved non-loopback IP %s is disallowed", ip.String())
				}
				if chosen == nil {
					chosen = ip
				}
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(chosen.String(), port))
		},
	}
	return &http.Client{
		Timeout:   c.cfg.RequestTimeout,
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errors.New("redirects are disabled for local voice endpoints")
		},
	}
}

func applyBYOHeaders(dst http.Header, headers map[string]string) {
	for k, v := range headers {
		// Never allow overriding Host or Content-Type via BYO headers.
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "" || lk == "host" || lk == "content-type" || lk == "content-length" {
			continue
		}
		dst.Set(k, v)
	}
}

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, ErrUpstreamTooLarge
	}
	return data, nil
}

func sanitizeFilename(name string) string {
	name = strings.ReplaceAll(name, `"`, "")
	name = strings.ReplaceAll(name, "\\", "")
	name = strings.ReplaceAll(name, "/", "")
	if name == "" {
		return "speech.wav"
	}
	return name
}

func defaultAudioMIMEForFormat(format string) string {
	switch format {
	case "wav":
		return "audio/wav"
	case "opus":
		return "audio/ogg"
	case "flac":
		return "audio/flac"
	case "aac":
		return "audio/aac"
	default:
		return "audio/mpeg"
	}
}
