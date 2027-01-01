// TinyASR speech-to-text engine (Telegram's on-device tinyasr, Apache-2.0),
// run in-process through the official WebAssembly build with the pure-Go wazero
// runtime, so the same code works on Linux and Windows without CGO or a
// separate program. Model weights are never bundled: they are downloaded on
// request into <voice dir>/tinyasr and checked against pinned SHA-256 sums.
package voice

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
)

//go:embed tinyasrassets/tinyasr.wasm
var tinyasrWasm []byte

// Engine names for Config.STTEngine.
const (
	STTEngineWhisper = "whisper"
	STTEngineTinyASR = "tinyasr"
)

// TinyASRModelName is reported in transcription results.
const TinyASRModelName = "tinyasr-en-ru-uk"

// TinyASR upstream source (commit c2e03f2, 2026-12-29): github.com/dkaraush/tinyasr, models huggingface.co/TelegramMessenger/TinyASR.
const tinyasrModelBaseURL = "https://huggingface.co/TelegramMessenger/TinyASR/resolve/main/models/"

type tinyasrAsset struct {
	Name   string // stored (uncompressed) file name
	SHA256 string // SHA-256 of the uncompressed file
}

var tinyasrAssets = []tinyasrAsset{
	{Name: "en-ru-uk.tzf", SHA256: "78ab8bfdf294829dcc804ec9403283bb9ce4e69483ea59812c49ea5934b7ee69"},
	{Name: "silero_vad.onnx", SHA256: "f6f4407b41e05e277e7f5cfd9b9ae957b1dfe763c6076a934734c0b448e09b31"},
}

// TinyASRLanguages are the languages of the shipped English/Russian/Ukrainian pack.
var TinyASRLanguages = []string{"en", "ru", "uk"}

var (
	ErrTinyASRNotInstalled = errors.New("voice: tinyasr_not_installed")
	ErrTinyASRFailed       = errors.New("voice: tinyasr failed")
	ErrTinyASRLanguage     = errors.New("voice: language not supported by the installed TinyASR model")
	ErrTinyASRDownload     = errors.New("voice: TinyASR model download failed")
)

// TinyASRStatus describes the engine for the Voice settings page.
type TinyASRStatus struct {
	Engine        string   `json:"engine"`
	Installed     bool     `json:"installed"`
	Downloading   bool     `json:"downloading"`
	Languages     []string `json:"languages"`
	ModelBytes    int64    `json:"model_bytes"`
	DownloadBytes int64    `json:"download_bytes"`
	License       string   `json:"license"`
	Source        string   `json:"source"`
	LastError     string   `json:"last_error,omitempty"`
	Dir           string   `json:"dir,omitempty"`
}

// TinyASR runs the embedded tinyasr runtime over model files in dir.
type TinyASR struct {
	dir string

	mu          sync.Mutex // serializes recognition and model loading
	runtime     wazero.Runtime
	mod         api.Module
	models      uint32
	loadedStamp string

	dlMu        sync.Mutex
	downloading bool
	lastErr     string
	baseURL     string
	client      *http.Client
}

// NewTinyASR returns an engine storing its model files under dir.
func NewTinyASR(dir string) *TinyASR {
	return &TinyASR{dir: dir, baseURL: tinyasrModelBaseURL, client: &http.Client{Timeout: 10 * time.Minute}}
}

// Dir returns the model directory.
func (t *TinyASR) Dir() string { return t.dir }

func (t *TinyASR) path(name string) string { return filepath.Join(t.dir, name) }

func fileSHA256(p string) (string, int64, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// Installed reports whether every model file is present and matches its checksum.
func (t *TinyASR) Installed() bool {
	if t == nil || t.dir == "" {
		return false
	}
	for _, a := range tinyasrAssets {
		sum, _, err := fileSHA256(t.path(a.Name))
		if err != nil || sum != a.SHA256 {
			return false
		}
	}
	return true
}

// Status returns the current engine status.
func (t *TinyASR) Status() TinyASRStatus {
	t.dlMu.Lock()
	dl, last := t.downloading, t.lastErr
	t.dlMu.Unlock()
	var size int64
	for _, a := range tinyasrAssets {
		if st, err := os.Stat(t.path(a.Name)); err == nil {
			size += st.Size()
		}
	}
	return TinyASRStatus{
		Engine:        STTEngineTinyASR,
		Installed:     t.Installed(),
		Downloading:   dl,
		Languages:     append([]string(nil), TinyASRLanguages...),
		ModelBytes:    size,
		DownloadBytes: 35337796,
		License:       "Apache-2.0",
		Source:        "https://github.com/dkaraush/tinyasr",
		LastError:     last,
		Dir:           t.dir,
	}
}

// Install downloads and verifies the model files. It is safe to call repeatedly.
func (t *TinyASR) Install(ctx context.Context) error {
	if t.dir == "" {
		return fmt.Errorf("%w: no model directory", ErrTinyASRDownload)
	}
	t.dlMu.Lock()
	if t.downloading {
		t.dlMu.Unlock()
		return errors.New("voice: TinyASR model download already running")
	}
	t.downloading = true
	t.lastErr = ""
	t.dlMu.Unlock()
	err := t.install(ctx)
	t.dlMu.Lock()
	t.downloading = false
	if err != nil {
		t.lastErr = err.Error()
	}
	t.dlMu.Unlock()
	return err
}

func (t *TinyASR) install(ctx context.Context) error {
	if err := os.MkdirAll(t.dir, 0o700); err != nil {
		return fmt.Errorf("%w: %v", ErrTinyASRDownload, err)
	}
	for _, a := range tinyasrAssets {
		if sum, _, err := fileSHA256(t.path(a.Name)); err == nil && sum == a.SHA256 {
			continue
		}
		if err := t.fetch(ctx, a); err != nil {
			return err
		}
	}
	return nil
}

func (t *TinyASR) fetch(ctx context.Context, a tinyasrAsset) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.baseURL+a.Name+".gz", nil)
	if err != nil {
		return err
	}
	resp, err := t.client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrTinyASRDownload, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: %s returned status %d", ErrTinyASRDownload, a.Name, resp.StatusCode)
	}
	zr, err := gzip.NewReader(io.LimitReader(resp.Body, 256<<20))
	if err != nil {
		return fmt.Errorf("%w: %v", ErrTinyASRDownload, err)
	}
	tmp, err := os.CreateTemp(t.dir, a.Name+".*.part")
	if err != nil {
		return fmt.Errorf("%w: %v", ErrTinyASRDownload, err)
	}
	tmpName := tmp.Name()
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(tmp, h), io.LimitReader(zr, 256<<20))
	_ = tmp.Close()
	if err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("%w: %v", ErrTinyASRDownload, err)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != a.SHA256 {
		_ = os.Remove(tmpName)
		return fmt.Errorf("%w: checksum mismatch for %s", ErrTinyASRDownload, a.Name)
	}
	if err := os.Rename(tmpName, t.path(a.Name)); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("%w: %v", ErrTinyASRDownload, err)
	}
	return nil
}

// ---- wasm helpers ----

type wasmx struct {
	ctx context.Context
	m   api.Module
}

func (e wasmx) call(name string, args ...uint64) uint64 {
	r, err := e.m.ExportedFunction(name).Call(e.ctx, args...)
	if err != nil {
		panic(fmt.Sprintf("%s: %v", name, err))
	}
	if len(r) == 0 {
		return 0
	}
	return r[0]
}

func (e wasmx) cstr(p uint32) string {
	if p == 0 {
		return ""
	}
	mem := e.m.Memory()
	end := p
	for {
		b, ok := mem.ReadByte(end)
		if !ok || b == 0 {
			break
		}
		end++
	}
	b, _ := mem.Read(p, end-p)
	return string(append([]byte(nil), b...))
}

func (e wasmx) put(b []byte) uint32 {
	p := uint32(e.call("tinyasr_alloc", uint64(len(b))))
	if !e.m.Memory().Write(p, b) {
		panic("tinyasr: write out of bounds")
	}
	return p
}

func (t *TinyASR) ensureLoaded(ctx context.Context) (wasmx, error) {
	if !t.Installed() {
		return wasmx{}, ErrTinyASRNotInstalled
	}
	stamp := ""
	for _, a := range tinyasrAssets {
		st, err := os.Stat(t.path(a.Name))
		if err != nil {
			return wasmx{}, ErrTinyASRNotInstalled
		}
		stamp += fmt.Sprintf("%d:%d;", st.Size(), st.ModTime().UnixNano())
	}
	if t.mod != nil && t.models != 0 && stamp == t.loadedStamp {
		return wasmx{ctx, t.mod}, nil
	}
	if t.runtime == nil {
		rt := wazero.NewRuntime(ctx)
		start := time.Now()
		_, err := rt.NewHostModuleBuilder("env").NewFunctionBuilder().
			WithFunc(func() float64 { return time.Since(start).Seconds() }).Export("now").Instantiate(ctx)
		if err != nil {
			_ = rt.Close(ctx)
			return wasmx{}, fmt.Errorf("%w: %v", ErrTinyASRFailed, err)
		}
		mod, err := rt.Instantiate(ctx, tinyasrWasm)
		if err != nil {
			_ = rt.Close(ctx)
			return wasmx{}, fmt.Errorf("%w: %v", ErrTinyASRFailed, err)
		}
		t.runtime, t.mod = rt, mod
	}
	e := wasmx{ctx, t.mod}
	asr, err := os.ReadFile(t.path("en-ru-uk.tzf"))
	if err != nil {
		return wasmx{}, ErrTinyASRNotInstalled
	}
	vad, err := os.ReadFile(t.path("silero_vad.onnx"))
	if err != nil {
		return wasmx{}, ErrTinyASRNotInstalled
	}
	ap := e.put(asr)
	vp := e.put(vad)
	ep := uint32(e.call("tinyasr_alloc", 512))
	e.m.Memory().WriteByte(ep, 0)
	m := uint32(e.call("tinyasr_load", uint64(ap), uint64(len(asr)), uint64(vp), uint64(len(vad)), uint64(ep), 512))
	e.call("tinyasr_dealloc", uint64(ap), uint64(len(asr)))
	e.call("tinyasr_dealloc", uint64(vp), uint64(len(vad)))
	if m == 0 {
		msg := e.cstr(ep)
		return wasmx{}, fmt.Errorf("%w: model load: %s", ErrTinyASRFailed, msg)
	}
	if t.models != 0 {
		e.call("tinyasr_free", uint64(t.models))
	}
	t.models = m
	t.loadedStamp = stamp
	return e, nil
}

// TranscribePCM recognizes 16 kHz mono float samples in [-1, 1].
func (t *TinyASR) TranscribePCM(ctx context.Context, pcm []float32, lang string) (text string, usedLang string, err error) {
	lang = strings.ToLower(strings.TrimSpace(lang))
	if lang == "" || lang == "auto" {
		lang = "en"
	}
	if i := strings.IndexAny(lang, "-_"); i > 0 {
		lang = lang[:i]
	}
	ok := false
	for _, l := range TinyASRLanguages {
		if l == lang {
			ok = true
		}
	}
	if !ok {
		return "", "", fmt.Errorf("%w: %q", ErrTinyASRLanguage, lang)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%w: %v", ErrTinyASRFailed, r)
		}
	}()
	e, err := t.ensureLoaded(ctx)
	if err != nil {
		return "", "", err
	}
	lp := e.put(append([]byte(lang), 0))
	ep := uint32(e.call("tinyasr_alloc", 512))
	e.m.Memory().WriteByte(ep, 0)
	f := uint32(e.call("tinyasr_file_new", uint64(t.models), uint64(lp), 0, uint64(ep), 512))
	e.call("tinyasr_dealloc", uint64(lp), uint64(len(lang)+1))
	if f == 0 {
		return "", "", fmt.Errorf("%w: %s", ErrTinyASRFailed, e.cstr(ep))
	}
	defer e.call("tinyasr_file_free", uint64(f))
	var words []string
	drain := func() {
		for {
			r := uint32(e.call("tinyasr_file_next", uint64(f)))
			if r == 0 {
				return
			}
			var ws []struct {
				Text string `json:"text"`
			}
			if json.Unmarshal([]byte(e.cstr(r)), &ws) == nil {
				for _, w := range ws {
					words = append(words, w.Text)
				}
			}
		}
	}
	const chunk = 80000
	for off := 0; off < len(pcm); off += chunk {
		if err := ctx.Err(); err != nil {
			return "", "", err
		}
		end := off + chunk
		if end > len(pcm) {
			end = len(pcm)
		}
		part := pcm[off:end]
		buf := make([]byte, len(part)*4)
		for i, s := range part {
			binary.LittleEndian.PutUint32(buf[i*4:], math.Float32bits(s))
		}
		p := e.put(buf)
		e.call("tinyasr_file_push", uint64(f), uint64(p), uint64(len(part)))
		e.call("tinyasr_dealloc", uint64(p), uint64(len(buf)))
		drain()
	}
	e.call("tinyasr_file_finish", uint64(f))
	drain()
	usedLang = e.cstr(uint32(e.call("tinyasr_file_lang", uint64(f))))
	text = strings.Join(strings.Fields(strings.Join(words, " ")), " ")
	return text, usedLang, nil
}

// DecodeWAVTo16kMono parses a RIFF/WAVE file (PCM 8/16/24/32-bit or IEEE float
// 32-bit), mixes channels down to mono and resamples to 16 kHz.
func DecodeWAVTo16kMono(b []byte) ([]float32, error) {
	if len(b) < 12 || string(b[0:4]) != "RIFF" || string(b[8:12]) != "WAVE" {
		return nil, fmt.Errorf("%w: TinyASR needs WAV audio (the app converts microphone recordings to WAV)", ErrUnsupportedAudio)
	}
	var format, ch, bits int
	var rate int
	var data []byte
	haveFmt := false
	off := 12
	for off+8 <= len(b) {
		id := string(b[off : off+4])
		sz := int(binary.LittleEndian.Uint32(b[off+4:]))
		body := off + 8
		if sz < 0 || body+sz > len(b) {
			sz = len(b) - body
		}
		switch id {
		case "fmt ":
			if sz >= 16 {
				format = int(binary.LittleEndian.Uint16(b[body:]))
				ch = int(binary.LittleEndian.Uint16(b[body+2:]))
				rate = int(binary.LittleEndian.Uint32(b[body+4:]))
				bits = int(binary.LittleEndian.Uint16(b[body+14:]))
				if format == 0xFFFE && sz >= 26 { // WAVE_FORMAT_EXTENSIBLE: sub-format GUID starts with the format code
					format = int(binary.LittleEndian.Uint16(b[body+24:]))
				}
				haveFmt = true
			}
		case "data":
			data = b[body : body+sz]
		}
		off = body + sz + sz&1
	}
	if !haveFmt || data == nil || ch <= 0 || rate <= 0 {
		return nil, fmt.Errorf("%w: invalid WAV", ErrUnsupportedAudio)
	}
	bytesPer := bits / 8
	if bytesPer <= 0 {
		return nil, fmt.Errorf("%w: invalid WAV bit depth", ErrUnsupportedAudio)
	}
	frame := bytesPer * ch
	n := len(data) / frame
	pcm := make([]float32, n)
	for i := 0; i < n; i++ {
		var sum float64
		for c := 0; c < ch; c++ {
			s := data[(i*ch+c)*bytesPer:]
			var v float64
			switch {
			case format == 1 && bits == 16:
				v = float64(int16(binary.LittleEndian.Uint16(s))) / 32768
			case format == 1 && bits == 8:
				v = (float64(s[0]) - 128) / 128
			case format == 1 && bits == 24:
				x := int32(s[0]) | int32(s[1])<<8 | int32(s[2])<<16
				if x&0x800000 != 0 {
					x |= ^0xFFFFFF
				}
				v = float64(x) / 8388608
			case format == 1 && bits == 32:
				v = float64(int32(binary.LittleEndian.Uint32(s))) / 2147483648
			case format == 3 && bits == 32:
				v = float64(math.Float32frombits(binary.LittleEndian.Uint32(s)))
			default:
				return nil, fmt.Errorf("%w: WAV format %d/%d-bit", ErrUnsupportedAudio, format, bits)
			}
			sum += v
		}
		pcm[i] = float32(sum / float64(ch))
	}
	if rate == 16000 || n == 0 {
		return pcm, nil
	}
	ratio := float64(rate) / 16000
	m := int(float64(n) / ratio)
	out := make([]float32, m)
	for i := 0; i < m; i++ {
		x := float64(i) * ratio
		j := int(x)
		f := float32(x - float64(j))
		k := j + 1
		if k >= n {
			k = n - 1
		}
		if j >= n {
			j = n - 1
		}
		out[i] = pcm[j]*(1-f) + pcm[k]*f
	}
	return out, nil
}

// TranscribeAudio decodes WAV audio and recognizes it with TinyASR.
func (t *TinyASR) TranscribeAudio(ctx context.Context, audio []byte, lang string) (TranscribeResponse, error) {
	start := time.Now()
	if len(audio) == 0 {
		return TranscribeResponse{}, ErrAudioEmpty
	}
	pcm, err := DecodeWAVTo16kMono(audio)
	if err != nil {
		return TranscribeResponse{}, err
	}
	text, used, err := t.TranscribePCM(ctx, pcm, lang)
	if err != nil {
		return TranscribeResponse{}, err
	}
	return TranscribeResponse{Text: text, Language: used, Model: TinyASRModelName, DurationMs: time.Since(start).Milliseconds()}, nil
}
