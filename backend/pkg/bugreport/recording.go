package bugreport

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// RecordingLimit is the longest time detailed logging can remain on.
const RecordingLimit = 15 * time.Minute

const recordingBytes = 64 << 10

type recorder struct {
	mu       sync.Mutex
	active   atomic.Bool
	owner    string
	id       string
	until    time.Time
	timer    *time.Timer
	text     string
	warnings []string
	expired  bool
	onStop   func()
}

var rec recorder

var warningPattern = regexp.MustCompile(`(?i)\b(warn|warning|err|error|errors|failed|failure|fatal|panic|exception|refused|unreachable|timed out|timeout|denied|crash|crashed|unauthorized)\b`)

func randomID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// RecordingEnabled reports whether the user turned on detailed logging.
func RecordingEnabled() bool { return rec.active.Load() }

// Debug records detailed information only while the user is recording.
func Debug(component, format string, args ...any) {
	if !rec.active.Load() {
		return
	}
	add(component, fmt.Sprintf(format, args...), false)
}

// Problem always keeps recent warnings and errors for a later bug report.
func Problem(component, format string, args ...any) {
	add(component, fmt.Sprintf(format, args...), true)
}

// Observe keeps warnings and errors, and keeps everything while recording.
func Observe(component, text string) {
	w := warningPattern.MatchString(text)
	if w || rec.active.Load() {
		add(component, text, w)
	}
}

func add(component, text string, warning bool) {
	text = strings.TrimSpace(strings.ToValidUTF8(text, ""))
	if text == "" {
		return
	}
	if len(text) > 12000 {
		text = strings.ToValidUTF8(text[:12000], "")
	}
	now := time.Now().UTC().Format(time.RFC3339)
	var lines []string
	for _, l := range strings.Split(text, "\n") {
		if strings.TrimSpace(l) != "" {
			lines = append(lines, now+" ["+component+"] "+strings.TrimRight(l, "\r"))
		}
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	expireLocked()
	if warning {
		rec.warnings = append(rec.warnings, lines...)
		if len(rec.warnings) > 200 {
			rec.warnings = append([]string(nil), rec.warnings[len(rec.warnings)-200:]...)
		}
	}
	if rec.active.Load() {
		rec.text = Tail(rec.text+strings.Join(lines, "\n")+"\n", recordingBytes)
	}
}

// EngineWriter captures engine output by complete lines, including output from
// engines that were already running when the user started recording.
type EngineWriter struct {
	mu      sync.Mutex
	pending string
}

func (w *EngineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.pending += string(p)
	for {
		line, rest, ok := strings.Cut(w.pending, "\n")
		if !ok {
			break
		}
		w.pending = rest
		Observe("engine", line)
	}
	if len(w.pending) > 8000 {
		Observe("engine", w.pending)
		w.pending = ""
	}
	return len(p), nil
}

type standardLogWriter struct{ original io.Writer }

func (w standardLogWriter) Write(p []byte) (int, error) {
	if rec.active.Load() {
		Debug("app", "%s", strings.TrimSpace(string(p)))
	}
	return w.original.Write(p)
}

var hookOnce sync.Once

func hookStandardLog() {
	// Install outside rec.mu to avoid reversing the standard logger's locks.
	hookOnce.Do(func() { log.SetOutput(standardLogWriter{original: log.Writer()}) })
}

// DefaultServerLog writes server messages to the normal output. The server
// has already recorded them, so they are not added to the recording again.
func DefaultServerLog(format string, args ...any) {
	w, ok := log.Writer().(standardLogWriter)
	if !ok {
		log.Printf(format, args...)
		return
	}
	var b bytesBuffer
	log.New(&b, log.Prefix(), log.Flags()).Printf(format, args...)
	_, _ = w.original.Write(b)
}

type bytesBuffer []byte

func (b *bytesBuffer) Write(p []byte) (int, error) {
	*b = append(*b, p...)
	return len(p), nil
}

// Recording is the state returned to the user who started the recording.
type Recording struct {
	ID        string `json:"id,omitempty"`
	Active    bool   `json:"active"`
	Expired   bool   `json:"expired,omitempty"`
	Remaining int    `json:"remaining_seconds,omitempty"`
	Log       string `json:"log,omitempty"`
}

// StartRecording turns on detailed logging in memory only.
func StartRecording(owner string, limit time.Duration, onStart func() func()) (Recording, error) {
	hookStandardLog()
	rec.mu.Lock()
	defer rec.mu.Unlock()
	expireLocked()
	if rec.active.Load() && rec.owner != owner {
		return Recording{}, errors.New("Another user is already recording logs. Try again when they finish.")
	}
	stopLocked()
	rec.owner = owner
	rec.id = randomID()
	rec.text = time.Now().UTC().Format(time.RFC3339) + " [app] Detailed logging started\n"
	rec.expired = false
	rec.until = time.Now().Add(limit)
	if onStart != nil {
		rec.onStop = onStart()
	}
	rec.active.Store(true)
	id := rec.id
	rec.timer = time.AfterFunc(limit, func() {
		rec.mu.Lock()
		defer rec.mu.Unlock()
		if rec.id == id && rec.active.Load() {
			expireNowLocked()
		}
	})
	return snapshotLocked(), nil
}

func expireNowLocked() {
	rec.text = Tail(rec.text+time.Now().UTC().Format(time.RFC3339)+" [app] Detailed logging stopped automatically after the time limit\n", recordingBytes)
	rec.expired = true
	stopLocked()
}

func expireLocked() {
	if rec.active.Load() && !time.Now().Before(rec.until) {
		expireNowLocked()
	}
}

func stopLocked() {
	if rec.timer != nil {
		rec.timer.Stop()
		rec.timer = nil
	}
	if rec.active.Load() {
		rec.active.Store(false)
		if rec.onStop != nil {
			rec.onStop()
			rec.onStop = nil
		}
	}
}

func snapshotLocked() Recording {
	r := Recording{ID: rec.id, Active: rec.active.Load(), Expired: rec.expired, Log: rec.text}
	if r.Active {
		r.Remaining = int(time.Until(rec.until).Seconds())
		if r.Remaining < 1 {
			r.Remaining = 1
		}
	}
	return r
}

// GetRecording returns this owner's recording, optionally stopping or discarding it.
func GetRecording(owner, action string) Recording {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	expireLocked()
	if rec.owner != owner || rec.id == "" {
		return Recording{}
	}
	switch action {
	case "stop":
		if rec.active.Load() {
			rec.text = Tail(rec.text+time.Now().UTC().Format(time.RFC3339)+" [app] Detailed logging stopped\n", recordingBytes)
		}
		stopLocked()
	case "discard":
		stopLocked()
		rec.owner, rec.id, rec.text = "", "", ""
		rec.expired = false
		return Recording{}
	}
	return snapshotLocked()
}

// RecentWarnings returns up to the last 200 warning and error lines.
func RecentWarnings() string {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	return strings.Join(rec.warnings, "\n")
}

// ExtractWarnings finds warning and error lines in existing logs.
func ExtractWarnings(component, text string) []string {
	var out []string
	inCrash := false
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimRight(l, "\r")
		if strings.TrimSpace(l) == "" {
			inCrash = false
			continue
		}
		if strings.HasPrefix(l, "panic:") || strings.HasPrefix(l, "fatal error:") || strings.HasPrefix(l, "goroutine ") {
			inCrash = true
		}
		if inCrash || warningPattern.MatchString(l) {
			out = append(out, "["+component+"] "+l)
		}
	}
	if len(out) > 200 {
		out = out[len(out)-200:]
	}
	return out
}
