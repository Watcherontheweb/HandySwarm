// Package bugreport defines the user report shared by HandySwarm and its relay.
package bugreport

import (
	"bytes"
	"errors"
	"image/png"
	"net"
	"net/mail"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	MaxRequest    = 6 << 20
	MaxScreenshot = 4 << 20
	MaxLog        = 128 << 10
	MaxText       = 8000
)

// Report is sent as JSON. Screenshot is base64-encoded PNG.
type Report struct {
	Schema           int        `json:"schema"`
	Type             string     `json:"type"`
	WhatHappened     string     `json:"what_happened"`
	TryingToDo       string     `json:"trying_to_do"`
	Email            string     `json:"email,omitempty"`
	Log              string     `json:"log,omitempty"`
	Screenshot       []byte     `json:"screenshot,omitempty"`
	AppVersion       string     `json:"app_version"`
	OS               string     `json:"os"`
	GPU              string     `json:"gpu"`
	Category         string     `json:"category,omitempty"`
	Screen           string     `json:"screen,omitempty"`
	Environment      string     `json:"environment,omitempty"`
	Machines         string     `json:"machines,omitempty"`
	Settings         string     `json:"settings,omitempty"`
	RecordedLogs     string     `json:"recorded_logs,omitempty"`
	ModelDiagnostics string     `json:"model_diagnostics,omitempty"`
	Followups        []Followup `json:"followups,omitempty"`
}

// Followup is an optional answer about the reported problem.
type Followup struct {
	Kind     string `json:"kind,omitempty"`
	Question string `json:"question"`
	Answer   string `json:"answer"`
}

func (r *Report) extraFields() []*string {
	return []*string{&r.Category, &r.Screen, &r.Environment, &r.Machines, &r.Settings, &r.RecordedLogs, &r.ModelDiagnostics}
}

func (r Report) Validate() error {
	if len(r.Category) > 40 {
		return errors.New("Unknown report category")
	}
	for _, v := range []*string{&r.Screen, &r.Environment, &r.Machines, &r.Settings, &r.RecordedLogs, &r.ModelDiagnostics} {
		if len(*v) > MaxLog || !utf8.ValidString(*v) {
			return errors.New("The report contains too much or unreadable diagnostic information")
		}
	}
	if len(r.Followups) > 12 {
		return errors.New("The report has too many follow-up answers")
	}
	for _, f := range r.Followups {
		if len(f.Kind) > 40 || len(f.Question) > 1000 || len(f.Answer) > MaxText || !utf8.ValidString(f.Kind+f.Question+f.Answer) {
			return errors.New("The report contains too much or unreadable follow-up information")
		}
	}

	if r.Schema != 1 {
		return errors.New("Unknown report format")
	}
	if r.Type != "bug" && r.Type != "suggestion" {
		return errors.New("Choose bug report or suggestion")
	}
	if strings.TrimSpace(r.WhatHappened) == "" {
		return errors.New("Tell us what happened or share your idea")
	}
	if len(r.WhatHappened) > MaxText || len(r.TryingToDo) > MaxText || len(r.Log) > MaxLog ||
		len(r.AppVersion) > 100 || len(r.OS) > 300 || len(r.GPU) > 1000 || len(r.Email) > 254 {
		return errors.New("The report is too large")
	}
	for _, s := range []string{r.WhatHappened, r.TryingToDo, r.Log, r.AppVersion, r.OS, r.GPU, r.Email} {
		if !utf8.ValidString(s) {
			return errors.New("The report contains unreadable text")
		}
	}
	if r.Email != "" {
		a, err := mail.ParseAddress(r.Email)
		if err != nil || a.Address != r.Email || a.Name != "" || strings.ContainsAny(r.Email, "\r\n") {
			return errors.New("Check the email address or leave it empty")
		}
	}
	if len(r.Screenshot) > 0 {
		if len(r.Screenshot) > MaxScreenshot {
			return errors.New("The screenshot is too large")
		}
		cfg, err := png.DecodeConfig(bytes.NewReader(r.Screenshot))
		if err != nil || cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > 8192 || cfg.Height > 8192 || cfg.Width*cfg.Height > 32<<20 {
			return errors.New("The screenshot is not a valid image")
		}
	}
	return nil
}

// Identity contains private names known to the local computer.
type Identity struct {
	Home      string
	Usernames []string
	Hostnames []string
}

type rule struct {
	re   *regexp.Regexp
	repl string
}

func rr(pattern, repl string) rule { return rule{regexp.MustCompile(pattern), repl} }

var rules = []rule{
	rr(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)`, "[private key removed]"),
	rr(`(?i)\b(https?|wss?|socks5h?|ftp)://[^\s/@]+@`, "$1://[removed]@"),
	rr(`(?i)\b(authorization|proxy-authorization|cookie|set-cookie)(["']?\s*[:=]\s*)[^\r\n]+`, "$1$2[removed]"),
	rr(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+`, "$1 [removed]"),
	rr(`(?i)(--?(?:api[-_]?key|apikey|token|access[-_]token|password|passwd|secret|pairing[-_]?code|invite[-_]?code|code)(?:=|\s+))("[^"\r\n]*"|'[^'\r\n]*'|[^\s]+)`, "$1[removed]"),
	rr(`(?i)(["']?[a-z0-9_.-]*(?:api[_-]?key|apikey|token|password|passwd|passphrase|secret|private[_-]?key|pairing[_-]?code|pair[_-]?code|invite[_-]?code|recovery[_-]?key|backup[_-]?key|credential|session[_-]?id|sessionid|access[_-]?key)[a-z0-9_.-]*["']?\s*[:=]\s*)("[^"\r\n]*"|'[^'\r\n]*'|\[[^]\r\n]*\]|[^\s,;]+)`, "$1[removed]"),
	rr(`(?i)\b((?:pairing|pair|invite|invitation|recovery|backup|setup|join)[ _-]+code|(?:recovery|backup|seed|secret)[ _-]+(?:phrase|key|words))\b(["']?\s*(?::|=|is\b)?\s*)[^\r\n]+`, "$1$2[removed]"),
	rr(`(?i)\b(invite|invitation|pairing|pair|recovery|code)(["']?\s*[:=]\s*)("[^"\r\n]*"|'[^'\r\n]*'|[^\s&,;]+)`, "$1$2[removed]"),
	rr(`/(?:invite|invites|pair|pairing|join|recover|recovery)/[A-Za-z0-9_~%.-]+`, "/[private code removed]"),
	rr(`\b(?:gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{16,}|sk-[A-Za-z0-9_-]{12,}|hf_[A-Za-z0-9]{16,}|AKIA[A-Z0-9]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|tskey-[A-Za-z0-9_-]+)`, "[secret removed]"),
	rr(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`, "[secret removed]"),
	rr(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`, "[email removed]"),
	rr(`(?i)[a-z]:[\\/]+(?:users|documents and settings)[\\/]+[^\\/\r\n"'<>|]+`, "[home]"),
	rr(`\\\\[^\\\s]+\\[^\\\s]+`, "[network path]"),
	rr(`/(?:home|Users|user)/[^/\s"'<>:,;]+`, "[home]"),
	rr(`/root(?:/|\b)`, "[home]/"),
	rr(`/(?:run/media|media|mnt)/[^/\s"'<>:,;]+`, "[drive]"),
	rr(`(?i)(["']?(?:user(?:name)?|user[_-]?name|user[_-]?id|uid|login|account|hostname|host[_-]?name|computer[_-]?name|device[_-]?name|host)["']?\s*[:=]\s*)("[^"\r\n]*"|'[^'\r\n]*'|[^\s,;]+)`, "$1[removed]"),
}

var (
	ipv4      = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	ipv6      = regexp.MustCompile(`(?i)(?:[0-9a-f]{0,4}:){2,}[0-9a-f:.]*(?:%[a-z0-9_.-]+)?`)
	longToken = regexp.MustCompile(`\b[A-Za-z0-9_+/=-]{32,}\b`)
	hostLike  = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:local|lan|internal|home|corp|ts\.net|com|net|org|io|dev|app|ai|cloud|co|uk|de|fr|ru|cn|info|xyz|me)\b`)
	mac       = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b`)
	ansi      = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]`)
)

func replaceName(s, name, repl string) string {
	name = strings.TrimSpace(name)
	if len([]rune(name)) < 2 {
		return s
	}
	re := regexp.MustCompile("(?i)" + regexp.QuoteMeta(name))
	var out strings.Builder
	last := 0
	word := func(r rune) bool {
		return r == '_' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r > 127
	}
	for _, loc := range re.FindAllStringIndex(s, -1) {
		before, after := rune(0), rune(0)
		if loc[0] > 0 {
			before, _ = utf8.DecodeLastRuneInString(s[:loc[0]])
		}
		if loc[1] < len(s) {
			after, _ = utf8.DecodeRuneInString(s[loc[1]:])
		}
		if word(before) || word(after) {
			continue
		}
		out.WriteString(s[last:loc[0]])
		out.WriteString(repl)
		last = loc[1]
	}
	out.WriteString(s[last:])
	return out.String()
}

// Scrub removes private information before preview, when sending, and at the relay.
func Scrub(s string, id Identity) string {
	s = strings.ToValidUTF8(s, "")
	s = ansi.ReplaceAllString(s, "")
	if id.Home != "" && id.Home != "/" {
		for _, h := range []string{id.Home, strings.ReplaceAll(id.Home, "\\", "/")} {
			s = regexp.MustCompile("(?i)"+regexp.QuoteMeta(h)).ReplaceAllString(s, "[home]")
		}
	}
	for _, r := range rules {
		s = r.re.ReplaceAllString(s, r.repl)
	}
	names := append([]string(nil), id.Hostnames...)
	for _, h := range id.Hostnames {
		if short, _, ok := strings.Cut(h, "."); ok {
			names = append(names, short)
		}
	}
	sort.Slice(names, func(i, j int) bool { return len(names[i]) > len(names[j]) })
	for _, h := range names {
		s = replaceName(s, h, "[hostname]")
	}
	users := append([]string(nil), id.Usernames...)
	sort.Slice(users, func(i, j int) bool { return len(users[i]) > len(users[j]) })
	for _, u := range users {
		s = replaceName(s, u, "[user]")
	}
	s = mac.ReplaceAllString(s, "[device address removed]")
	s = ipv4.ReplaceAllString(s, "[IP removed]")
	s = ipv6.ReplaceAllStringFunc(s, func(v string) string {
		trim := strings.TrimRight(v, ".")
		candidate := trim
		if i := strings.IndexByte(candidate, '%'); i >= 0 {
			candidate = candidate[:i]
		}
		if net.ParseIP(candidate) != nil || strings.Contains(candidate, "::") || strings.Count(candidate, ":") >= 4 {
			return "[IP removed]" + v[len(trim):]
		}
		return v
	})
	s = hostLike.ReplaceAllString(s, "[hostname]")
	s = longToken.ReplaceAllStringFunc(s, func(v string) string {
		var letter, digit bool
		for _, c := range v {
			if c >= '0' && c <= '9' {
				digit = true
			}
			if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
				letter = true
			}
		}
		if letter && digit {
			return "[secret removed]"
		}
		return v
	})
	return s
}

// Clean scrubs every text field. The optional email remains separate so the
// relay can store it privately for follow-up.
func Clean(r Report, id Identity) Report {
	r.WhatHappened = Scrub(r.WhatHappened, id)
	r.TryingToDo = Scrub(r.TryingToDo, id)
	r.Log = Scrub(r.Log, id)
	r.AppVersion = Scrub(r.AppVersion, id)
	r.OS = Scrub(r.OS, id)
	r.GPU = Scrub(r.GPU, id)
	for _, v := range r.extraFields() {
		*v = Scrub(*v, id)
	}
	if r.Followups != nil {
		r.Followups = append([]Followup(nil), r.Followups...)
		for i := range r.Followups {
			r.Followups[i].Question = Scrub(r.Followups[i].Question, id)
			r.Followups[i].Answer = Scrub(r.Followups[i].Answer, id)
			r.Followups[i].Kind = Scrub(r.Followups[i].Kind, id)
		}
	}
	r.Email = strings.TrimSpace(r.Email)
	return r
}

// IsAlpha reports whether the build is before version 1.0.0.
func IsAlpha(version string) bool {
	v := strings.TrimPrefix(strings.TrimSpace(version), "v")
	major, _, ok := strings.Cut(v, ".")
	if !ok {
		return true
	}
	n, err := strconv.Atoi(major)
	if err != nil {
		return true
	}
	return n < 1
}

func Tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[len(s)-n:]
	for len(s) > 0 && !utf8.RuneStart(s[0]) {
		s = s[1:]
	}
	return s
}
