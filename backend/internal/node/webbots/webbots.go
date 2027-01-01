// Package webbots sends chat messages to outside bots and agents that can be
// reached at a web address (a webhook). Each saved contact is one such bot.
// A preset fills in the usual request shape for a kind of bot: the "Grok Bot"
// preset signs the body with HMAC-SHA256, and the "generic" preset lets the
// owner choose the authentication and the JSON body. More presets can be
// added to Presets later.
package webbots

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
)

// Preset ids.
const (
	PresetGrokBot = "grokbot"
	PresetGeneric = "generic"
)

// Authentication modes.
const (
	AuthHMAC   = "hmac"
	AuthBearer = "bearer"
	AuthNone   = "none"
)

const (
	DefaultSignatureHeader = "X-Hub-Signature-256"
	DefaultSignatureFormat = "sha256=<hex>"
	DefaultRatePerHour     = 30
	DefaultTimeout         = 15 * time.Second
	GrokBotReplyHint       = "Reply in the Grok Bot app"
	maxReplyBytes          = 64 << 10
	maxContacts            = 100
	maxAuditEntries        = 2000
)

// grokBotTemplate is the fixed JSON body of the Grok Bot preset.
const grokBotTemplate = `{"from":"HandySwarm","machine":{{json machine}},"user":{{json user}},"bot":{{json bot}},"message":{{json message}},"conversation_id":{{json conversation_id}},"sent_at":{{json sent_at}},"reply_hint":{{json reply_hint}}}`

// genericTemplate is the default body of the generic preset.
const genericTemplate = `{"from":"HandySwarm","bot":{{json bot}},"user":{{json user}},"message":{{json message}},"conversation_id":{{json conversation_id}},"sent_at":{{json sent_at}}}`

// Preset describes one kind of web bot.
type Preset struct {
	ID                string `json:"id"`
	Name              string `json:"name"`
	Description       string `json:"description"`
	Auth              string `json:"auth"`
	SignatureHeader   string `json:"signature_header"`
	SignatureFormat   string `json:"signature_format"`
	BodyTemplate      string `json:"body_template"`
	BodyEditable      bool   `json:"body_editable"`
	AuthEditable      bool   `json:"auth_editable"`
	RepliesInOtherApp bool   `json:"replies_in_other_app"`
}

// Presets lists the available presets, in display order.
func Presets() []Preset {
	return []Preset{
		{ID: PresetGrokBot, Name: "Grok Bot", Description: "A bot in the Grok Bot app, woken by its routine webhook. The webhook URL and the secret come from the routine panel in the Grok Bot app. The request is signed with that secret in the X-Hub-Signature-256 header (sha256=<hex>). The bot answers in the Grok Bot app.",
			Auth: AuthHMAC, SignatureHeader: DefaultSignatureHeader, SignatureFormat: DefaultSignatureFormat, BodyTemplate: grokBotTemplate, RepliesInOtherApp: true},
		{ID: PresetGeneric, Name: "Generic webhook", Description: "Any bot or agent reachable at an https web address. Choose no authentication, a bearer token or an HMAC signature, and edit the JSON body.",
			Auth: AuthNone, SignatureHeader: DefaultSignatureHeader, SignatureFormat: DefaultSignatureFormat, BodyTemplate: genericTemplate, BodyEditable: true, AuthEditable: true},
	}
}

func presetByID(id string) (Preset, bool) {
	for _, p := range Presets() {
		if p.ID == id {
			return p, true
		}
	}
	return Preset{}, false
}

// Header is one extra request header.
type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Contact is one saved web bot. Secret holds the HMAC secret or bearer token
// and is never returned to the screen or written to logs.
type Contact struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Handle          string   `json:"handle,omitempty"`
	Preset          string   `json:"preset"`
	URL             string   `json:"url"`
	Secret          string   `json:"secret,omitempty"`
	Auth            string   `json:"auth"`
	SignatureHeader string   `json:"signature_header,omitempty"`
	SignatureFormat string   `json:"signature_format,omitempty"`
	Headers         []Header `json:"headers,omitempty"`
	BodyTemplate    string   `json:"body_template,omitempty"`
	RatePerHour     int      `json:"rate_per_hour"`
}

// Public is a contact as shown on screen: no secret, only whether one is saved.
type Public struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Handle          string   `json:"handle,omitempty"`
	Preset          string   `json:"preset"`
	URL             string   `json:"url"`
	SecretSet       bool     `json:"secret_set"`
	Auth            string   `json:"auth"`
	SignatureHeader string   `json:"signature_header"`
	SignatureFormat string   `json:"signature_format"`
	Headers         []Header `json:"headers"`
	BodyTemplate    string   `json:"body_template"`
	RatePerHour     int      `json:"rate_per_hour"`
}

func (c Contact) public() Public {
	h := c.Headers
	if h == nil {
		h = []Header{}
	}
	return Public{ID: c.ID, Name: c.Name, Handle: c.Handle, Preset: c.Preset, URL: c.URL, SecretSet: c.Secret != "",
		Auth: c.Auth, SignatureHeader: c.SignatureHeader, SignatureFormat: c.SignatureFormat, Headers: h,
		BodyTemplate: c.BodyTemplate, RatePerHour: c.RatePerHour}
}

// AuditEntry records one send. It never holds secrets or message text.
type AuditEntry struct {
	Time       string `json:"time"`
	Bot        string `json:"bot"`
	BotID      string `json:"bot_id"`
	User       string `json:"user"`
	Source     string `json:"source"` // mention, test or agent
	Status     string `json:"status"` // sent, replied, failed, rate_limited
	HTTPStatus int    `json:"http_status,omitempty"`
	Attempts   int    `json:"attempts"`
	Detail     string `json:"detail,omitempty"`
}

type fileData struct {
	Contacts []Contact          `json:"contacts"`
	Sends    map[string][]int64 `json:"sends,omitempty"` // contact id -> send times (unix ms) in the last hour
	Audit    []AuditEntry       `json:"audit,omitempty"`
}

// Store keeps contacts, rate-limit counters and the audit log in one private file.
type Store struct {
	mu      sync.Mutex
	path    string
	client  *http.Client
	timeout time.Duration
	now     func() time.Time
	retry   time.Duration
}

// NewStore uses path as the private settings file (created on first save, mode 0600).
func NewStore(path string) *Store {
	return &Store{
		path: path,
		client: &http.Client{
			CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse },
		},
		timeout: DefaultTimeout,
		now:     time.Now,
		retry:   1500 * time.Millisecond,
	}
}

func (s *Store) load() fileData {
	d := fileData{Sends: map[string][]int64{}}
	if s.path == "" {
		return d
	}
	b, err := os.ReadFile(s.path)
	if err != nil {
		return d
	}
	_ = json.Unmarshal(b, &d)
	if d.Sends == nil {
		d.Sends = map[string][]int64{}
	}
	return d
}

func (s *Store) save(d fileData) error {
	if s.path == "" {
		return errors.New("no settings folder")
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	_ = os.Chmod(tmp, 0o600)
	return os.Rename(tmp, s.path)
}

// List returns the contacts without secrets.
func (s *Store) List() []Public {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.load()
	out := []Public{}
	for _, c := range d.Contacts {
		out = append(out, c.public())
	}
	return out
}

// Audit returns the newest audit entries first, at most limit.
func (s *Store) Audit(limit int) []AuditEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.load()
	out := []AuditEntry{}
	for i := len(d.Audit) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, d.Audit[i])
	}
	return out
}

var headerName = regexp.MustCompile(`^[A-Za-z0-9!#$%&'*+.^_` + "`" + `|~-]+$`)

func newID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "wb_" + hex.EncodeToString(b)
}

// Input is what the settings screen sends when adding or editing a contact.
// Secret nil means "keep the saved secret"; an empty string clears it.
type Input struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Handle          string   `json:"handle"`
	Preset          string   `json:"preset"`
	URL             string   `json:"url"`
	Secret          *string  `json:"secret"`
	Auth            string   `json:"auth"`
	SignatureHeader string   `json:"signature_header"`
	SignatureFormat string   `json:"signature_format"`
	Headers         []Header `json:"headers"`
	BodyTemplate    string   `json:"body_template"`
	RatePerHour     *int     `json:"rate_per_hour"`
}

func normKey(s string) string {
	return strings.ToLower(strings.TrimPrefix(strings.TrimSpace(s), "@"))
}

func validate(c *Contact, others []Contact) error {
	c.Name = strings.TrimSpace(c.Name)
	c.Handle = strings.TrimPrefix(strings.TrimSpace(c.Handle), "@")
	if c.Name == "" {
		return errors.New("Give the bot a name")
	}
	if len([]rune(c.Name)) > 60 || strings.ContainsAny(c.Name, "\n\r") {
		return errors.New("The name is too long")
	}
	if strings.ContainsFunc(c.Handle, unicode.IsSpace) || len(c.Handle) > 60 {
		return errors.New("The handle cannot contain spaces")
	}
	if c.Preset == "" {
		c.Preset = PresetGeneric
	}
	p, ok := presetByID(c.Preset)
	if !ok {
		return errors.New("Unknown preset")
	}
	u, err := url.Parse(strings.TrimSpace(c.URL))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return errors.New("The web address must start with https://")
	}
	c.URL = u.String()
	if c.Preset == PresetGrokBot {
		c.Auth = AuthHMAC
		c.BodyTemplate = grokBotTemplate
	} else {
		if c.Auth == "" {
			c.Auth = p.Auth
		}
		if strings.TrimSpace(c.BodyTemplate) == "" {
			c.BodyTemplate = p.BodyTemplate
		}
	}
	switch c.Auth {
	case AuthHMAC, AuthBearer, AuthNone:
	default:
		return errors.New("Authentication must be hmac, bearer or none")
	}
	if c.Auth != AuthNone && c.Secret == "" {
		return errors.New("Enter the secret or token for this bot")
	}
	if c.SignatureHeader == "" {
		c.SignatureHeader = DefaultSignatureHeader
	}
	if !headerName.MatchString(c.SignatureHeader) {
		return errors.New("The signature header name is not valid")
	}
	if c.SignatureFormat == "" {
		c.SignatureFormat = DefaultSignatureFormat
	}
	if !strings.Contains(c.SignatureFormat, "<hex>") && !strings.Contains(c.SignatureFormat, "<base64>") {
		return errors.New("The signature format must contain <hex> or <base64>")
	}
	for i := range c.Headers {
		c.Headers[i].Name = strings.TrimSpace(c.Headers[i].Name)
		if !headerName.MatchString(c.Headers[i].Name) {
			return errors.New("A custom header name is not valid")
		}
		if strings.ContainsAny(c.Headers[i].Value, "\r\n") {
			return errors.New("A custom header value is not valid")
		}
	}
	if _, err := RenderTemplate(c.BodyTemplate, map[string]string{}); err != nil {
		return err
	}
	if c.RatePerHour <= 0 {
		c.RatePerHour = DefaultRatePerHour
	}
	if c.RatePerHour > 10000 {
		return errors.New("The hourly limit is too high")
	}
	keys := map[string]bool{normKey(c.Name): true}
	if c.Handle != "" {
		keys[normKey(c.Handle)] = true
	}
	for _, o := range others {
		if o.ID == c.ID {
			continue
		}
		if keys[normKey(o.Name)] || (o.Handle != "" && keys[normKey(o.Handle)]) || normKey(o.Name) == normKey(c.Handle) && c.Handle != "" {
			return errors.New("Another web bot already uses that name or handle")
		}
	}
	return nil
}

// Put adds a contact (empty id) or updates one. It returns the saved contact without its secret.
func (s *Store) Put(in Input) (Public, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.load()
	var old *Contact
	idx := -1
	if in.ID != "" {
		for i := range d.Contacts {
			if d.Contacts[i].ID == in.ID {
				old, idx = &d.Contacts[i], i
			}
		}
		if old == nil {
			return Public{}, errors.New("Unknown web bot")
		}
	}
	c := Contact{ID: in.ID, Name: in.Name, Handle: in.Handle, Preset: in.Preset, URL: in.URL, Auth: in.Auth,
		SignatureHeader: strings.TrimSpace(in.SignatureHeader), SignatureFormat: strings.TrimSpace(in.SignatureFormat),
		Headers: in.Headers, BodyTemplate: in.BodyTemplate}
	if old != nil {
		c.Secret = old.Secret
	}
	if in.Secret != nil {
		c.Secret = strings.TrimSpace(*in.Secret)
	}
	if in.RatePerHour != nil {
		c.RatePerHour = *in.RatePerHour
	} else if old != nil {
		c.RatePerHour = old.RatePerHour
	}
	if c.ID == "" {
		if len(d.Contacts) >= maxContacts {
			return Public{}, errors.New("Too many web bots")
		}
		c.ID = newID()
	}
	if err := validate(&c, d.Contacts); err != nil {
		return Public{}, err
	}
	if idx >= 0 {
		d.Contacts[idx] = c
	} else {
		d.Contacts = append(d.Contacts, c)
	}
	if err := s.save(d); err != nil {
		return Public{}, err
	}
	return c.public(), nil
}

// Delete removes a contact.
func (s *Store) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.load()
	out := d.Contacts[:0]
	found := false
	for _, c := range d.Contacts {
		if c.ID == id {
			found = true
			continue
		}
		out = append(out, c)
	}
	if !found {
		return errors.New("Unknown web bot")
	}
	d.Contacts = out
	delete(d.Sends, id)
	return s.save(d)
}

func (s *Store) get(id string) (Contact, bool) {
	d := s.load()
	for _, c := range d.Contacts {
		if c.ID == id {
			return c, true
		}
	}
	return Contact{}, false
}

// Match finds the contact named at the start of a chat message ("@Name rest").
// Names may contain spaces; the longest matching name or handle wins.
func (s *Store) Match(content string) (Contact, string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return matchIn(s.load().Contacts, content)
}

func matchIn(cs []Contact, content string) (Contact, string, bool) {
	t := strings.TrimSpace(content)
	if !strings.HasPrefix(t, "@") {
		return Contact{}, "", false
	}
	rest := t[1:]
	lower := strings.ToLower(rest)
	best := -1
	bestLen := 0
	for i, c := range cs {
		for _, k := range []string{c.Name, c.Handle} {
			k = normKey(k)
			if k == "" || !strings.HasPrefix(lower, k) {
				continue
			}
			if len(rest) > len(k) {
				r := []rune(rest[len(k):])
				if len(r) > 0 && (unicode.IsLetter(r[0]) || unicode.IsDigit(r[0]) || r[0] == '_' || r[0] == '-') {
					continue
				}
			}
			if len(k) > bestLen {
				best, bestLen = i, len(k)
			}
		}
	}
	if best < 0 {
		return Contact{}, "", false
	}
	msg := strings.TrimSpace(rest[bestLen:])
	msg = strings.TrimSpace(strings.TrimPrefix(msg, ":"))
	msg = strings.TrimSpace(strings.TrimPrefix(msg, ","))
	return cs[best], msg, true
}

// FindByName finds a contact by name, handle or id (for the agent tool).
func (s *Store) FindByName(name string) (Contact, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := normKey(name)
	for _, c := range s.load().Contacts {
		if c.ID == name || normKey(c.Name) == k || (c.Handle != "" && normKey(c.Handle) == k) {
			return c, true
		}
	}
	return Contact{}, false
}

// Names lists contact names, for messages that list the choices.
func (s *Store) Names() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, c := range s.load().Contacts {
		out = append(out, c.Name)
	}
	sort.Strings(out)
	return out
}

var placeholder = regexp.MustCompile(`\{\{\s*(json\s+)?([a-z_]+)\s*\}\}`)

// Fields are the values a body template can use.
type Fields map[string]string

// RenderTemplate fills {{name}} and {{json name}} placeholders. {{json name}}
// writes the value as a quoted, escaped JSON string; {{name}} writes the value
// escaped for use inside a JSON string that the template already quotes.
func RenderTemplate(tpl string, f Fields) ([]byte, error) {
	var bad error
	out := placeholder.ReplaceAllStringFunc(tpl, func(m string) string {
		sub := placeholder.FindStringSubmatch(m)
		key := sub[2]
		v, ok := f[key]
		if !ok && !knownField(key) {
			bad = fmt.Errorf("Unknown placeholder {{%s}}", key)
		}
		if sub[1] != "" {
			b, _ := json.Marshal(v)
			return string(b)
		}
		b, _ := json.Marshal(v)
		return string(b[1 : len(b)-1])
	})
	if bad != nil {
		return nil, bad
	}
	if strings.Contains(out, "{{") {
		return nil, errors.New("A placeholder in the body is not written correctly")
	}
	var check any
	if err := json.Unmarshal([]byte(out), &check); err != nil {
		return nil, errors.New("The body must be valid JSON once the placeholders are filled in")
	}
	// Re-encode compactly so the bytes sent are exactly the bytes signed.
	var buf bytes.Buffer
	if err := json.Compact(&buf, []byte(out)); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func knownField(k string) bool {
	switch k {
	case "from", "machine", "user", "bot", "message", "conversation_id", "sent_at", "reply_hint":
		return true
	}
	return false
}

// Sign returns the signature header value for body.
func Sign(secret, format string, body []byte) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write(body)
	sum := m.Sum(nil)
	if format == "" {
		format = DefaultSignatureFormat
	}
	out := strings.ReplaceAll(format, "<hex>", hex.EncodeToString(sum))
	out = strings.ReplaceAll(out, "<base64>", base64.StdEncoding.EncodeToString(sum))
	return out
}

// Message is one outgoing message.
type Message struct {
	Machine        string
	User           string
	Text           string
	ConversationID string
	Source         string
}

// Outcome is the result of one send.
type Outcome struct {
	OK         bool
	Status     string // sent, replied, failed, rate_limited
	HTTPStatus int
	Attempts   int
	Reply      string // synchronous reply from the webhook, if any
	Detail     string // plain reason when not OK
	Bot        string
	Preset     string
}

func (s *Store) audit(d *fileData, e AuditEntry) {
	d.Audit = append(d.Audit, e)
	if len(d.Audit) > maxAuditEntries {
		d.Audit = d.Audit[len(d.Audit)-maxAuditEntries:]
	}
}

// Send delivers text to the contact id, applying the rate limit, timeout and one retry.
func (s *Store) Send(ctx context.Context, id string, msg Message) Outcome {
	s.mu.Lock()
	d := s.load()
	var c Contact
	found := false
	for _, x := range d.Contacts {
		if x.ID == id {
			c, found = x, true
		}
	}
	if !found {
		s.mu.Unlock()
		return Outcome{Status: "failed", Detail: "That web bot is no longer saved"}
	}
	now := s.now()
	cut := now.Add(-time.Hour).UnixMilli()
	var recent []int64
	for _, t := range d.Sends[c.ID] {
		if t > cut {
			recent = append(recent, t)
		}
	}
	if len(recent) >= c.RatePerHour {
		d.Sends[c.ID] = recent
		s.audit(&d, AuditEntry{Time: now.UTC().Format(time.RFC3339), Bot: c.Name, BotID: c.ID, User: msg.User, Source: msg.Source, Status: "rate_limited"})
		_ = s.save(d)
		s.mu.Unlock()
		return Outcome{Status: "rate_limited", Bot: c.Name, Preset: c.Preset,
			Detail: fmt.Sprintf("The hourly limit of %d sends to %s has been reached. Try again later, or raise the limit in settings.", c.RatePerHour, c.Name)}
	}
	recent = append(recent, now.UnixMilli())
	d.Sends[c.ID] = recent
	_ = s.save(d)
	s.mu.Unlock()

	hint := ""
	if c.Preset == PresetGrokBot {
		hint = GrokBotReplyHint
	}
	body, err := RenderTemplate(c.BodyTemplate, Fields{
		"from": "HandySwarm", "machine": msg.Machine, "user": msg.User, "bot": c.Name,
		"message": msg.Text, "conversation_id": msg.ConversationID,
		"sent_at": now.UTC().Format(time.RFC3339), "reply_hint": hint,
	})
	out := Outcome{Bot: c.Name, Preset: c.Preset}
	if err != nil {
		out.Status, out.Detail = "failed", err.Error()
	} else {
		s.deliver(ctx, c, body, &out)
	}

	s.mu.Lock()
	d = s.load()
	s.audit(&d, AuditEntry{Time: s.now().UTC().Format(time.RFC3339), Bot: c.Name, BotID: c.ID, User: msg.User, Source: msg.Source,
		Status: out.Status, HTTPStatus: out.HTTPStatus, Attempts: out.Attempts, Detail: out.Detail})
	_ = s.save(d)
	s.mu.Unlock()
	return out
}

func (s *Store) deliver(ctx context.Context, c Contact, body []byte, out *Outcome) {
	for attempt := 1; attempt <= 2; attempt++ {
		out.Attempts = attempt
		status, reply, retryable, detail := s.once(ctx, c, body)
		out.HTTPStatus = status
		if detail == "" {
			out.OK = true
			out.Reply = reply
			out.Status = "sent"
			if reply != "" {
				out.Status = "replied"
			}
			out.Detail = ""
			return
		}
		out.Status, out.Detail = "failed", detail
		if !retryable || attempt == 2 || ctx.Err() != nil {
			return
		}
		select {
		case <-time.After(s.retry):
		case <-ctx.Done():
			return
		}
	}
}

func (s *Store) once(ctx context.Context, c Contact, body []byte) (status int, reply string, retryable bool, detail string) {
	cctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodPost, c.URL, bytes.NewReader(body))
	if err != nil {
		return 0, "", false, "The web address is not valid"
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "HandySwarm")
	for _, h := range c.Headers {
		req.Header.Set(h.Name, h.Value)
	}
	switch c.Auth {
	case AuthHMAC:
		req.Header.Set(c.SignatureHeader, Sign(c.Secret, c.SignatureFormat, body))
	case AuthBearer:
		req.Header.Set("Authorization", "Bearer "+c.Secret)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		if errors.Is(cctx.Err(), context.DeadlineExceeded) {
			return 0, "", true, c.Name + " did not answer in time"
		}
		return 0, "", true, "Could not reach " + c.Name + " (network error)"
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxReplyBytes))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return resp.StatusCode, ExtractReply(resp.Header.Get("Content-Type"), raw), false, ""
	}
	switch resp.StatusCode {
	case 401, 403:
		return resp.StatusCode, "", false, fmt.Sprintf("%s refused the request (HTTP %d). Check the secret or token.", c.Name, resp.StatusCode)
	case 404:
		return resp.StatusCode, "", false, fmt.Sprintf("%s was not found at that web address (HTTP 404)", c.Name)
	case 429:
		return resp.StatusCode, "", false, fmt.Sprintf("%s asked to slow down (HTTP 429)", c.Name)
	}
	if resp.StatusCode >= 500 {
		return resp.StatusCode, "", true, fmt.Sprintf("%s had a server error (HTTP %d)", c.Name, resp.StatusCode)
	}
	return resp.StatusCode, "", false, fmt.Sprintf("%s answered HTTP %d", c.Name, resp.StatusCode)
}

// ExtractReply reads a synchronous reply from a webhook response: a JSON
// object with a reply, text, message, output or answer string, a bare JSON
// string, or plain text. Empty bodies and JSON without such a field give "".
func ExtractReply(contentType string, raw []byte) string {
	t := strings.TrimSpace(string(raw))
	if t == "" {
		return ""
	}
	if strings.HasPrefix(t, "{") {
		var obj map[string]any
		if json.Unmarshal([]byte(t), &obj) != nil {
			return ""
		}
		for _, k := range []string{"reply", "text", "message", "output", "answer", "response", "content"} {
			if v, ok := obj[k].(string); ok && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
		return ""
	}
	if strings.HasPrefix(t, "\"") {
		var v string
		if json.Unmarshal([]byte(t), &v) == nil {
			return strings.TrimSpace(v)
		}
		return ""
	}
	if strings.HasPrefix(t, "[") || strings.HasPrefix(t, "<") {
		return ""
	}
	if ct := strings.ToLower(contentType); ct != "" && !strings.HasPrefix(ct, "text/") && !strings.Contains(ct, "json") {
		return ""
	}
	return t
}

// UseClient replaces the HTTP client (tests use it to trust a local test server).
func (s *Store) UseClient(c *http.Client) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }
	s.client = c
}
