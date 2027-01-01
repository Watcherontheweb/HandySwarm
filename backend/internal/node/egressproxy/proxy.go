// Package egressproxy gives model-runner processes limited, per-task access
// through the SkeinWorks egress proxy. A full network cutoff will not work,
// because models need limited lookups for what the user asked. This proxy is
// the only network path left to model-runner processes once the OS-level
// egress block (G11-17) is in place.
//
// Rules enforced here:
//   - Grants are created only by the user or an admin, scoped to one task and
//     to what the user asked for. No model, agent or tool can create, widen,
//     extend or renew a grant. No timer, agent or server approves anything.
//   - Read-only: GET only, no request bodies, no cookies, no Authorization or
//     Proxy-Authorization headers, no stored credentials, no uploads, https
//     only, redirects are not followed.
//   - Size caps per response and per task, request count cap per task.
//   - Outbound screening refuses and logs private or family data in URLs,
//     queries or headers. Inbound screening runs fetched content through
//     injectguard before a model reads it.
//   - Unlisted domains are refused and an approval request for an admin is
//     recorded; an admin approval covers that task only.
//   - Every request is logged, allowed or refused, with task id, domain,
//     method, size and decision. No secrets and no full query text with
//     private data are ever logged.
package egressproxy

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"sync"

	"skeinworks/shim/internal/node/egress"
	"skeinworks/shim/internal/node/injectguard"
)

// HeaderTask carries the task id a model-runner process is acting under.
const HeaderTask = "X-Skein-Task"

// Decision is the outcome recorded for one proxied request.
type Decision string

const (
	DecisionAllowed Decision = "allowed"
	DecisionRefused Decision = "refused"
	DecisionHalted  Decision = "halted"
	// DecisionApprovalRequested is logged when an unlisted domain is refused
	// and an approval request for an admin is recorded.
	DecisionApprovalRequested Decision = "approval_requested"
)

// Principal kinds. Only KindUser and KindAdmin may create grants or approve
// unlisted domains. KindModel, KindAgent and KindTool are refused.
const (
	KindUser  = "user"
	KindAdmin = "admin"
	KindModel = "model"
	KindAgent = "agent"
	KindTool  = "tool"
)

// Principal identifies who is acting. Signed marks an action that lifts a
// restriction; nothing is approved by a timer, an agent or the server.
type Principal struct {
	ID        string
	Kind      string
	Signed    bool
	Signature []byte
}

// AdminKeyLookup resolves an admin principal id to its Ed25519 public key.
type AdminKeyLookup func(principalID string) (ed25519.PublicKey, bool)

// Grant is the limited, per-task egress access a model-runner process gets.
// It is created only by the user or an admin for that task, scoped to what
// the user asked for. MaxBytes caps one response; MaxRequests caps the total
// number of requests for the task.
type Grant struct {
	TaskID      string
	Domains     []string
	Search      bool
	MaxBytes    int64
	MaxRequests int
}

// ApprovalRequest is recorded when a task asks for a domain that is not on
// its grant. An admin approval covers that task only.
type ApprovalRequest struct {
	TaskID  string
	Domain  string
	Count   int
	Refused bool
}

// LogEntry is the egress log record for one request. It never carries a
// secret or the full query text when the query held private data.
type LogEntry struct {
	Seq      uint64
	TaskID   string
	Domain   string
	Method   string
	Size     int64
	Decision Decision
	Reason   string
}

// Detector is an injected outbound screening detector. Scan returns finding
// kinds; an empty result means the text is clean.
type Detector interface {
	Scan(text string) []string
}

// Inbound screens fetched content before a model reads it. A detection is
// returned to the caller as halted.
type Inbound interface {
	Screen(content string) error
}

// Fetcher is the network seam. Fetch performs one request and returns the
// status and body. Redirects are never followed.
type Fetcher interface {
	Fetch(ctx context.Context, method, rawURL string) (status int, body []byte, err error)
}

// Resolver maps a host to addresses. Injected in tests; the default uses the
// system resolver.
type Resolver func(host string) ([]netip.Addr, error)

// Config wires the proxy. Every seam is injectable; the defaults are used
// when a field is nil.
type Config struct {
	// OwnPrefixes is passed to egress.Allowed by the default AddressCheck.
	OwnPrefixes []netip.Prefix
	// AddressCheck checks a destination address. The default reuses
	// egress.Allowed with OwnPrefixes.
	AddressCheck func(netip.Addr) error
	// Detectors are injected outbound detectors, run with the built-in
	// patterns.
	Detectors []Detector
	// Inbound screens fetched content. The default runs injectguard.
	Inbound Inbound
	// Fetcher performs the fetch. The default performs a real https GET
	// without following redirects.
	Fetcher Fetcher
	// Resolver resolves destination hosts.
	Resolver Resolver
	// MaxTaskBytes is the per-task total response size cap. Zero means the
	// default.
	MaxTaskBytes int64
}

const defaultMaxTaskBytes = 8 << 20

var (
	errNoGrant        = errors.New("egressproxy: the task has no grant")
	errTaskEnded      = errors.New("egressproxy: the task has ended")
	errGrantExists    = errors.New("egressproxy: a grant already exists for the task")
	errBadGrant       = errors.New("egressproxy: the grant is incomplete")
	errNotUserOrAdmin = errors.New("egressproxy: only the user or an admin may act here")
	errAdminUnsigned  = errors.New("egressproxy: an admin action must be signed")
	errDomain         = errors.New("egressproxy: the domain is not on the grant")
	errTaskSize       = errors.New("egressproxy: the task size cap is spent")
	errRequestCap     = errors.New("egressproxy: the task request cap is spent")
	errInbound        = errors.New("egressproxy: inbound content was halted")
	errLoopback       = errors.New("egressproxy: the proxy binds to loopback only")
)

// Manager holds the grants, the ended tasks, the admin approval requests,
// the per-task usage and the egress log. It is safe for concurrent use.
type Manager struct {
	mu        sync.Mutex
	adminKeys AdminKeyLookup
	grants    map[string]Grant
	ended     map[string]bool
	used      map[string]*usage
	approvals map[string]*ApprovalRequest
	log       []LogEntry
	seq       uint64
}

// SetAdminKeys installs the Ed25519 public-key lookup used to verify signed
// admin grants and domain approvals. Without it, admin actions fail closed.
func (m *Manager) SetAdminKeys(fn AdminKeyLookup) {
	m.mu.Lock()
	m.adminKeys = fn
	m.mu.Unlock()
}

// GrantPreimage returns the canonical bytes an admin signs to authorize a task
// egress grant.
func GrantPreimage(g Grant, principalID string) []byte {
	doms := make([]string, 0, len(g.Domains))
	for _, d := range g.Domains {
		doms = append(doms, strings.ToLower(strings.TrimSpace(d)))
	}
	sort.Strings(doms)
	return []byte(fmt.Sprintf(
		"skein-egress-grant-v1\x00%s\x00%s\x00%s\x00%t\x00%d\x00%d",
		g.TaskID, principalID, strings.Join(doms, ","), g.Search, g.MaxBytes, g.MaxRequests,
	))
}

// ApproveDomainPreimage returns the canonical bytes an admin signs to approve
// an unlisted domain for a single task.
func ApproveDomainPreimage(taskID, domain, principalID string) []byte {
	norm := strings.ToLower(strings.TrimSpace(domain))
	return []byte("skein-egress-approve-v1\x00" + taskID + "\x00" + norm + "\x00" + principalID)
}

func (m *Manager) verifyAdminLocked(by Principal, preimage []byte) error {
	if !by.Signed || len(by.Signature) != ed25519.SignatureSize {
		return errAdminUnsigned
	}
	if m.adminKeys == nil {
		return errAdminUnsigned
	}
	pub, ok := m.adminKeys(by.ID)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return errAdminUnsigned
	}
	if !ed25519.Verify(pub, preimage, by.Signature) {
		return errAdminUnsigned
	}
	return nil
}

type usage struct {
	bytes    int64
	requests int
}

// NewManager returns an empty Manager.
func NewManager() *Manager {
	return &Manager{
		grants:    map[string]Grant{},
		ended:     map[string]bool{},
		used:      map[string]*usage{},
		approvals: map[string]*ApprovalRequest{},
	}
}

// Grant creates a grant for a task. Only the user or an admin may create a
// grant, and an admin action must be signed. A model, agent or tool is
// refused. A grant may not be widened, extended or renewed: a second grant
// for a task that already has one is refused. A grant for an ended task is
// refused.
func (m *Manager) Grant(g Grant, by Principal) error {
	if g.TaskID == "" || len(g.Domains) == 0 || g.MaxBytes <= 0 || g.MaxRequests <= 0 {
		return errBadGrant
	}
	if by.Kind != KindUser && by.Kind != KindAdmin {
		return errNotUserOrAdmin
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if by.Kind == KindAdmin {
		if err := m.verifyAdminLocked(by, GrantPreimage(g, by.ID)); err != nil {
			return err
		}
	}
	if m.ended[g.TaskID] {
		return errTaskEnded
	}
	if _, ok := m.grants[g.TaskID]; ok {
		return errGrantExists
	}
	m.grants[g.TaskID] = Grant{
		TaskID:      g.TaskID,
		Domains:     append([]string(nil), g.Domains...),
		Search:      g.Search,
		MaxBytes:    g.MaxBytes,
		MaxRequests: g.MaxRequests,
	}
	return nil
}

// EndTask ends the task and drops its grants. A grant for an ended task is
// refused.
func (m *Manager) EndTask(taskID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ended[taskID] = true
	delete(m.grants, taskID)
	delete(m.used, taskID)
}

// RevokeGrant removes a task's grant without ending the task, so an adult
// administrator can take web lookups away and may allow them again later.
// It reports whether a grant was held. Requests for the task are refused
// from then on.
func (m *Manager) RevokeGrant(taskID string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.grants[taskID]
	delete(m.grants, taskID)
	delete(m.used, taskID)
	return ok
}

// Ended reports whether the task has ended.
func (m *Manager) Ended(taskID string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ended[taskID]
}

// GrantFor returns the grant held for a task.
func (m *Manager) GrantFor(taskID string) (Grant, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.grants[taskID]
	if !ok {
		return Grant{}, false
	}
	g.Domains = append([]string(nil), g.Domains...)
	return g, true
}

// ApproveDomain records an admin approval for an unlisted domain. Only the
// user or an admin may approve, and an admin action must be signed. The
// approval covers that task only.
func (m *Manager) ApproveDomain(taskID, domain string, by Principal) error {
	if taskID == "" || domain == "" {
		return errBadGrant
	}
	if by.Kind != KindUser && by.Kind != KindAdmin {
		return errNotUserOrAdmin
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if by.Kind == KindAdmin {
		if err := m.verifyAdminLocked(by, ApproveDomainPreimage(taskID, domain, by.ID)); err != nil {
			return err
		}
	}
	if m.ended[taskID] {
		return errTaskEnded
	}
	norm := strings.ToLower(strings.TrimSpace(domain))
	key := taskID + "|" + norm
	m.approvals[key] = &ApprovalRequest{TaskID: taskID, Domain: norm}
	return nil
}

// Approvals returns the recorded approval requests.
func (m *Manager) Approvals() []ApprovalRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]ApprovalRequest, 0, len(m.approvals))
	for _, a := range m.approvals {
		out = append(out, *a)
	}
	return out
}

// Entries returns the egress log.
func (m *Manager) Entries() []LogEntry {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]LogEntry(nil), m.log...)
}

func (m *Manager) record(e LogEntry) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seq++
	e.Seq = m.seq
	m.log = append(m.log, e)
}

// check reports whether the task may reach the domain and whether the request
// count cap still allows one more request. An unlisted domain is refused and
// an approval request for an admin is recorded.
func (m *Manager) check(taskID, domain string) (Grant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ended[taskID] {
		return Grant{}, errTaskEnded
	}
	g, ok := m.grants[taskID]
	if !ok {
		return Grant{}, errNoGrant
	}
	norm := strings.ToLower(strings.TrimSpace(domain))
	key := taskID + "|" + norm
	if !domainListed(g.Domains, norm) {
		a := m.approvals[key]
		if a == nil {
			m.approvals[key] = &ApprovalRequest{TaskID: taskID, Domain: norm, Refused: true, Count: 1}
			return g, errDomain
		}
		if a.Refused {
			a.Count++
			return g, errDomain
		}
	}
	u := m.used[taskID]
	if u == nil {
		u = &usage{}
		m.used[taskID] = u
	}
	if u.requests >= g.MaxRequests {
		return g, errRequestCap
	}
	return g, nil
}

// charge records one allowed request and its response size, and refuses when
// the per-task size cap would be spent.
func (m *Manager) charge(taskID string, maxTaskBytes, size int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u := m.used[taskID]
	if u == nil {
		u = &usage{}
		m.used[taskID] = u
	}
	if u.bytes+size > maxTaskBytes {
		return errTaskSize
	}
	u.bytes += size
	u.requests++
	return nil
}

// domainListed reports whether host is on the grant, exactly or as a
// subdomain of a listed domain.
func domainListed(domains []string, host string) bool {
	host = strings.ToLower(host)
	for _, d := range domains {
		d = strings.ToLower(strings.TrimSpace(d))
		if d == "" {
			continue
		}
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

// Proxy is the loopback-bound egress proxy handler.
type Proxy struct {
	mgr *Manager
	cfg Config
}

// NewProxy returns a Proxy. The Manager holds the grants; the Config wires
// the seams.
func NewProxy(mgr *Manager, cfg Config) (*Proxy, error) {
	if mgr == nil {
		return nil, errors.New("egressproxy: a manager is required")
	}
	if cfg.MaxTaskBytes <= 0 {
		cfg.MaxTaskBytes = defaultMaxTaskBytes
	}
	if cfg.AddressCheck == nil {
		own := cfg.OwnPrefixes
		cfg.AddressCheck = func(ip netip.Addr) error { return egress.Allowed(ip, own) }
	}
	if cfg.Inbound == nil {
		cfg.Inbound = injectScreener{}
	}
	if cfg.Fetcher == nil {
		cfg.Fetcher = newHTTPFetcher(cfg.OwnPrefixes)
	}
	if cfg.Resolver == nil {
		cfg.Resolver = defaultResolver
	}
	return &Proxy{mgr: mgr, cfg: cfg}, nil
}

// ServeHTTP handles one proxied request. Every request is logged, allowed or
// refused.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	taskID := r.Header.Get(HeaderTask)
	domain := ""
	if r.URL != nil {
		domain = r.URL.Hostname()
	}
	method := r.Method
	if method == "" {
		method = http.MethodGet
	}

	refuse := func(dec Decision, reason string) {
		p.mgr.record(LogEntry{TaskID: taskID, Domain: domain, Method: method, Decision: dec, Reason: reason})
		http.Error(w, `{"error":"refused"}`, http.StatusForbidden)
	}

	if taskID == "" {
		refuse(DecisionRefused, "missing task")
		return
	}
	g, err := p.mgr.check(taskID, domain)
	if err != nil {
		switch {
		case errors.Is(err, errDomain):
			refuse(DecisionApprovalRequested, "domain not on grant; approval requested")
		case errors.Is(err, errRequestCap):
			refuse(DecisionRefused, "task request cap spent")
		case errors.Is(err, errTaskEnded):
			refuse(DecisionRefused, "task ended")
		default:
			refuse(DecisionRefused, "no grant")
		}
		return
	}

	if method != http.MethodGet {
		refuse(DecisionRefused, "method not GET")
		return
	}
	if r.ContentLength > 0 || len(r.TransferEncoding) > 0 {
		refuse(DecisionRefused, "request body refused")
		return
	}
	for _, h := range []string{"Cookie", "Authorization", "Proxy-Authorization"} {
		if r.Header.Get(h) != "" {
			refuse(DecisionRefused, "credential header refused")
			return
		}
	}
	if r.URL == nil || r.URL.Scheme != "https" {
		refuse(DecisionRefused, "https only")
		return
	}
	if r.URL.Host == "" {
		refuse(DecisionRefused, "missing host")
		return
	}
	if !g.Search && r.URL.RawQuery != "" {
		refuse(DecisionRefused, "search not granted")
		return
	}

	// Outbound screening: URL, query and headers.
	if kind := p.scanOutbound(r); kind != "" {
		refuse(DecisionRefused, "outbound private data: "+kind)
		return
	}

	// Destination address check, reusing egress.Allowed.
	addrs, rerr := p.cfg.Resolver(r.URL.Hostname())
	if rerr != nil || len(addrs) == 0 {
		refuse(DecisionRefused, "host could not be resolved")
		return
	}
	for _, a := range addrs {
		if aerr := p.cfg.AddressCheck(a); aerr != nil {
			refuse(DecisionRefused, "destination address refused")
			return
		}
	}

	// Fetch, without following redirects, bounded by the grant's per-response size cap.
	fetchCtx := withMaxBytes(r.Context(), g.MaxBytes)
	status, body, ferr := p.cfg.Fetcher.Fetch(fetchCtx, method, r.URL.String())
	if ferr != nil {
		refuse(DecisionRefused, "fetch failed")
		return
	}
	if status >= 300 && status < 400 {
		refuse(DecisionRefused, "redirect not followed")
		return
	}
	if int64(len(body)) > g.MaxBytes {
		refuse(DecisionRefused, "response over size cap")
		return
	}

	// Inbound screening before a model reads it.
	if serr := p.cfg.Inbound.Screen(string(body)); serr != nil {
		p.mgr.record(LogEntry{TaskID: taskID, Domain: domain, Method: method, Size: int64(len(body)), Decision: DecisionHalted, Reason: "inbound detection"})
		http.Error(w, `{"error":"halted"}`, http.StatusForbidden)
		return
	}

	if cerr := p.mgr.charge(taskID, p.cfg.MaxTaskBytes, int64(len(body))); cerr != nil {
		refuse(DecisionRefused, "task size cap spent")
		return
	}

	p.mgr.record(LogEntry{TaskID: taskID, Domain: domain, Method: method, Size: int64(len(body)), Decision: DecisionAllowed})
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// scanOutbound runs the built-in patterns and the injected detectors over the
// URL, the query and the header values. It returns the first finding kind, or
// "" when clean.
func (p *Proxy) scanOutbound(r *http.Request) string {
	texts := []string{}
	if r.URL != nil {
		texts = append(texts, r.URL.String(), r.URL.RawQuery, r.URL.Path, r.URL.Host)
		if q := r.URL.Query(); len(q) > 0 {
			for k, vals := range q {
				texts = append(texts, k)
				texts = append(texts, vals...)
			}
		}
	}
	for name, vals := range r.Header {
		texts = append(texts, name)
		texts = append(texts, vals...)
	}
	for _, t := range texts {
		for _, pat := range builtinPatterns {
			if pat.re.MatchString(t) {
				return pat.name
			}
		}
		for _, d := range p.cfg.Detectors {
			if kinds := d.Scan(t); len(kinds) > 0 {
				return kinds[0]
			}
		}
	}
	return ""
}

type pattern struct {
	name string
	re   *regexp.Regexp
}

var builtinPatterns = []pattern{
	{"email", regexp.MustCompile(`[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}`)},
	{"phone", regexp.MustCompile(`\+?\d{1,4}[-.\s]\d{3}[-.\s]\d{4}`)},
	{"identifier", regexp.MustCompile(`\d{3}-\d{2}-\d{4}`)},
	{"secret", regexp.MustCompile(`(?i)(api[_-]?key|token|secret|password)\s*[:=]`)},
	{"secret", regexp.MustCompile(`sk-[A-Za-z0-9]{8,}`)},
	{"secret", regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
	{"secret", regexp.MustCompile(`-----BEGIN`)},
}

// injectScreener is the default inbound screener. It runs the fetched content
// through injectguard screening; a detection is returned as an error so the
// caller halts.
type injectScreener struct{}

func (injectScreener) Screen(content string) error {
	v := injectguard.Screen(
		content,
		injectguard.Origin{ID: "egress", Trust: injectguard.TrustUntrusted},
		injectguard.PointWeb,
		injectguard.Layers{},
	)
	if v.Detected || v.Reason != injectguard.ReasonClear {
		return errInbound
	}
	return nil
}

type maxBytesKey struct{}

func withMaxBytes(ctx context.Context, n int64) context.Context {
	return context.WithValue(ctx, maxBytesKey{}, n)
}

func maxBytesFromContext(ctx context.Context) int64 {
	if v, ok := ctx.Value(maxBytesKey{}).(int64); ok && v > 0 {
		return v
	}
	return defaultMaxTaskBytes
}

// httpFetcher is the default fetcher. It performs a real https GET through
// egress.Dialer (blocking private/loopback/reserved addresses at connect time
// to prevent DNS rebinding TOCTOU), never follows redirects, and bounds
// response body reads to maxBytes+1.
type httpFetcher struct {
	client *http.Client
}

func newHTTPFetcher(own []netip.Prefix) httpFetcher {
	d := &egress.Dialer{Own: append([]netip.Prefix(nil), own...)}
	tr := &http.Transport{
		DialContext: d.DialContext,
	}
	return httpFetcher{
		client: &http.Client{
			Transport: tr,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func readBounded(r io.Reader, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = defaultMaxTaskBytes
	}
	return io.ReadAll(io.LimitReader(r, maxBytes+1))
}

func (f httpFetcher) Fetch(ctx context.Context, method, rawURL string) (int, []byte, error) {
	client := f.client
	if client == nil {
		client = newHTTPFetcher(nil).client
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, nil)
	if err != nil {
		return 0, nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := readBounded(resp.Body, maxBytesFromContext(ctx))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, body, nil
}

func defaultResolver(host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(context.Background(), "ip", host)
}

// CheckLoopback reports whether addr binds to loopback only.
func CheckLoopback(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return errLoopback
	}
	if host == "localhost" {
		return nil
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return errLoopback
	}
	if !ip.IsLoopback() {
		return errLoopback
	}
	return nil
}

// Listen binds the proxy to a loopback address only. A non-loopback bind is
// refused.
func (p *Proxy) Listen(addr string) (net.Listener, error) {
	if err := CheckLoopback(addr); err != nil {
		return nil, err
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	return l, nil
}

// EncodeLog renders a log entry for the audit journal without secrets or
// full query text.
func EncodeLog(e LogEntry) ([]byte, error) {
	return json.Marshal(struct {
		Seq      uint64 `json:"seq"`
		TaskID   string `json:"task_id"`
		Domain   string `json:"domain"`
		Method   string `json:"method"`
		Size     int64  `json:"size"`
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
	}{e.Seq, e.TaskID, e.Domain, e.Method, e.Size, string(e.Decision), e.Reason})
}

// String renders a log entry for tests and diagnostics.
func (e LogEntry) String() string {
	return fmt.Sprintf("%d %s %s %s %d %s %s", e.Seq, e.TaskID, e.Domain, e.Method, e.Size, e.Decision, e.Reason)
}

// ErrGrantExists is returned when a task already holds a grant.
var ErrGrantExists = errGrantExists
