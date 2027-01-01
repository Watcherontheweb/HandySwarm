// Package convsync moves encrypted conversation logs between nodes only where
// they are entitled: the nodes of the conversation's participants and, in
// household mode, the trusted nodes of the guardians of minor participants.
//
// Sync is pull-based. A node asks a peer for what it is missing, verifies each
// record against the chain it already holds and stores it only after that
// check, parents first. The server side refuses every request from a node that
// is not entitled, and answers a conversation it does not know exactly as it
// answers a conversation it refuses, so a peer cannot learn which conversations
// exist. Rate limits are applied at the connection only, before any
// conversation is looked at.
//
// A node that stops being entitled stops receiving. Copies already on a node
// are not deleted by this package: the storage is append-only and the content
// stays encrypted under a key the node can no longer reach.
package convsync

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"

	"skeinworks/shim/internal/node/canon"
	"skeinworks/shim/internal/node/fold"
)

// Prefix is the path prefix of the conversation sync API, mounted over nodelink.
const Prefix = "/sync/v1/conv/"

// HeaderNode carries the peer node id that the nodelink transport resolved for
// a request. It is set by the transport after peer identification, never by a
// caller of its own accord.
const HeaderNode = "x-skein-node"

// DefaultMaxBody bounds a response body the client is willing to read.
const DefaultMaxBody = 1 << 20

// DefaultMaxBatch bounds how many records one pull takes from one peer.
const DefaultMaxBatch = 64

// Refusal is the one answer this package gives for every refusal: an unknown
// conversation, a conversation the caller is not entitled to, an unidentified
// caller and a spent rate limit all produce it. Nothing in it says whether the
// conversation exists.
const Refusal = `{"error":"refused"}`

// Errors returned by this package. None of them carries a conversation id, a
// node id, a key or any content.
var (
	ErrRefused             = errors.New("convsync: request refused")
	ErrNotEntitled         = errors.New("convsync: node is not entitled to this conversation")
	ErrUnknownConversation = errors.New("convsync: conversation is not known")
	ErrBadRecord           = errors.New("convsync: record failed verification")
	ErrParentMissing       = errors.New("convsync: parent is not stored")
	ErrBudget              = errors.New("convsync: fetch budget spent")
	ErrNoState             = errors.New("convsync: no folded state")
	ErrBadConfig           = errors.New("convsync: incomplete configuration")
)

// Conversation is the membership record of one conversation.
type Conversation struct {
	ID           string
	Participants []string
}

// Directory answers who is in a conversation. It is read-only.
type Directory interface {
	Conversation(id string) (Conversation, bool)
	Conversations() []string
}

// MemoryDirectory is an in-process Directory.
type MemoryDirectory struct {
	mu   sync.Mutex
	conv map[string]Conversation
}

// NewMemoryDirectory returns an empty directory.
func NewMemoryDirectory() *MemoryDirectory { return &MemoryDirectory{conv: map[string]Conversation{}} }

// Set stores the membership record of a conversation.
func (d *MemoryDirectory) Set(c Conversation) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.conv[c.ID] = Conversation{ID: c.ID, Participants: append([]string(nil), c.Participants...)}
}

// Conversation returns the membership record of one conversation.
func (d *MemoryDirectory) Conversation(id string) (Conversation, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	c, ok := d.conv[id]
	if !ok {
		return Conversation{}, false
	}
	return Conversation{ID: c.ID, Participants: append([]string(nil), c.Participants...)}, true
}

// Conversations lists the known conversation ids, sorted.
func (d *MemoryDirectory) Conversations() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]string, 0, len(d.conv))
	for id := range d.conv {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// Record is one encrypted conversation record on the wire. Body is ciphertext
// only: this package never sees, logs or stores a plaintext body.
type Record struct {
	Seq  int64  `json:"seq"`
	Prev string `json:"prev"`
	Node string `json:"node"`
	Body []byte `json:"body"`
	Sig  []byte `json:"sig"`
}

// signedRecord is the part of a record a signature covers.
type signedRecord struct {
	Seq  int64  `json:"seq"`
	Prev string `json:"prev"`
	Node string `json:"node"`
	Body []byte `json:"body"`
}

// SigningBytes returns the canonical bytes a signature covers.
func (r Record) SigningBytes() ([]byte, error) {
	raw, err := canon.Marshal(signedRecord{Seq: r.Seq, Prev: r.Prev, Node: r.Node, Body: r.Body})
	if err != nil {
		return nil, fmt.Errorf("convsync: marshal record: %w", err)
	}
	return raw, nil
}

// Hash returns the lower case hex hash of a record.
func (r Record) Hash() (string, error) {
	raw, err := r.SigningBytes()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// SignRecord signs r with priv and records the signature on it.
func SignRecord(r *Record, priv ed25519.PrivateKey) error {
	if r == nil {
		return errors.New("convsync: nil record")
	}
	raw, err := r.SigningBytes()
	if err != nil {
		return err
	}
	r.Sig = ed25519.Sign(priv, raw)
	return nil
}

// KeySource resolves the node key a record claims to be signed by.
type KeySource interface {
	NodeKey(node string) (ed25519.PublicKey, bool)
}

// FoldKeys resolves node keys from the folded state's node key registry.
type FoldKeys struct{}

// NodeKey returns the registered key of a node.
func (FoldKeys) NodeKey(node string) (ed25519.PublicKey, bool) { return fold.LookupNodeKey(node) }

// Verifier checks one record against the hash the receiver already holds as
// its parent. prev is empty for the first record of a chain.
type Verifier interface {
	Verify(rec Record, prev string) error
}

// ChainVerifier checks the chain link, the sequence order and the signature of
// a record by the node key of the node that wrote it.
type ChainVerifier struct {
	Keys KeySource
}

// Verify checks one record.
func (v ChainVerifier) Verify(rec Record, prev string) error {
	if rec.Seq <= 0 {
		return fmt.Errorf("%w: sequence must be positive", ErrBadRecord)
	}
	if rec.Prev != prev {
		return fmt.Errorf("%w: parent does not match the stored head", ErrParentMissing)
	}
	if len(rec.Body) == 0 {
		return fmt.Errorf("%w: record carries no content", ErrBadRecord)
	}
	if len(rec.Sig) == 0 {
		return fmt.Errorf("%w: record is not signed", ErrBadRecord)
	}
	if v.Keys == nil {
		return fmt.Errorf("%w: no key source", ErrBadRecord)
	}
	pub, ok := v.Keys.NodeKey(rec.Node)
	if !ok {
		return fmt.Errorf("%w: unknown writer node", ErrBadRecord)
	}
	raw, err := rec.SigningBytes()
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, raw, rec.Sig) {
		return fmt.Errorf("%w: bad signature", ErrBadRecord)
	}
	return nil
}

// RateLimiter is a per-connection budget. It is consulted before a
// conversation is looked at, so it never leaks which conversations exist.
type RateLimiter interface {
	Allow(peer string) bool
}

// Budget is a fixed request budget per peer. It reads no clock. A limit of zero
// or less spends nothing and refuses every request.
type Budget struct {
	mu     sync.Mutex
	limit  int
	used   map[string]int
	shared bool
}

// NewBudget returns a budget of limit requests per peer. When shared is true
// every peer draws from one budget instead of its own.
func NewBudget(limit int, shared bool) *Budget {
	return &Budget{limit: limit, used: map[string]int{}, shared: shared}
}

// Allow spends one request of the peer's budget. It refuses when the budget is
// spent, including a budget of zero.
func (b *Budget) Allow(peer string) bool {
	if b == nil {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.used == nil {
		b.used = map[string]int{}
	}
	key := peer
	if b.shared {
		key = ""
	}
	if b.used[key] >= b.limit {
		return false
	}
	b.used[key]++
	return true
}

// Store is the local conversation storage a puller writes to.
type Store interface {
	Heads(conversation string) (head string, count int64, err error)
	Since(conversation string, after int64) ([]Record, error)
	Append(conversation string, recs []Record) error
}

// MemoryStore is an in-process append-only Store.
type MemoryStore struct {
	mu   sync.Mutex
	conv map[string][]Record
}

// NewMemoryStore returns an empty store.
func NewMemoryStore() *MemoryStore { return &MemoryStore{conv: map[string][]Record{}} }

// Heads returns the current head hash and the number of records held.
func (s *MemoryStore) Heads(conversation string) (string, int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	recs := s.conv[conversation]
	if len(recs) == 0 {
		return "", 0, nil
	}
	h, err := recs[len(recs)-1].Hash()
	if err != nil {
		return "", 0, err
	}
	return h, int64(len(recs)), nil
}

// Since returns the records after a sequence number, in sequence order.
func (s *MemoryStore) Since(conversation string, after int64) ([]Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Record{}
	for _, r := range s.conv[conversation] {
		if r.Seq > after {
			out = append(out, r)
		}
	}
	return out, nil
}

// Append stores records in sequence order.
func (s *MemoryStore) Append(conversation string, recs []Record) error {
	if len(recs) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	have := s.conv[conversation]
	for _, r := range recs {
		if len(have) > 0 && have[len(have)-1].Seq >= r.Seq {
			return fmt.Errorf("%w: sequence is not after the stored head", ErrBadRecord)
		}
		have = append(have, r)
	}
	s.conv[conversation] = have
	return nil
}

// Count returns how many records a conversation holds.
func (s *MemoryStore) Count(conversation string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.conv[conversation])
}

// Entitled returns the sorted set of node ids entitled to a conversation: the
// nodes of the participants' personal devices, the host node of an agent
// participant, and, in household mode, the trusted nodes of the guardians of
// minor participants. No adult is entitled by rank alone.
func Entitled(st *fold.State, dir Directory, conversation string) []string {
	if st == nil || dir == nil {
		return []string{}
	}
	conv, ok := dir.Conversation(conversation)
	if !ok {
		return []string{}
	}
	set := map[string]bool{}
	for _, p := range conv.Participants {
		addParticipantNodes(st, p, set)
	}
	if householdMode(st) {
		for _, p := range conv.Participants {
			if !isMinor(st, p) {
				continue
			}
			for _, g := range st.GuardianLinks[p] {
				addTrustedNodes(st, g, set)
			}
		}
	}
	out := make([]string, 0, len(set))
	for node := range set {
		if activeNode(st, node) {
			out = append(out, node)
		}
	}
	sort.Strings(out)
	return out
}

// EntitledTo reports whether a node is entitled to a conversation.
func EntitledTo(st *fold.State, dir Directory, conversation, node string) bool {
	for _, n := range Entitled(st, dir, conversation) {
		if n == node {
			return true
		}
	}
	return false
}

func addParticipantNodes(st *fold.State, principal string, set map[string]bool) {
	p := st.Principals[principal]
	if p == nil {
		return
	}
	if p.AccountType == fold.AccountAgent {
		if h, ok := st.AgentHosts[principal]; ok && h != nil && h.Host != "" {
			set[h.Host] = true
		}
		return
	}
	for _, d := range st.Devices {
		if d == nil || d.Principal != principal || d.Node == "" {
			continue
		}
		if !deviceActive(d) {
			continue
		}
		set[d.Node] = true
	}
}

func addTrustedNodes(st *fold.State, principal string, set map[string]bool) {
	for _, d := range st.Devices {
		if d == nil || d.Principal != principal || d.Node == "" {
			continue
		}
		if d.Tier != fold.TierTrusted || !deviceActive(d) {
			continue
		}
		set[d.Node] = true
	}
}

func deviceActive(d *fold.Device) bool { return d.Status == "" || d.Status == "active" }

func isMinor(st *fold.State, principal string) bool {
	if r, ok := st.Ranks[principal]; ok && r != "" {
		return r == fold.RankMinor
	}
	p := st.Principals[principal]
	return p != nil && p.Rank == fold.RankMinor
}

func householdMode(st *fold.State) bool { return fold.Household(st) }

func activeNode(st *fold.State, node string) bool {
	n, ok := st.Nodes[node]
	if !ok || n == nil {
		return false
	}
	return n.Status == ""
}

// ServerConfig wires the server side of the conversation sync API.
type ServerConfig struct {
	Node      string
	State     func() *fold.State
	Directory Directory
	Store     Store
	Verify    Verifier
	Caller    func(r *http.Request) (string, bool)
	Rate      RateLimiter
	MaxBody   int64
}

// Server serves /sync/v1/conv/... over nodelink.
type Server struct {
	node    string
	state   func() *fold.State
	dir     Directory
	store   Store
	verify  Verifier
	caller  func(r *http.Request) (string, bool)
	rate    RateLimiter
	maxBody int64
}

// NewServer returns a server, or an error when the configuration is incomplete.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.State == nil || cfg.Directory == nil || cfg.Store == nil {
		return nil, ErrBadConfig
	}
	s := &Server{
		node:    cfg.Node,
		state:   cfg.State,
		dir:     cfg.Directory,
		store:   cfg.Store,
		verify:  cfg.Verify,
		caller:  cfg.Caller,
		rate:    cfg.Rate,
		maxBody: cfg.MaxBody,
	}
	if s.caller == nil {
		s.caller = func(r *http.Request) (string, bool) {
			n := r.Header.Get(HeaderNode)
			return n, n != ""
		}
	}
	if s.maxBody <= 0 {
		s.maxBody = DefaultMaxBody
	}
	return s, nil
}

// Handler returns the HTTP handler for the conversation sync API.
func (s *Server) Handler() http.Handler { return s }

// ServeHTTP answers one request. Every refusal writes the same answer.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	peer, _ := s.caller(r)
	if s.rate != nil && !s.rate.Allow(peer) {
		writeRefused(w)
		return
	}
	node, ok := s.caller(r)
	if !ok || node == "" {
		writeRefused(w)
		return
	}
	conv, sub, ok := splitPath(r.URL.Path)
	if !ok {
		writeRefused(w)
		return
	}
	st := s.state()
	if st == nil {
		writeRefused(w)
		return
	}
	if !EntitledTo(st, s.dir, conv, node) {
		writeRefused(w)
		return
	}
	if _, known := s.dir.Conversation(conv); !known {
		writeRefused(w)
		return
	}
	switch {
	case sub == "heads" && r.Method == http.MethodGet:
		s.serveHeads(w, conv)
	case sub == "entries" && r.Method == http.MethodGet:
		s.serveEntries(w, r, conv)
	default:
		writeRefused(w)
	}
}

func (s *Server) serveHeads(w http.ResponseWriter, conv string) {
	head, count, err := s.store.Heads(conv)
	if err != nil {
		writeRefused(w)
		return
	}
	writeJSON(w, http.StatusOK, HeadsResponse{Head: head, Count: count})
}

func (s *Server) serveEntries(w http.ResponseWriter, r *http.Request, conv string) {
	after, err := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	if err != nil || after < 0 {
		writeRefused(w)
		return
	}
	limit := DefaultMaxBatch
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			writeRefused(w)
			return
		}
		limit = n
	}
	recs, err := s.store.Since(conv, after)
	if err != nil {
		writeRefused(w)
		return
	}
	if len(recs) > limit {
		recs = recs[:limit]
	}
	writeJSON(w, http.StatusOK, EntriesResponse{Records: recs})
}

func splitPath(p string) (conv, sub string, ok bool) {
	if !strings.HasPrefix(p, Prefix) {
		return "", "", false
	}
	rest := strings.TrimPrefix(p, Prefix)
	if rest == "" {
		return "", "", false
	}
	parts := strings.SplitN(rest, "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", false
	}
	return parts[0], parts[1], true
}

func writeRefused(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write([]byte(Refusal))
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// HeadsResponse is the answer to a heads request.
type HeadsResponse struct {
	Head  string `json:"head"`
	Count int64  `json:"count"`
}

// EntriesResponse is the answer to an entries request.
type EntriesResponse struct {
	Records []Record `json:"records"`
}

// ClientConfig wires the client side of the conversation sync API.
type ClientConfig struct {
	Node    string
	BaseURL string
	RT      http.RoundTripper
	MaxBody int64
}

// Client talks to one peer over a nodelink round tripper.
type Client struct {
	node    string
	base    string
	rt      http.RoundTripper
	maxBody int64
}

// NewClient returns a client, or an error when the configuration is incomplete.
func NewClient(cfg ClientConfig) (*Client, error) {
	if cfg.RT == nil || cfg.BaseURL == "" {
		return nil, ErrBadConfig
	}
	maxBody := cfg.MaxBody
	if maxBody <= 0 {
		maxBody = DefaultMaxBody
	}
	return &Client{node: cfg.Node, base: strings.TrimSuffix(cfg.BaseURL, "/"), rt: cfg.RT, maxBody: maxBody}, nil
}

// Heads asks a peer for the head of a conversation.
func (c *Client) Heads(ctx context.Context, conversation string) (HeadsResponse, error) {
	var out HeadsResponse
	err := c.get(ctx, conversation, "heads", url.Values{}, &out)
	return out, err
}

// Since asks a peer for the records after a sequence number.
func (c *Client) Since(ctx context.Context, conversation string, after int64) ([]Record, error) {
	q := url.Values{}
	q.Set("after", strconv.FormatInt(after, 10))
	var out EntriesResponse
	err := c.get(ctx, conversation, "entries", q, &out)
	return out.Records, err
}

func (c *Client) get(ctx context.Context, conversation, sub string, q url.Values, out any) error {
	u := c.base + Prefix + url.PathEscape(conversation) + "/" + sub
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	if c.node != "" {
		req.Header.Set(HeaderNode, c.node)
	}
	resp, err := c.rt.RoundTrip(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ErrRefused
	}
	return json.NewDecoder(io.LimitReader(resp.Body, c.maxBody)).Decode(out)
}

// Peer is the part of a client a puller needs.
type Peer interface {
	Heads(ctx context.Context, conversation string) (HeadsResponse, error)
	Since(ctx context.Context, conversation string, after int64) ([]Record, error)
}

// PullerConfig wires the puller.
type PullerConfig struct {
	Node      string
	State     func() *fold.State
	Directory Directory
	Store     Store
	Peers     []string
	Peer      func(peer string) (Peer, error)
	Verify    Verifier
	Rate      RateLimiter
	MaxBatch  int
}

// Puller pulls conversation content from entitled peers, parents first.
type Puller struct {
	node     string
	state    func() *fold.State
	dir      Directory
	store    Store
	peers    []string
	peer     func(string) (Peer, error)
	verify   Verifier
	rate     RateLimiter
	maxBatch int
	mu       sync.Mutex
	dropped  map[string]error
	fetched  []string
}

// NewPuller returns a puller, or an error when the configuration is incomplete.
func NewPuller(cfg PullerConfig) (*Puller, error) {
	if cfg.State == nil || cfg.Directory == nil || cfg.Store == nil || cfg.Peer == nil {
		return nil, ErrBadConfig
	}
	maxBatch := cfg.MaxBatch
	if maxBatch <= 0 {
		maxBatch = DefaultMaxBatch
	}
	return &Puller{
		node:     cfg.Node,
		state:    cfg.State,
		dir:      cfg.Directory,
		store:    cfg.Store,
		peers:    append([]string(nil), cfg.Peers...),
		peer:     cfg.Peer,
		verify:   cfg.Verify,
		rate:     cfg.Rate,
		maxBatch: maxBatch,
		dropped:  map[string]error{},
	}, nil
}

// Dropped returns, per peer, why that peer was not pulled from.
func (p *Puller) Dropped() map[string]error {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := map[string]error{}
	for k, v := range p.dropped {
		out[k] = v
	}
	return out
}

// Fetched returns the conversations pulled, in pull order.
func (p *Puller) Fetched() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.fetched...)
}

// Pull pulls every conversation this node is entitled to from every entitled
// peer. A conversation this node is not entitled to is skipped entirely, and a
// peer that is not entitled to a conversation is dropped without being asked.
func (p *Puller) Pull(ctx context.Context) error {
	st := p.state()
	if st == nil {
		return ErrNoState
	}
	var firstErr error
	for _, conv := range p.dir.Conversations() {
		if !EntitledTo(st, p.dir, conv, p.node) {
			continue
		}
		set := map[string]bool{}
		for _, n := range Entitled(st, p.dir, conv) {
			set[n] = true
		}
		for _, peer := range p.peers {
			if !set[peer] {
				p.drop(peer, ErrNotEntitled)
				continue
			}
			if err := p.pullOne(ctx, conv, peer); err != nil {
				p.drop(peer, err)
				if firstErr == nil {
					firstErr = err
				}
			}
		}
	}
	return firstErr
}

func (p *Puller) pullOne(ctx context.Context, conv, peer string) error {
	if p.rate != nil && !p.rate.Allow(peer) {
		return ErrBudget
	}
	pr, err := p.peer(peer)
	if err != nil {
		return err
	}
	heads, err := pr.Heads(ctx, conv)
	if err != nil {
		return err
	}
	head, count, err := p.store.Heads(conv)
	if err != nil {
		return err
	}
	if count >= heads.Count {
		return nil
	}
	recs, err := pr.Since(ctx, conv, count)
	if err != nil {
		return err
	}
	sort.SliceStable(recs, func(i, j int) bool { return recs[i].Seq < recs[j].Seq })
	if len(recs) > p.maxBatch {
		recs = recs[:p.maxBatch]
	}
	prev := head
	accepted := []Record{}
	for _, rec := range recs {
		if rec.Seq <= count {
			continue
		}
		if err := p.verify.Verify(rec, prev); err != nil {
			return err
		}
		h, err := rec.Hash()
		if err != nil {
			return err
		}
		accepted = append(accepted, rec)
		prev = h
	}
	if len(accepted) == 0 {
		return nil
	}
	if err := p.store.Append(conv, accepted); err != nil {
		return err
	}
	p.mu.Lock()
	p.fetched = append(p.fetched, conv)
	p.mu.Unlock()
	return nil
}

func (p *Puller) drop(peer string, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	// A verification or transport failure outranks "not entitled" from
	// another conversation, so the real reason is not overwritten.
	if prev, ok := p.dropped[peer]; ok && !errors.Is(prev, ErrNotEntitled) {
		return
	}
	p.dropped[peer] = err
}
