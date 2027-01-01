package authsync

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"

	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
)

// Errors of the client. Compare with errors.Is.
var (
	// ErrBadResponse reports a response that is not the shape this protocol
	// promises, or one that carries a field the protocol does not define.
	ErrBadResponse = errors.New("authsync: bad response")
	// ErrHashMismatch reports an entry whose recomputed hash is not the hash
	// the peer sent for it.
	ErrHashMismatch = errors.New("authsync: entry hash does not match")
	// ErrUnverified marks an entry the peer served that fails its hash or
	// signature check. The puller drops it for the current pull only.
	ErrUnverified = errors.New("authsync: entry does not verify")
	// ErrIncompleteChain reports a checkpoint chain the client cannot verify
	// because its predecessor is missing.
	ErrIncompleteChain = errors.New("authsync: checkpoint chain is incomplete")
)

// EntryVerifier checks one received entry beyond the hash. A nil Config.Verifier
// uses the default: every Ed25519 signature by a node key this node knows must
// verify, and at least one signature must.
type EntryVerifier interface {
	VerifyEntry(e entry.Entry) error
}

// defaultVerifier is the built-in entry check.
type defaultVerifier struct{ extra EntryVerifier }

func (v defaultVerifier) VerifyEntry(e entry.Entry) error {
	if _, err := entry.Hash(e); err != nil {
		return err
	}
	if len(e.Signatures) == 0 {
		return errors.New("authsync: entry has no signature")
	}
	verified := false
	for _, s := range e.Signatures {
		if s.Alg != entry.AlgEd25519 {
			continue
		}
		pub, known := fold.LookupNodeKey(s.Signer.ID)
		if !known || len(pub) != ed25519.PublicKeySize {
			continue
		}
		if err := entry.VerifyEd25519(e, s, pub); err != nil {
			return err
		}
		verified = true
	}
	if !verified {
		return errors.New("authsync: no signature verifies")
	}
	if v.extra != nil {
		return v.extra.VerifyEntry(e)
	}
	return nil
}

// Config builds a Client. BaseURL and RT are required.
type Config struct {
	BaseURL  string
	RT       http.RoundTripper
	MaxBody  int64
	Verifier EntryVerifier
}

// Client is the typed peer client. Every response is verified before it is
// returned: entry hashes are recomputed, entry signatures are checked and
// checkpoint signatures are checked against the node key this node holds for
// the signing node.
type Client struct {
	base    string
	rt      http.RoundTripper
	maxBody int64
	v       EntryVerifier
}

// NewClient returns a Client for cfg.
func NewClient(cfg Config) (*Client, error) {
	if cfg.BaseURL == "" {
		return nil, errors.New("authsync: client needs a base URL")
	}
	if cfg.RT == nil {
		return nil, errors.New("authsync: client needs a RoundTripper")
	}
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("authsync: bad base URL")
	}
	maxBody := cfg.MaxBody
	if maxBody <= 0 {
		maxBody = DefaultMaxBody
	}
	v := cfg.Verifier
	if v == nil {
		v = defaultVerifier{}
	}
	return &Client{base: cfg.BaseURL, rt: cfg.RT, maxBody: maxBody, v: v}, nil
}

// VerifyEntry runs the configured entry check.
func (c *Client) VerifyEntry(e entry.Entry) error { return c.v.VerifyEntry(e) }

// Heads pulls the peer's authority heads, signer tips and quorum set.
func (c *Client) Heads(ctx context.Context) (HeadsResponse, error) {
	var out HeadsResponse
	if err := c.get(ctx, PathHeads, url.Values{}, &out); err != nil {
		return HeadsResponse{}, err
	}
	if out.Heads == nil {
		out.Heads = []string{}
	}
	if out.Signers == nil {
		out.Signers = []SignerTip{}
	}
	if out.Quorum == nil {
		out.Quorum = []string{}
	}
	return out, nil
}

// SignerEntries pulls the entries of one signer after a signer sequence number.
func (c *Client) SignerEntries(ctx context.Context, kind, id string, after uint64) ([]entry.Entry, error) {
	q := url.Values{"kind": []string{kind}, "id": []string{id}, "after": []string{strconv.FormatUint(after, 10)}}
	var out SignerResponse
	if err := c.get(ctx, PathSigner, q, &out); err != nil {
		return nil, err
	}
	entries := make([]entry.Entry, 0, len(out.Entries))
	for _, ew := range out.Entries {
		if err := c.verifyEntry(ew.Entry, ew.Hash); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrUnverified, err)
		}
		entries = append(entries, ew.Entry)
	}
	return entries, nil
}

// Entry pulls one entry by hash and verifies it.
func (c *Client) Entry(ctx context.Context, hash string) (entry.Entry, error) {
	if hash == "" {
		return entry.Entry{}, fmt.Errorf("%w: hash is required", ErrBadQuery)
	}
	var out EntryResponse
	if err := c.get(ctx, PathEntry, url.Values{"hash": []string{hash}}, &out); err != nil {
		return entry.Entry{}, err
	}
	if err := c.verifyEntry(out.Entry, out.Hash); err != nil {
		return entry.Entry{}, fmt.Errorf("%w: %w", ErrUnverified, err)
	}
	return out.Entry, nil
}

// Checkpoints pulls one node's whole checkpoint chain and verifies every
// signature and link in it. The chain is always pulled from sequence 1 so the
// links can be checked; after filters the result.
func (c *Client) Checkpoints(ctx context.Context, node string, after uint64) ([]authlog.Checkpoint, error) {
	q := url.Values{"node": []string{node}, "after": []string{"0"}}
	var out CheckpointResponse
	if err := c.get(ctx, PathCheckpoints, q, &out); err != nil {
		return nil, err
	}
	pub, known := fold.LookupNodeKey(node)
	if !known || len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: no node key for %s", ErrBadResponse, node)
	}
	var prev *authlog.Checkpoint
	for i, cp := range out.Checkpoints {
		if i == 0 {
			prev = nil
		} else {
			prev = &out.Checkpoints[i-1]
		}
		if err := authlog.Verify(prev, cp, pub); err != nil {
			return nil, err
		}
	}
	if len(out.Checkpoints) > 0 && after > 0 && out.Checkpoints[0].Seq <= after {
		return nil, ErrIncompleteChain
	}
	filtered := []authlog.Checkpoint{}
	for _, cp := range out.Checkpoints {
		if cp.Seq > after {
			filtered = append(filtered, cp)
		}
	}
	return filtered, nil
}

func (c *Client) verifyEntry(e entry.Entry, wantHash string) error {
	got, err := entry.Hash(e)
	if err != nil {
		return err
	}
	if wantHash != "" && wantHash != got {
		return fmt.Errorf("%w: peer sent %s", ErrHashMismatch, wantHash)
	}
	return c.v.VerifyEntry(e)
}

func (c *Client) get(ctx context.Context, path string, q url.Values, out any) error {
	u, err := url.Parse(c.base)
	if err != nil {
		return err
	}
	u.Path = path
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	resp, err := c.rt.RoundTrip(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body := io.LimitReader(resp.Body, c.maxBody+1)
	raw, err := io.ReadAll(body)
	if err != nil {
		return err
	}
	if int64(len(raw)) > c.maxBody {
		return ErrTooLarge
	}
	if resp.StatusCode != http.StatusOK {
		var er errorResponse
		if json.Unmarshal(raw, &er) == nil && er.Error != "" {
			return fmt.Errorf("authsync: peer refused %s: %s", path, er.Error)
		}
		return fmt.Errorf("authsync: peer answered %s with status %d", path, resp.StatusCode)
	}
	dec := json.NewDecoder(newCountingReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("%w: %v", ErrBadResponse, err)
	}
	if dec.More() {
		return fmt.Errorf("%w: trailing data", ErrBadResponse)
	}
	return nil
}

// countingReader is a tiny io.Reader over a byte slice.
type countingReader struct {
	b []byte
	i int
}

func newCountingReader(b []byte) io.Reader { return &countingReader{b: b} }

func (r *countingReader) Read(p []byte) (int, error) {
	if r.i >= len(r.b) {
		return 0, io.EOF
	}
	n := copy(p, r.b[r.i:])
	r.i += n
	return n, nil
}

var _ = errors.Is
