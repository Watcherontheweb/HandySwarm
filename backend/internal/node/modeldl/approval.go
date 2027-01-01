// Package modeldl decides whether a model download may start.
//
// Every download needs the user's direct passkey approval (D135). An
// approval is a signed, single-use statement about one exact request: the
// hash the approver saw must equal the hash of the request that is about to
// run, the passkey assertion behind it must have verified, and the approver
// must be an admin (project default for routing O20 / Gate 9 Q7; in the
// single-user default that is the one admin).
//
// This package is pure logic. It does no network, no file I/O and no clock
// reading, and it never starts anything: the fetch itself goes through
// skein-egress in a later slice, which is also the slice that mounts this
// gate into the node. There is no timer, retry or background path here, and
// nothing is approved by a timer, an agent or the server. Default deny.
package modeldl

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"sync"
)

// Requester kinds. A request from any kind other than RequesterUser is only a
// request: it still needs the user's own approval before anything may start.
const (
	RequesterCore      = "core_recommendation"
	RequesterCommunity = "community_app"
	RequesterScout     = "scout"
	RequesterUser      = "user"
)

// appPrefix marks a request that comes from one installed app, as in "app:app-1".
const appPrefix = "app:"

// sha256Len is the length of a lowercase hex sha-256.
const sha256Len = 64

var (
	ErrEmptyModel       = errors.New("modeldl: the model is empty")
	ErrBadSHA256        = errors.New("modeldl: the sha-256 is malformed")
	ErrNonPositiveSize  = errors.New("modeldl: the size is not positive")
	ErrBadSourceURL     = errors.New("modeldl: the source url is not https")
	ErrUnknownRequester = errors.New("modeldl: the requester kind is unknown")

	ErrNoApproval   = errors.New("modeldl: no approval")
	ErrNoApprover   = errors.New("modeldl: the approval names no approver")
	ErrHashMismatch = errors.New("modeldl: the approval is for a different request")
	ErrNoAssertion  = errors.New("modeldl: the passkey assertion was not verified")
	ErrNotAdmin     = errors.New("modeldl: the approver is not an admin")

	ErrEmptyHash    = errors.New("modeldl: the approval hash is empty")
	ErrApprovalUsed = errors.New("modeldl: the approval was already used")
)

// Request is one model download the node is being asked to make.
type Request struct {
	Model     string
	SourceURL string
	SHA256    string
	Licence   string
	SizeBytes int64
	Requester string
}

// Approval is the user's direct passkey approval of one exact request.
// AssertionOK is set by the caller only after the D119 passkey assertion
// verified; this package never verifies an assertion itself.
type Approval struct {
	RequestHash string
	Approver    string
	AssertionOK bool
}

// Validate refuses a request that may not be turned into an approval at all.
func Validate(req Request) error {
	if strings.TrimSpace(req.Model) == "" {
		return ErrEmptyModel
	}
	if !validSHA256(req.SHA256) {
		return ErrBadSHA256
	}
	if req.SizeBytes <= 0 {
		return ErrNonPositiveSize
	}
	if !validSourceURL(req.SourceURL) {
		return ErrBadSourceURL
	}
	if !ValidRequester(req.Requester) {
		return ErrUnknownRequester
	}
	return nil
}

// ValidRequester reports whether kind is one of the known requester kinds:
// core_recommendation, community_app, scout, user, or app:<app id>.
func ValidRequester(kind string) bool {
	switch kind {
	case RequesterCore, RequesterCommunity, RequesterScout, RequesterUser:
		return true
	}
	if !strings.HasPrefix(kind, appPrefix) {
		return false
	}
	id := strings.TrimPrefix(kind, appPrefix)
	if id == "" || strings.ContainsAny(id, ":/ \t\r\n") {
		return false
	}
	return true
}

// IsUser reports whether the request was raised by the user themselves.
func (r Request) IsUser() bool { return r.Requester == RequesterUser }

// RequestHash is the hex sha-256 of the canonical JSON of the request. It is
// the only thing an approver signs, so it covers every field of the request:
// a request that differs in any single field hashes differently and an
// approval for the old request is refused.
func RequestHash(req Request) (string, error) {
	if err := Validate(req); err != nil {
		return "", err
	}
	canonical, err := canonicalJSON(req)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

// canonicalJSON is the exact JSON shape an approver signs. Keys are in fixed
// sorted order, there is no insignificant whitespace and every field of
// Request appears exactly once under a fixed name, so the request hash covers
// the whole request and no field can change underneath an approval. The shape
// is canonical JSON, so it stays comparable with the shared canonicaliser.
func canonicalJSON(req Request) ([]byte, error) {
	fields := []struct {
		name  string
		value any
	}{
		{"licence", req.Licence},
		{"model", req.Model},
		{"requester", req.Requester},
		{"sha256", req.SHA256},
		{"size_bytes", req.SizeBytes},
		{"source_url", req.SourceURL},
	}
	var b bytes.Buffer
	b.WriteByte('{')
	for i, f := range fields {
		if i > 0 {
			b.WriteByte(',')
		}
		name, err := json.Marshal(f.name)
		if err != nil {
			return nil, err
		}
		b.Write(name)
		b.WriteByte(':')
		value, err := json.Marshal(f.value)
		if err != nil {
			return nil, err
		}
		b.Write(value)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// Allowed returns nil only when the approval is the user's direct approval of
// this exact request: the hashes match, the passkey assertion verified and the
// approver is an admin. Everything else is refused.
func Allowed(req Request, approval *Approval, approverIsAdmin bool) error {
	if err := Validate(req); err != nil {
		return err
	}
	if approval == nil {
		return ErrNoApproval
	}
	if strings.TrimSpace(approval.Approver) == "" {
		return ErrNoApprover
	}
	want, err := RequestHash(req)
	if err != nil {
		return err
	}
	if approval.RequestHash != want {
		return ErrHashMismatch
	}
	if !approval.AssertionOK {
		return ErrNoAssertion
	}
	if !approverIsAdmin {
		return ErrNotAdmin
	}
	return nil
}

// UsedSet remembers which approvals have already been spent. Approvals are
// single use: a second use of the same hash is refused.
type UsedSet struct {
	mu   sync.Mutex
	used map[string]bool
}

// NewUsedSet returns an empty set.
func NewUsedSet() *UsedSet { return &UsedSet{used: map[string]bool{}} }

// Consume spends the approval with this hash. It refuses an empty hash and any
// hash that was already spent.
func (u *UsedSet) Consume(hash string) error {
	if strings.TrimSpace(hash) == "" {
		return ErrEmptyHash
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.used[hash] {
		return ErrApprovalUsed
	}
	u.used[hash] = true
	return nil
}

// Used reports whether the hash was already spent.
func (u *UsedSet) Used(hash string) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.used[hash]
}

// Gate is the single place a download may be started from. It checks the
// approval and spends it in one step, so an approval can never start two
// downloads.
type Gate struct {
	used *UsedSet
}

// NewGate returns a gate with an empty used set.
func NewGate() *Gate { return &Gate{used: NewUsedSet()} }

// Start returns nil only when the download may start now: the request is
// valid, the approval is the user's direct approval of it, and the approval
// has not been spent. A nil start means the caller may fetch; it does not
// fetch anything here.
func (g *Gate) Start(req Request, approval *Approval, approverIsAdmin bool) error {
	if err := Allowed(req, approval, approverIsAdmin); err != nil {
		return err
	}
	return g.used.Consume(approval.RequestHash)
}

// Used reports whether this gate already spent the approval with this hash.
func (g *Gate) Used(hash string) bool { return g.used.Used(hash) }

func validSHA256(s string) bool {
	if len(s) != sha256Len {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' {
			continue
		}
		if c >= 'a' && c <= 'f' {
			continue
		}
		return false
	}
	return true
}

func validSourceURL(raw string) bool {
	if strings.TrimSpace(raw) == "" {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return false
	}
	if u.Host == "" {
		return false
	}
	if u.User != nil {
		return false
	}
	return true
}
