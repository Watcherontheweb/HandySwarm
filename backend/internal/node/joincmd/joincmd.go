// Package joincmd implements skein-node join (G3-57): bringing a second and a
// third machine into a household that already has one.
//
// The join takes the full genesis hash, as 256 bits of base32 or as a join QR
// payload, pulls the whole authority log from a peer, verifies it from genesis
// and refuses a peer whose log starts from a different genesis. It then brings
// up the embedded signing node (asking for a one-time tagged auth key unless
// the node is minor-used), builds the node.enrol entry and opens a signing
// request for the owner. The auth key is never written to disk: it is handed to
// the embedded node once and dropped.
//
// Every step that touches the network, the file system or the owner is behind
// an interface, so the rules below are testable without a tailnet.
package joincmd

import (
	"context"
	"crypto/ed25519"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
)

// QRPrefix marks a genesis QR payload: the prefix, then the 256-bit genesis
// hash in base32. A bare base32 string is accepted too.
const QRPrefix = "skein-join:1:"

// GenesisBytes is the width of a genesis hash: 256 bits.
const GenesisBytes = 32

// KindNodeEnrol is the authority kind of the enrolment entry (plan 4.2). It is
// named here so this package does not depend on a package that only exists for
// tests.
const KindNodeEnrol = "node.enrol"

// AuthKeyText is what the operator is asked for, and why (plan 4.2, 3.2).
const AuthKeyText = "Paste a tailnet auth key. It must be single-use, non-ephemeral, pre-approved and tagged. It is used once and is not kept."

// Refusals.
var (
	ErrBadGenesis     = errors.New("skein-node join: the genesis hash is not 256 bits of base32 or a join QR payload")
	ErrWrongGenesis   = errors.New("skein-node join: the peer's log starts from a different genesis")
	ErrNoGenesis      = errors.New("skein-node join: the peer's log has no genesis entry")
	ErrLogBroken      = errors.New("skein-node join: the peer's log does not verify from genesis")
	ErrPeer           = errors.New("skein-node join: the peer could not be answered")
	ErrAuthKeyMissing = errors.New("skein-node join: no auth key was given")
	ErrAuthKeyRefused = errors.New("skein-node join: the embedded node refused the auth key")
	ErrEnrolment      = errors.New("skein-node join: the enrolment was not opened")
	ErrNoOwner        = errors.New("skein-node join: the household has no owner to sign the enrolment")
)

// ParseGenesis reads the genesis hash the operator scanned or typed. It accepts
// the join QR payload and bare base32 of 256 bits, in either case, with or
// without padding.
func ParseGenesis(s string) ([32]byte, error) {
	var out [32]byte
	t := strings.TrimSpace(s)
	if t == "" {
		return out, ErrBadGenesis
	}
	if strings.HasPrefix(t, QRPrefix) {
		t = strings.TrimSpace(strings.TrimPrefix(t, QRPrefix))
	}
	t = strings.ToUpper(strings.Join(strings.Fields(t), ""))
	t = strings.TrimRight(t, "=")
	if t == "" {
		return out, ErrBadGenesis
	}
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(t)
	if err != nil || len(raw) != GenesisBytes {
		return out, ErrBadGenesis
	}
	copy(out[:], raw)
	return out, nil
}

// GenesisText is the base32 form of a genesis hash, unpadded and upper case.
func GenesisText(b [32]byte) string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b[:])
}

// Peer is the joining node's view of one peer it can pull the log from.
type Peer interface {
	// Heads returns the peer's current head hashes.
	Heads(ctx context.Context) ([]string, error)
	// Entry returns the entry with this hash.
	Entry(ctx context.Context, hash string) (entry.Entry, error)
}

// Fetch pulls the whole log from the peer, walking parents from every head back
// to genesis, and returns it in an order where every entry follows its parents.
func Fetch(ctx context.Context, p Peer) ([]entry.Entry, error) {
	if p == nil {
		return nil, ErrPeer
	}
	heads, err := p.Heads(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPeer, err)
	}
	if len(heads) == 0 {
		return nil, ErrNoGenesis
	}
	got := map[string]entry.Entry{}
	seen := map[string]bool{}
	stack := append([]string(nil), heads...)
	for len(stack) > 0 {
		h := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		e, err := p.Entry(ctx, h)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrPeer, err)
		}
		hh, err := entry.Hash(e)
		if err != nil {
			return nil, err
		}
		if hh != h {
			return nil, ErrLogBroken
		}
		got[h] = e
		stack = append(stack, e.Parents...)
	}
	return topo(got)
}

// topo orders the entries so that every entry comes after its parents.
func topo(got map[string]entry.Entry) ([]entry.Entry, error) {
	children := map[string][]string{}
	for h, e := range got {
		for _, p := range e.Parents {
			children[p] = append(children[p], h)
		}
	}
	indeg := map[string]int{}
	var ready []string
	for h, e := range got {
		indeg[h] = len(e.Parents)
		if len(e.Parents) == 0 {
			ready = append(ready, h)
		}
	}
	sort.Strings(ready)
	out := make([]entry.Entry, 0, len(got))
	for len(ready) > 0 {
		h := ready[0]
		ready = ready[1:]
		out = append(out, got[h])
		kids := append([]string(nil), children[h]...)
		sort.Strings(kids)
		for _, k := range kids {
			indeg[k]--
			if indeg[k] == 0 {
				ready = append(ready, k)
			}
		}
	}
	if len(out) != len(got) {
		return nil, ErrLogBroken
	}
	return out, nil
}

// GenesisBody mirrors the household fields of the genesis entry body that a
// joining node needs. They are read defensively: a field the peer does not send
// stays empty and the join falls back to what the log itself shows.
type GenesisBody struct {
	Household string   `json:"household,omitempty"`
	Owner     string   `json:"owner,omitempty"`
	Quorum    []string `json:"quorum,omitempty"`
	Multi     bool     `json:"multi,omitempty"`
}

// Household is what the joining node learned about the household it is joining.
type Household struct {
	ID       string
	Owner    string
	Quorum   []string
	Multi    bool
	Genesis  string
	Entries  int
	NodeKeys map[string]ed25519.PublicKey
}

// Solo reports whether the owner alone can settle the enrolment: a household
// that is not multi-user and has no quorum to convince.
func (h Household) Solo() bool { return !h.Multi && len(h.Quorum) <= 1 }

// HouseholdOf reads the household out of a verified log. The household id comes
// from the genesis entry itself; the owner and the quorum come from its body.
func HouseholdOf(entries []entry.Entry) (Household, error) {
	h := Household{Quorum: []string{}, NodeKeys: map[string]ed25519.PublicKey{}}
	if len(entries) == 0 {
		return h, ErrNoGenesis
	}
	gen := entries[0]
	gh, err := entry.Hash(gen)
	if err != nil {
		return h, err
	}
	h.Genesis = gh
	h.ID = gen.Household
	h.Entries = len(entries)
	var b GenesisBody
	if len(gen.Body) > 0 {
		if err := json.Unmarshal(gen.Body, &b); err != nil {
			return h, ErrLogBroken
		}
	}
	if h.ID == "" {
		h.ID = b.Household
	}
	h.Owner = b.Owner
	if len(b.Quorum) > 0 {
		h.Quorum = append(h.Quorum, b.Quorum...)
	}
	h.Multi = b.Multi
	// A node's id is its Ed25519 public key as 64 lower case hex digits, so the log itself carries the key every node
	// entry must verify against.
	for _, e := range entries {
		for _, s := range e.Signatures {
			if s.Signer.Kind != entry.SignerNode || s.Alg != entry.AlgEd25519 {
				continue
			}
			raw, err := hex.DecodeString(s.Signer.ID)
			if err == nil && len(s.Signer.ID) == 2*ed25519.PublicKeySize && s.Signer.ID == strings.ToLower(s.Signer.ID) {
				h.NodeKeys[s.Signer.ID] = ed25519.PublicKey(raw)
			}
		}
	}
	return h, nil
}

// VerifyGenesis checks that the log starts from the genesis hash the operator
// scanned and that every entry hangs from it: every parent is present, no entry
// appears twice, and every signer's chain is unbroken from its first entry.
func VerifyGenesis(entries []entry.Entry, want [32]byte) error {
	if len(entries) == 0 {
		return ErrNoGenesis
	}
	if len(entries[0].Parents) != 0 {
		return ErrNoGenesis
	}
	gh, err := entry.Hash(entries[0])
	if err != nil {
		return err
	}
	if gh != hex.EncodeToString(want[:]) {
		return ErrWrongGenesis
	}
	byHash := make(map[string]entry.Entry, len(entries))
	type chainKey struct{ kind, id string }
	last := map[chainKey]entry.Entry{}
	for _, e := range entries {
		h, err := entry.Hash(e)
		if err != nil {
			return err
		}
		if _, dup := byHash[h]; dup {
			return fmt.Errorf("%w: entry %s appears twice", ErrLogBroken, h)
		}
		byHash[h] = e
		for _, p := range e.Parents {
			if _, ok := byHash[p]; !ok {
				return fmt.Errorf("%w: parent %s is not in the log", ErrLogBroken, p)
			}
		}
		k := chainKey{e.Signer.Kind, e.Signer.ID}
		if prev, ok := last[k]; ok {
			ph, err := entry.Hash(prev)
			if err != nil {
				return err
			}
			if e.SignerSeq != prev.SignerSeq+1 || e.PrevSignerHash != ph {
				return fmt.Errorf("%w: the chain of %s/%s is broken", ErrLogBroken, e.Signer.Kind, e.Signer.ID)
			}
		} else if e.PrevSignerHash != "" {
			return fmt.Errorf("%w: the chain of %s/%s does not start at its first entry", ErrLogBroken, e.Signer.Kind, e.Signer.ID)
		}
		last[k] = e
	}
	return nil
}

// VerifySignatures runs every signature of every entry through the given
// verifier, and checks the Ed25519 ones against the node keys the log itself
// carries. An entry the household cannot have signed is a refusal.
func VerifySignatures(entries []entry.Entry, v entry.AssertionVerifier, keys map[string]ed25519.PublicKey) error {
	for _, e := range entries {
		h, err := entry.Hash(e)
		if err != nil {
			return err
		}
		for _, s := range e.Signatures {
			if s.Alg == entry.AlgEd25519 && s.Signer.Kind == entry.SignerNode {
				pub, ok := keys[s.Signer.ID]
				if !ok {
					return fmt.Errorf("%w: no node key for %s", ErrLogBroken, s.Signer.ID)
				}
				if err := entry.VerifyEd25519(e, s, pub); err != nil {
					return fmt.Errorf("%w: %v", ErrLogBroken, err)
				}
				continue
			}
			if v == nil {
				continue
			}
			if err := v.VerifyEntrySignature(e, h, s); err != nil {
				return fmt.Errorf("%w: %v", ErrLogBroken, err)
			}
		}
	}
	return nil
}

// Node is the embedded signing node the joining machine brings up.
type Node interface {
	// Identity reports the node's tailnet identity, if it already has one.
	Identity() ([]byte, bool)
	// Up brings the node up. promptAuthKey is called at most once, and only
	// when the node has no identity yet.
	Up(promptAuthKey func() (string, error)) ([]byte, error)
	// Start starts the node's listeners.
	Start(ctx context.Context) error
	// Close shuts the node down.
	Close() error
}

// EnrolRequest is the enrolment the owner is asked to sign.
type EnrolRequest struct {
	Genesis   string
	Household string
	Node      string
	Tier      string
	MinorUsed bool
	Solo      bool
	Parents   []string
	// EntryHash is the hash of Entry, computed here so the signing page can be
	// addressed by it. It carries no key, code or token.
	EntryHash string
	Entry     entry.Entry
}

// EnrolTicket is what opening the signing request produced.
type EnrolTicket struct {
	// EntryHash is the hash of the enrolment entry.
	EntryHash string
	// Pending is true when the enrolment is a pending change the owner signs on
	// a signing hostname.
	Pending bool
	// Applied is true when the owner alone settled it.
	Applied bool
	// Popup is true when the request opened as the FX9 popup in the GUI window.
	Popup bool
	// SigningURL is the standalone signing page link, for a terminal join. It
	// never carries a key, a code or a token.
	SigningURL string
}

// Enroller opens the owner's signing request for an enrolment entry.
type Enroller interface {
	OpenEnrolment(ctx context.Context, req EnrolRequest) (EnrolTicket, error)
}

// Options is what the operator asked for.
type Options struct {
	// Genesis is the genesis hash as base32 or as a join QR payload.
	Genesis string
	// Peer is the address of the peer to pull the log from.
	Peer string
	// Node is the id this machine's node enrols under.
	Node string
	// Tier is the device tier: trusted or shared. Empty means minor-used.
	Tier string
	// MinorUsed marks a node a minor uses. Such a node needs no auth key.
	MinorUsed bool
	// FromGUI marks a join started from the GUI window: the owner's signing
	// request then opens as the FX9 popup.
	FromGUI bool
	// SigningHost is the household's signing hostname, for the standalone page.
	SigningHost string
	// SigningScheme is the scheme of the signing hostname.
	SigningScheme string
}

// Deps is everything Run uses.
type Deps struct {
	Options Options
	Context context.Context
	Stdin   io.Reader
	Stdout  io.Writer
	Stderr  io.Writer
	Peer    Peer
	Node    Node
	Enrol   Enroller
	// AuthKey is the operator's answer to AuthKeyText. It is used once and
	// never stored.
	AuthKey string
	// Verifier checks signatures this package cannot check itself.
	Verifier entry.AssertionVerifier
}

// Result is what a finished join produced.
type Result struct {
	Genesis       [32]byte
	GenesisText   string
	Household     string
	Owner         string
	Node          string
	Entries       int
	AuthKeyUsed   bool
	Pending       bool
	Applied       bool
	Popup         bool
	SigningURL    string
	QuorumWarning string
}

// Run joins this machine to the household. It returns the process exit code's
// information as an error: a refusal is a sentinel error the caller maps to
// exit 2.
func Run(d Deps) (Result, error) {
	ctx := d.Context
	if ctx == nil {
		ctx = context.Background()
	}
	var res Result
	want, err := ParseGenesis(d.Options.Genesis)
	if err != nil {
		return res, err
	}
	res.Genesis = want
	res.GenesisText = GenesisText(want)

	entries, err := Fetch(ctx, d.Peer)
	if err != nil {
		return res, err
	}
	if err := VerifyGenesis(entries, want); err != nil {
		return res, err
	}
	hh, err := HouseholdOf(entries)
	if err != nil {
		return res, err
	}
	if err := VerifySignatures(entries, d.Verifier, hh.NodeKeys); err != nil {
		return res, err
	}
	res.Household = hh.ID
	res.Owner = hh.Owner
	res.Entries = hh.Entries

	nodeID, authKeyUsed, err := bringUp(ctx, d)
	if err != nil {
		return res, err
	}
	res.Node = nodeID
	res.AuthKeyUsed = authKeyUsed

	ticket, err := openEnrolment(ctx, d, hh, nodeID)
	if err != nil {
		return res, err
	}
	res.Pending = ticket.Pending
	res.Applied = ticket.Applied
	res.Popup = ticket.Popup
	res.SigningURL = ticket.SigningURL

	if warn := quorumWarning(hh, d.Options); warn != "" {
		res.QuorumWarning = warn
		fmt.Fprintln(stderrOf(d), warn)
	}
	fmt.Fprintf(stdoutOf(d), "skein-node join: joined %s at genesis %s\n", res.Node, res.GenesisText)
	return res, nil
}

// bringUp brings the embedded signing node up. A node that already has an
// identity is resumed without asking for a new auth key: the key is single-use,
// so a restart must never ask for another one.
func bringUp(ctx context.Context, d Deps) (string, bool, error) {
	if d.Node == nil {
		return "", false, ErrEnrolment
	}
	if id, ok := d.Node.Identity(); ok && len(id) > 0 {
		if err := d.Node.Start(ctx); err != nil {
			return "", false, err
		}
		return nodeID(id), false, nil
	}
	needsKey := !d.Options.MinorUsed
	prompt := func() (string, error) {
		if !needsKey {
			return "", nil
		}
		if d.AuthKey != "" {
			return d.AuthKey, nil
		}
		if d.Stdin == nil {
			return "", ErrAuthKeyMissing
		}
		fmt.Fprintln(stderrOf(d), AuthKeyText)
		line, err := readLine(d.Stdin)
		if err != nil {
			return "", ErrAuthKeyMissing
		}
		key := strings.TrimSpace(line)
		if key == "" {
			return "", ErrAuthKeyMissing
		}
		return key, nil
	}
	var ask func() (string, error)
	if needsKey {
		ask = prompt
	}
	id, err := d.Node.Up(ask)
	if err != nil {
		if errors.Is(err, ErrAuthKeyMissing) {
			return "", false, err
		}
		return "", false, fmt.Errorf("%w: %v", ErrAuthKeyRefused, err)
	}
	if err := d.Node.Start(ctx); err != nil {
		return "", false, err
	}
	return nodeID(id), needsKey && d.AuthKey != "", nil
}

// nodeID is the node's id: the tailnet identity, hex encoded.
func nodeID(id []byte) string { return hex.EncodeToString(id) }

// openEnrolment builds the node.enrol entry and opens the owner's signing
// request for it.
func openEnrolment(ctx context.Context, d Deps, hh Household, nodeID string) (EnrolTicket, error) {
	if d.Enrol == nil {
		return EnrolTicket{}, ErrEnrolment
	}
	if hh.Owner == "" {
		return EnrolTicket{}, ErrNoOwner
	}
	tier := d.Options.Tier
	if d.Options.MinorUsed {
		tier = ""
	}
	e, err := EnrolEntry(EnrolEntryOptions{
		Household: hh.ID,
		Node:      nodeID,
		Tier:      tier,
		MinorUsed: d.Options.MinorUsed,
		Parents:   []string{hh.Genesis},
		Owner:     hh.Owner,
	})
	if err != nil {
		return EnrolTicket{}, err
	}
	hash, err := entry.Hash(e)
	if err != nil {
		return EnrolTicket{}, err
	}
	return d.Enrol.OpenEnrolment(ctx, EnrolRequest{
		Genesis:   hh.Genesis,
		Household: hh.ID,
		Node:      nodeID,
		Tier:      tier,
		MinorUsed: d.Options.MinorUsed,
		Solo:      hh.Solo(),
		Parents:   []string{hh.Genesis},
		EntryHash: hash,
		Entry:     e,
	})
}

// EnrolEntryOptions is what the enrolment entry is built from.
type EnrolEntryOptions struct {
	Household string
	Node      string
	Tier      string
	MinorUsed bool
	Parents   []string
	Owner     string
}

// EnrolEntryBody is the node.enrol body.
type EnrolEntryBody struct {
	Node       string `json:"node"`
	Tier       string `json:"tier,omitempty"`
	MinorUsed  bool   `json:"minor_used,omitempty"`
	EnrolledBy string `json:"enrolled_by,omitempty"`
	Genesis    string `json:"genesis"`
}

// EnrolEntry builds the node.enrol entry for a joining node. The entry is
// unsigned: the owner's signature comes from the signing request.
func EnrolEntry(o EnrolEntryOptions) (entry.Entry, error) {
	if o.Node == "" || o.Household == "" {
		return entry.Entry{}, errors.New("skein-node join: the enrolment needs a node and a household")
	}
	body := EnrolEntryBody{Node: o.Node, Tier: o.Tier, MinorUsed: o.MinorUsed, EnrolledBy: o.Owner, Genesis: ""}
	if len(o.Parents) > 0 {
		body.Genesis = o.Parents[0]
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return entry.Entry{}, err
	}
	parents := append([]string(nil), o.Parents...)
	if parents == nil {
		parents = []string{}
	}
	return entry.Entry{
		V:          1,
		Kind:       KindNodeEnrol,
		Household:  o.Household,
		Signer:     entry.Signer{Kind: entry.SignerNode, ID: o.Node},
		SignerSeq:  1,
		Parents:    parents,
		Body:       raw,
		Admission:  &entry.Admission{Node: o.Node, Parents: append([]string(nil), parents...)},
		Signatures: []entry.Signature{},
	}, nil
}

// quorumWarning is the plan 4.7 warning: a setup must not end with an even
// quorum size. It is empty when the resulting set is odd or unknown.
func quorumWarning(hh Household, o Options) string {
	set := append([]string(nil), hh.Quorum...)
	if !contains(set, o.Node) {
		set = append(set, o.Node)
	}
	if !fold.EvenSizeWarning(set) {
		return ""
	}
	return fmt.Sprintf("skein-node join: warning: this household would have an even quorum of %d members; an even quorum can deadlock. Add one more node before relying on it.", len(set))
}

func contains(set []string, s string) bool {
	for _, x := range set {
		if x == s {
			return true
		}
	}
	return false
}

func stdoutOf(d Deps) io.Writer {
	if d.Stdout != nil {
		return d.Stdout
	}
	return io.Discard
}

func stderrOf(d Deps) io.Writer {
	if d.Stderr != nil {
		return d.Stderr
	}
	return io.Discard
}

// readLine reads one line, dropping the newline.
func readLine(r io.Reader) (string, error) {
	var buf []byte
	one := make([]byte, 1)
	for {
		n, err := r.Read(one)
		if n > 0 {
			if one[0] == '\n' {
				return string(buf), nil
			}
			buf = append(buf, one[0])
		}
		if err != nil {
			if len(buf) > 0 {
				return string(buf), nil
			}
			return "", err
		}
	}
}
