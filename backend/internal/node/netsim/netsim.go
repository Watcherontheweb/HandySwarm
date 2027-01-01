// Package netsim runs N complete nodes in one process for tests: every node has
// its own authlog.Log in its own temp directory, its own fold.Folder, its own
// checkpoint Writer, its own Admitter and its own skewable clock, and the nodes
// are connected by a message queue the test delivers by hand. Nothing here
// starts a goroutine, sleeps or reads the wall clock: delivery happens in the
// test goroutine and time moves only through netsim.Clocks.
package netsim

import (
	"crypto/ed25519"
	cryptorand "crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	mathrand "math/rand"
	"os"
	"path/filepath"
	"testing"

	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/genesis"
	"skeinworks/shim/internal/node/keystore"
)

// KindNodeEnrol is the entry kind netsim uses to enrol a node.
const KindNodeEnrol = "node.enrol"

// Errors of this package. Compare with errors.Is.
var (
	// ErrUnknownNode reports a node id this net does not hold.
	ErrUnknownNode = errors.New("netsim: unknown node")
	// ErrNoVerifier reports a net built without a fold verifier.
	ErrNoVerifier = errors.New("netsim: no fold verifier")
)

// Verifier is the fold verifier a netsim node uses. Slices that need a specific
// verifier set it with Net.SetVerifier before the nodes are built.
type Verifier interface {
	Authorize(st *fold.State, e entry.Entry) error
}

// permissiveVerifier accepts every entry. It is the default so that a net can be
// built without wiring a whole verifier; tests that exercise refusals inject
// their own.
type permissiveVerifier struct{}

// Authorize accepts every entry.
func (permissiveVerifier) Authorize(*fold.State, entry.Entry) error { return nil }

// Node is one complete node of a Net.
type Node struct {
	ID       string
	Dir      string
	Log      *authlog.Log
	Folder   *fold.Folder
	Admitter *authlog.Admitter
	Writer   *authlog.Writer
	NodeKey  ed25519.PrivateKey
	NodePub  ed25519.PublicKey
	Clock    *Clock

	sleeping    bool
	drops       []dropRule
	received    []Item
	refusals    []error
	checkpoints []Item
}

// Sleeping reports whether the node is asleep: a sleeping node neither sends
// nor receives, and nothing is lost while it does.
func (nd *Node) Sleeping() bool { return nd.sleeping }

// Received returns every item the node has been handed.
func (nd *Node) Received() []Item { return append([]Item(nil), nd.received...) }

// Refusals returns the errors the fold returned for entries added to this node.
func (nd *Node) Refusals() []error { return append([]error(nil), nd.refusals...) }

// Hash returns the hash of the node's folded state.
func (nd *Node) Hash() (string, error) {
	if nd.Folder == nil {
		return "", ErrNoVerifier
	}
	return nd.Folder.State().Hash()
}

// dropRule withholds items between two nodes while it matches.
type dropRule struct {
	from   string
	to     string
	filter func(Item) bool
}

func (r dropRule) matches(it Item) bool {
	if r.from != "" && r.from != it.From {
		return false
	}
	if r.to != "" && r.to != it.To {
		return false
	}
	return r.filter == nil || r.filter(it)
}

// pending is one item waiting in the queue, in the order it was queued.
type pending struct {
	item Item
}

// Net is a set of nodes connected by a hand-delivered queue.
type Net struct {
	t          testing.TB
	clocks     *Clocks
	nodes      map[string]*Node
	order      []string
	queue      []pending
	groups     map[string]string
	transport  Transport
	verifier   Verifier
	projection func(*fold.State) string

	household string
	owner     entry.Signer
	ownerPriv ed25519.PrivateKey
	sheetPriv ed25519.PrivateKey
	sheetPub  ed25519.PublicKey
}

// NewNet builds a net of complete nodes, one per id, each with its own log in
// its own temp directory, and writes the same genesis entry into every log.
func NewNet(t testing.TB, ids ...string) *Net {
	t.Helper()
	if len(ids) == 0 {
		t.Fatal("netsim: a net needs at least one node")
	}
	n := &Net{
		t:         t,
		clocks:    NewClocks(ids...),
		nodes:     map[string]*Node{},
		order:     append([]string(nil), ids...),
		groups:    map[string]string{},
		transport: DirectTransport{},
		verifier:  permissiveVerifier{},
	}
	n.ownerPriv, n.sheetPriv = newKeys(t)
	n.sheetPub = n.sheetPriv.Public().(ed25519.PublicKey)
	n.household = newHousehold(t)
	n.owner = entry.Signer{Kind: entry.SignerCredential, ID: "owner-1"}

	for _, id := range ids {
		nd := n.newNode(t, id)
		n.nodes[id] = nd
	}
	n.writeGenesis(t)
	return n
}

// stateDir returns a private directory for one node's log. The directory is
// created under the test's temp root, symlink-resolved and set to mode 0700,
// because keystore.Open refuses a state directory that is a symlink or that is
// not private to this user. The temp root itself is kept as a fallback.
func (n *Net) stateDir(t testing.TB, id string) string {
	t.Helper()
	root := t.TempDir()
	var lastErr error
	for _, cand := range []string{filepath.Join(root, id), root} {
		if err := os.MkdirAll(cand, 0o700); err != nil {
			lastErr = err
			continue
		}
		if resolved, err := filepath.EvalSymlinks(cand); err == nil {
			cand = resolved
		}
		if err := os.Chmod(cand, 0o700); err != nil {
			lastErr = err
			continue
		}
		if _, err := keystore.Open(cand); err != nil {
			lastErr = err
			continue
		}
		return cand
	}
	t.Fatalf("netsim: no usable state directory for %s: %v", id, lastErr)
	return ""
}

func (n *Net) newNode(t testing.TB, id string) *Node {
	t.Helper()
	dir := n.stateDir(t, id)
	ks, err := keystore.Open(dir)
	if err != nil {
		t.Fatalf("netsim: keystore for %s: %v", id, err)
	}
	if _, err := ks.CreateNodeKey(); err != nil {
		t.Fatalf("netsim: node key for %s: %v", id, err)
	}
	priv, err := ks.LoadNodeKey()
	if err != nil {
		t.Fatalf("netsim: load node key for %s: %v", id, err)
	}
	clk := n.clocks.Node(id)
	log, err := authlog.OpenWithClock(dir, clk.Now)
	if err != nil {
		t.Fatalf("netsim: log for %s: %v", id, err)
	}
	t.Cleanup(func() { log.Close() })
	nd := &Node{
		ID:       id,
		Dir:      ks.Dir(),
		Log:      log,
		NodeKey:  priv,
		NodePub:  priv.Public().(ed25519.PublicKey),
		Clock:    clk,
		Admitter: &authlog.Admitter{Log: log, NodeKey: priv, Node: id},
		Writer:   &authlog.Writer{Log: log, Household: n.household, Node: id, Quorum: append([]string(nil), n.order...), NodeKey: priv, Clock: clk.Now, TimeSynced: func() bool { return true }},
	}
	if n.verifier != nil {
		nd.Folder = fold.NewFolder(n.verifier.(fold.Verifier))
	}
	return nd
}

// SetVerifier sets the fold verifier every node uses. It must be called before
// the nodes are built; a net built without a verifier has no folders.
func (n *Net) SetVerifier(v Verifier) { n.verifier = v }

// SetTransport replaces the transport. G3-12 uses it to move entries through
// authsync instead of copying stored entries.
func (n *Net) SetTransport(tr Transport) {
	if tr != nil {
		n.transport = tr
	}
}

// SetProjection sets the optional projection hash hook used by ThreeNode.
func (n *Net) SetProjection(f func(*fold.State) string) { n.projection = f }

// Clocks returns the net's clocks.
func (n *Net) Clocks() *Clocks { return n.clocks }

// Node returns the node with this id, or an ErrUnknownNode error.
func (n *Net) Node(id string) (*Node, error) { return n.node(id) }

func (n *Net) node(id string) (*Node, error) {
	nd, ok := n.nodes[id]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnknownNode, id)
	}
	return nd, nil
}

// IDs returns the node ids in the order they were given.
func (n *Net) IDs() []string { return append([]string(nil), n.order...) }

// Household returns the household id every node shares.
func (n *Net) Household() string { return n.household }

// Owner returns the owner credential signer.
func (n *Net) Owner() entry.Signer { return n.owner }

// Admit issues a ticket on node, fills the entry's admission block from it,
// countersigns with the node's key, appends the entry to the node's log and
// queues it for every other node. Delivery still waits for Deliver.
func (n *Net) Admit(id string, e entry.Entry) (authlog.Ticket, entry.Signature, error) {
	nd, err := n.node(id)
	if err != nil {
		return authlog.Ticket{}, entry.Signature{}, err
	}
	tk, err := nd.Admitter.IssueTicket()
	if err != nil {
		return authlog.Ticket{}, entry.Signature{}, err
	}
	e.Admission = &entry.Admission{
		Node:          tk.Node,
		Parents:       tk.Parents,
		CheckpointSeq: tk.CheckpointSeq,
		Nonce:         tk.Nonce,
	}
	sig, err := nd.Admitter.Countersign(e)
	if err != nil {
		return tk, entry.Signature{}, err
	}
	e.Signatures = append(e.Signatures, sig)
	if _, err := nd.Log.Append(e); err != nil {
		return tk, sig, err
	}
	if nd.Folder != nil {
		if _, err := nd.Folder.Add(e); err != nil {
			nd.refusals = append(nd.refusals, err)
		}
	}
	for _, other := range n.order {
		if other == id {
			continue
		}
		n.queue = append(n.queue, pending{item: Item{Kind: ItemEntry, From: id, To: other, Entry: e}})
	}
	return tk, sig, nil
}

// Checkpoint saves a checkpoint on node with the given nonce and queues it for
// every other node.
func (n *Net) Checkpoint(id, nonce string) (authlog.Checkpoint, error) {
	nd, err := n.node(id)
	if err != nil {
		return authlog.Checkpoint{}, err
	}
	cp, err := nd.Writer.Next(nonce)
	if err != nil {
		return authlog.Checkpoint{}, err
	}
	nd.checkpoints = append(nd.checkpoints, Item{Kind: ItemCheckpoint, From: id, To: id, Checkpoint: cp})
	for _, other := range n.order {
		if other == id {
			continue
		}
		n.queue = append(n.queue, pending{item: Item{Kind: ItemCheckpoint, From: id, To: other, Checkpoint: cp}})
	}
	return cp, nil
}

// Send queues an item from one node to another. Delivery waits for Deliver.
func (n *Net) Send(from, to string, item Item) error {
	if _, err := n.node(from); err != nil {
		return err
	}
	if _, err := n.node(to); err != nil {
		return err
	}
	item.From, item.To = from, to
	n.queue = append(n.queue, pending{item: item})
	return nil
}

// Deliver hands at most n waiting items to their destinations, in the order
// they were queued. Items whose source or destination is asleep, that cross a
// partition or that match a drop rule stay waiting: nothing is lost.
func (n *Net) Deliver(count int) error {
	var last error
	for i := 0; i < len(n.queue) && count > 0; {
		it := n.queue[i].item
		if !n.passes(it) {
			i++
			continue
		}
		if err := n.transport.Deliver(n, it); err != nil {
			last = err
			i++
			continue
		}
		n.queue = append(n.queue[:i], n.queue[i+1:]...)
		count--
	}
	return last
}

// DeliverAll hands every waiting item that passes the rules to its destination.
func (n *Net) DeliverAll() error { return n.Deliver(len(n.queue)) }

// DeliverShuffled hands every waiting item in an order seeded by seed, so that
// three runs with three seeds try three arrival orders.
func (n *Net) DeliverShuffled(seed int64) error {
	r := mathrand.New(mathrand.NewSource(seed))
	perm := r.Perm(len(n.queue))
	out := make([]pending, 0, len(n.queue))
	for _, i := range perm {
		out = append(out, n.queue[i])
	}
	n.queue = out
	return n.DeliverAll()
}

// Pending returns the number of items still waiting.
func (n *Net) Pending() int { return len(n.queue) }

func (n *Net) passes(it Item) bool {
	src, err := n.node(it.From)
	if err != nil {
		return false
	}
	dst, err := n.node(it.To)
	if err != nil {
		return false
	}
	if src.sleeping || dst.sleeping {
		return false
	}
	if g := n.groups[it.From]; g != "" && g != n.groups[it.To] {
		return false
	}
	for _, r := range dst.drops {
		if r.matches(it) {
			return false
		}
	}
	return true
}

// Sleep stops a node: it neither sends nor receives until Wake.
func (n *Net) Sleep(id string) error {
	nd, err := n.node(id)
	if err != nil {
		return err
	}
	nd.sleeping = true
	return nil
}

// Wake lets a sleeping node receive and send again.
func (n *Net) Wake(id string) error {
	nd, err := n.node(id)
	if err != nil {
		return err
	}
	nd.sleeping = false
	return nil
}

// Partition splits the nodes into groups: items between two different groups
// wait until Heal.
func (n *Net) Partition(groups ...[]string) {
	n.groups = map[string]string{}
	for i, g := range groups {
		for _, id := range g {
			n.groups[id] = fmt.Sprintf("group-%d", i)
		}
	}
}

// Heal clears every partition.
func (n *Net) Heal() { n.groups = map[string]string{} }

// Drop withholds items from one node to another while filter matches; a nil
// filter withholds every item between the two. An empty from or to means any.
func (n *Net) Drop(from, to string, filter func(Item) bool) {
	for _, nd := range n.nodes {
		nd.drops = nil
	}
	if from == "" && to == "" {
		return
	}
	dst, err := n.node(to)
	if err != nil {
		return
	}
	dst.drops = append(dst.drops, dropRule{from: from, to: to, filter: filter})
}

// writeGenesis builds the household's genesis entry once and appends it to
// every node's log and fold.
func (n *Net) writeGenesis(t testing.TB) {
	t.Helper()
	first := n.nodes[n.order[0]]
	body := genesis.Body{
		Household: n.household,
		Owner:     genesis.Principal{ID: n.owner.ID},
		OwnerCredential: genesis.Credential{
			ID:      n.owner.ID,
			PubCOSE: []byte("netsim-owner-credential"),
			Alg:     -8,
		},
		FirstNode: genesis.NodeRef{Key: hex.EncodeToString(first.NodePub), Tier: genesis.TierTrusted},
		Quorum:    []string{hex.EncodeToString(first.NodePub)},
		Policy:    genesis.DefaultPolicy(),
		Mode:      genesis.ModeSolo,
		Sheet: genesis.SheetRef{
			Generation:   genesis.SheetGeneration,
			SignPub:      n.sheetPub,
			AgeRecipient: []byte("netsim-age-recipient"),
		},
	}
	e, err := genesis.Build(body)
	if err != nil {
		t.Fatalf("netsim: genesis body: %v", err)
	}
	if err := entry.SignEd25519(&e, genesis.SheetSigner(body), n.sheetPriv); err != nil {
		t.Fatalf("netsim: genesis sheet signature: %v", err)
	}
	if err := entry.SignEd25519(&e, genesis.OwnerSigner(body), n.ownerPriv); err != nil {
		t.Fatalf("netsim: genesis owner signature: %v", err)
	}
	for _, id := range n.order {
		nd := n.nodes[id]
		if _, err := nd.Log.Append(e); err != nil {
			t.Fatalf("netsim: genesis append at %s: %v", id, err)
		}
		if nd.Folder != nil {
			if _, err := nd.Folder.Add(e); err != nil {
				t.Fatalf("netsim: genesis fold at %s: %v", id, err)
			}
		}
	}
}

// Enrol builds a node.enrol entry for id, signs it with the owner credential,
// admits it on the first node and queues it for every other node.
func (n *Net) Enrol(id string) (entry.Entry, error) {
	nd, err := n.node(id)
	if err != nil {
		return entry.Entry{}, err
	}
	body, err := json.Marshal(map[string]any{
		"node":        hex.EncodeToString(nd.NodePub),
		"tier":        "trusted",
		"enrolled_by": n.owner.ID,
	})
	if err != nil {
		return entry.Entry{}, err
	}
	e := entry.Entry{
		V:         1,
		Kind:      KindNodeEnrol,
		Household: n.household,
		Signer:    n.owner,
		SignerSeq: 2,
		Parents:   []string{},
		Body:      body,
	}
	if err := entry.SignEd25519(&e, n.owner, n.ownerPriv); err != nil {
		return entry.Entry{}, err
	}
	_, _, err = n.Admit(n.order[0], e)
	return e, err
}

// ThreeNode runs build three times with delivery seeds 1, 2 and 3 and asserts
// that on every run every node holds the same state hash and that the hash
// equals a rebuild of the stored log. The projection hook, when set, is
// compared the same way.
func ThreeNode(t *testing.T, build func(*Net)) {
	t.Helper()
	for _, seed := range []int64{1, 2, 3} {
		net := NewNet(t, "node-a", "node-b", "node-c")
		build(net)
		if err := net.DeliverShuffled(seed); err != nil {
			t.Fatalf("netsim: three-node seed %d: deliver: %v", seed, err)
		}
		var want string
		var wantProjection string
		for _, id := range net.IDs() {
			nd, err := net.Node(id)
			if err != nil {
				t.Fatalf("netsim: three-node seed %d: %v", seed, err)
			}
			got, err := nd.Hash()
			if err != nil {
				t.Fatalf("netsim: three-node seed %d: %s hash: %v", seed, id, err)
			}
			if want == "" {
				want = got
			} else if got != want {
				t.Fatalf("netsim: three-node seed %d: %s hash differs from the first node", seed, id)
			}
			if net.projection != nil && nd.Folder != nil {
				p := net.projection(nd.Folder.State())
				if wantProjection == "" {
					wantProjection = p
				} else if p != wantProjection {
					t.Fatalf("netsim: three-node seed %d: %s projection differs", seed, id)
				}
			}
		}
		entries, err := net.nodes[net.order[0]].Log.All()
		if err != nil {
			t.Fatalf("netsim: three-node seed %d: read log: %v", seed, err)
		}
		rebuilt, err := fold.Fold(entries, net.verifier.(fold.Verifier))
		if err != nil {
			t.Fatalf("netsim: three-node seed %d: rebuild: %v", seed, err)
		}
		rh, err := rebuilt.Hash()
		if err != nil {
			t.Fatalf("netsim: three-node seed %d: rebuild hash: %v", seed, err)
		}
		if rh != want {
			t.Fatalf("netsim: three-node seed %d: rebuild hash differs from the nodes", seed)
		}
	}
}

// newKeys returns a fresh owner key and a fresh sheet key. ed25519.GenerateKey
// returns the public key first, so the public halves are discarded here: the
// net keeps the private halves and derives the public ones from them.
func newKeys(t testing.TB) (ed25519.PrivateKey, ed25519.PrivateKey) {
	t.Helper()
	_, owner, err := ed25519.GenerateKey(cryptorand.Reader)
	if err != nil {
		t.Fatalf("netsim: owner key: %v", err)
	}
	_, sheet, err := ed25519.GenerateKey(cryptorand.Reader)
	if err != nil {
		t.Fatalf("netsim: sheet key: %v", err)
	}
	return owner, sheet
}

func newHousehold(t testing.TB) string {
	t.Helper()
	h := genesis.NewHousehold(cryptorand.Reader)
	if h == "" {
		t.Fatal("netsim: household id is empty")
	}
	return h
}
