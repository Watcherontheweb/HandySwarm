package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"skeinworks/shim/internal/node/authsync"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/joincmd"
)

// runJoin runs the join subcommand (internal/node/joincmd) on the process's own
// streams. Exit codes: 0 for success, 2 for a refusal (bad genesis, wrong
// genesis, no auth key, peer down, embedded node not built in), 1 for any other
// error. Nothing printed carries a key, a code or a token.
func runJoin(args []string) int { return runJoinTo(args, os.Stdout, os.Stderr) }

// runJoinTo is the testable core of runJoin: every stream it writes is given.
func runJoinTo(args []string, stdout, stderr io.Writer) int {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	fs := flag.NewFlagSet("join", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		genesis     string
		peer        string
		node        string
		tier        string
		minorUsed   bool
		fromGUI     bool
		signingHost string
		scheme      string
	)
	fs.StringVar(&genesis, "genesis", "", "the household's genesis hash, as 256 bits of base32 or as a join QR payload (required)")
	fs.StringVar(&peer, "peer", "", "the peer to pull the log from (required)")
	fs.StringVar(&node, "node", "", "this machine's node id (required)")
	fs.StringVar(&tier, "tier", "", "device tier: trusted or shared; empty means a minor-used node")
	fs.BoolVar(&minorUsed, "minor-used", false, "this node is used by a minor and needs no auth key")
	fs.BoolVar(&fromGUI, "from-gui", false, "started from the GUI window: the owner's signing request opens as a popup")
	fs.StringVar(&signingHost, "signing-host", "", "the household's signing hostname")
	fs.StringVar(&scheme, "scheme", "", "the signing hostname's scheme")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if genesis == "" || peer == "" || node == "" || fs.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: skein-node join -genesis <hash> -peer <addr> -node <id> [-tier trusted|shared] [-minor-used] [-from-gui] [-signing-host <name>]")
		return 2
	}
	if _, err := joincmd.ParseGenesis(genesis); err != nil {
		fmt.Fprintln(stderr, "skein-node join:", err)
		return 2
	}
	if scheme == "" {
		scheme = signingSchemeFor(signingHost)
	}
	d := joincmd.Deps{
		Options: joincmd.Options{
			Genesis:       genesis,
			Peer:          peer,
			Node:          node,
			Tier:          tier,
			MinorUsed:     minorUsed,
			FromGUI:       fromGUI,
			SigningHost:   signingHost,
			SigningScheme: scheme,
		},
		Context: context.Background(),
		Stdin:   os.Stdin,
		Stdout:  stdout,
		Stderr:  stderr,
		Peer:    newJoinPeer(peer),
		Node:    newJoinNode(),
		Enrol:   newJoinEnrollerTo(signingHost, scheme, fromGUI, stdout),
	}
	if _, err := joincmd.Run(d); err != nil {
		switch {
		case errors.Is(err, joincmd.ErrBadGenesis),
			errors.Is(err, joincmd.ErrWrongGenesis),
			errors.Is(err, joincmd.ErrNoGenesis),
			errors.Is(err, joincmd.ErrLogBroken),
			errors.Is(err, joincmd.ErrPeer),
			errors.Is(err, joincmd.ErrAuthKeyMissing),
			errors.Is(err, joincmd.ErrAuthKeyRefused),
			errors.Is(err, joincmd.ErrEnrolment),
			errors.Is(err, joincmd.ErrNoOwner):
			fmt.Fprintln(stderr, "skein-node join:", err)
			return 2
		}
		fmt.Fprintf(stderr, "skein-node join: %v\n", err)
		return 1
	}
	return 0
}

// joinPeer is the authsync client behind joincmd.Peer.
type joinPeer struct{ c *authsync.Client }

func newJoinPeer(addr string) joincmd.Peer {
	c, err := authsync.NewClient(authsync.Config{BaseURL: addr})
	if err != nil {
		return joinPeer{}
	}
	return joinPeer{c: c}
}

func (p joinPeer) Heads(ctx context.Context) ([]string, error) {
	if p.c == nil {
		return nil, errors.New("skein-node join: no peer")
	}
	r, err := p.c.Heads(ctx)
	if err != nil {
		return nil, err
	}
	return r.Heads, nil
}

func (p joinPeer) Entry(ctx context.Context, hash string) (entry.Entry, error) {
	if p.c == nil {
		return entry.Entry{}, errors.New("skein-node join: no peer")
	}
	return p.c.Entry(ctx, hash)
}

// joinNode is the embedded signing node behind joincmd.Node. The default build
// has no tailnet node, so it refuses; the devnode and tsnet builds supply one.
type joinNode struct{}

func newJoinNode() joincmd.Node { return joinNode{} }

func (joinNode) Identity() ([]byte, bool) { return nil, false }

func (joinNode) Up(promptAuthKey func() (string, error)) ([]byte, error) {
	return nil, errors.New("skein-node join: the embedded tailnet node is not built into this binary")
}

func (joinNode) Start(context.Context) error { return nil }
func (joinNode) Close() error                { return nil }

// joinEnroller opens the owner's signing request. From the GUI it opens as the
// FX9 popup and the GUI window itself never navigates; from a terminal it prints
// a link to a standalone signing page. The link carries the enrolment entry
// hash only: never a key, a code or a token.
type joinEnroller struct {
	host    string
	scheme  string
	fromGUI bool
	out     io.Writer
}

func newJoinEnrollerTo(host, scheme string, fromGUI bool, out io.Writer) joincmd.Enroller {
	if out == nil {
		out = io.Discard
	}
	return joinEnroller{host: host, scheme: scheme, fromGUI: fromGUI, out: out}
}

func (e joinEnroller) OpenEnrolment(_ context.Context, req joincmd.EnrolRequest) (joincmd.EnrolTicket, error) {
	if e.host == "" {
		return joincmd.EnrolTicket{}, errors.New("skein-node join: no signing hostname is configured")
	}
	tk := joincmd.EnrolTicket{
		EntryHash: req.EntryHash,
		Pending:   !req.Solo,
		Applied:   req.Solo,
		Popup:     e.fromGUI,
	}
	if e.fromGUI {
		return tk, nil
	}
	link := e.scheme + "://" + e.host + "/join/" + req.EntryHash
	tk.SigningURL = link
	fmt.Fprintf(e.out, "skein-node join: open this link on a signing device: %s\n", link)
	return tk, nil
}
