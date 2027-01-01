package dock

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
)

func sendTestHash(t *testing.T, body string) string {
	t.Helper()
	sum := sha256.Sum256([]byte(body))
	return hex.EncodeToString(sum[:])
}

type recordingSendPolicy struct {
	calls []SendAction
	dec   Decision
}

func (p *recordingSendPolicy) DecideSend(_ context.Context, _ string, act SendAction) Decision {
	p.calls = append(p.calls, act)
	return p.dec
}

func sendTestKeys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("key generation failed: %v", err)
	}
	return pub, priv
}

func sendTestAdminKey(pub ed25519.PublicKey) AdminKeyFunc {
	return func(principal string) (ed25519.PublicKey, bool) {
		if principal != "owner-1" {
			return nil, false
		}
		return pub, true
	}
}

// TestG3DockMessagingDefaultOff: a freshly built gate has no channel on and
// refuses a send on a channel nobody enabled.
func TestG3DockMessagingDefaultOff(t *testing.T) {
	policy := &recordingSendPolicy{dec: Decision{Allow: true, Signed: true}}
	g, err := NewChannels(ChannelsConfig{
		Proxy:  policy,
		Covers: func(string) bool { return true },
	})
	if err != nil {
		t.Fatalf("NewChannels: %v", err)
	}
	if err := g.Register("agent-1", "channel-1", "adapter-1"); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if g.Enabled("agent-1", "channel-1") {
		t.Fatal("a registered channel is on before any signed admin action")
	}
	if g.Enabled("agent-1", "channel-9") {
		t.Fatal("an unregistered channel reports as on")
	}
	rows := g.List()
	if len(rows) != 1 || rows[0].Enabled {
		t.Fatalf("the projection table is not empty by default: %+v", rows)
	}
	_, err = g.Send(context.Background(), "agent-1", "channel-1", OutboundMessage{
		To:       "agent-2",
		BodyHash: sendTestHash(t, "synthetic body"),
	})
	if !errors.Is(err, ErrChannelOff) {
		t.Fatalf("send on an off channel: got %v, want ErrChannelOff", err)
	}
	if len(policy.calls) != 0 {
		t.Fatalf("an off channel reached the send policy %d time(s)", len(policy.calls))
	}
}

// TestG3DockMessagingUnsignedEnableRefused: enabling without a signed admin
// action is refused and leaves the channel off.
func TestG3DockMessagingUnsignedEnableRefused(t *testing.T) {
	g, err := NewChannels(ChannelsConfig{
		Proxy:  &recordingSendPolicy{dec: Decision{Allow: true, Signed: true}},
		Covers: func(string) bool { return true },
	})
	if err != nil {
		t.Fatalf("NewChannels: %v", err)
	}
	if err := g.Register("agent-1", "channel-1", "adapter-1"); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := g.EnableChannel("owner-1", "agent-1", "channel-1", false); !errors.Is(err, ErrUnsignedEnable) {
		t.Fatalf("unsigned enable: got %v, want ErrUnsignedEnable", err)
	}
	if err := g.EnableChannel("", "agent-1", "channel-1", true); !errors.Is(err, ErrUnsignedEnable) {
		t.Fatalf("enable with no admin: got %v, want ErrUnsignedEnable", err)
	}
	if g.Enabled("agent-1", "channel-1") {
		t.Fatal("an unsigned enable turned the channel on")
	}
	if err := g.DisableChannel("owner-1", "agent-1", "channel-1", false); !errors.Is(err, ErrUnsignedEnable) {
		t.Fatalf("unsigned disable: got %v, want ErrUnsignedEnable", err)
	}
	if err := g.EnableChannel("owner-1", "unknown-agent", "channel-1", true); !errors.Is(err, ErrChannelUnknown) {
		t.Fatalf("enable of an unknown agent: got %v, want ErrChannelUnknown", err)
	}
}

// TestG3DockMessagingSendGoesThroughApproval: on an enabled channel every
// outbound message becomes a send action and waits on an approval card; only a
// signed admin approval delivers it.
func TestG3DockMessagingSendGoesThroughApproval(t *testing.T) {
	pub, priv := sendTestKeys(t)
	policy := &recordingSendPolicy{dec: Decision{Allow: false}}
	g, err := NewChannels(ChannelsConfig{
		Proxy:    policy,
		Covers:   func(string) bool { return true },
		AdminKey: sendTestAdminKey(pub),
	})
	if err != nil {
		t.Fatalf("NewChannels: %v", err)
	}
	if err := g.Register("agent-1", "channel-1", "adapter-1"); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := g.EnableChannel("owner-1", "agent-1", "channel-1", true); err != nil {
		t.Fatalf("EnableChannel: %v", err)
	}
	body := sendTestHash(t, "synthetic body")
	res, err := g.Send(context.Background(), "agent-1", "channel-1", OutboundMessage{To: "agent-2", BodyHash: body})
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if res.Delivered {
		t.Fatal("an unsigned decision delivered the message")
	}
	if len(policy.calls) != 1 {
		t.Fatalf("the send policy saw %d action(s), want 1", len(policy.calls))
	}
	act := policy.calls[0]
	if act.Kind != SendActionKind || act.Agent != "agent-1" || act.Channel != "channel-1" ||
		act.Adapter != "adapter-1" || act.To != "agent-2" || act.BodyHash != body {
		t.Fatalf("the send action is wrong: %+v", act)
	}
	pending := g.Pending()
	if len(pending) != 1 || pending[0].ID != res.CardID {
		t.Fatalf("no approval card is pending: %+v", pending)
	}
	if pending[0].BodyHash != body {
		t.Fatal("the card carries the wrong body digest")
	}
	_, otherPriv := sendTestKeys(t)
	bad, err := SignSendApproval(otherPriv, pending[0], "owner-1")
	if err != nil {
		t.Fatalf("SignSendApproval: %v", err)
	}
	if _, err := g.Approve("owner-1", bad); !errors.Is(err, ErrBadApproval) {
		t.Fatalf("approval by an unknown admin: got %v, want ErrBadApproval", err)
	}
	if _, err := g.Approve("owner-1", SendApproval{CardID: pending[0].ID, Sig: make([]byte, ed25519.SignatureSize)}); !errors.Is(err, ErrBadApproval) {
		t.Fatalf("approval with a bad signature: got %v, want ErrBadApproval", err)
	}
	ap, err := SignSendApproval(priv, pending[0], "owner-1")
	if err != nil {
		t.Fatalf("SignSendApproval: %v", err)
	}
	approved, err := g.Approve("owner-1", ap)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	if !approved.Delivered || !approved.Decision.Lifts() {
		t.Fatalf("a signed approval did not lift the send: %+v", approved)
	}
	if len(g.Pending()) != 0 {
		t.Fatal("the card is still pending after approval")
	}
	if _, err := g.Approve("owner-1", ap); !errors.Is(err, ErrNoPendingCard) {
		t.Fatalf("replaying an approval: got %v, want ErrNoPendingCard", err)
	}
	journal := g.Journal()
	if len(journal) != 2 || journal[0].Delivered || !journal[1].Delivered {
		t.Fatalf("the journal is wrong: %+v", journal)
	}
}

// TestG3DockMessagingUncoveredSendPathRefused: a channel cannot be enabled for
// an adapter whose send path the hook does not cover, and with no hook installed
// nothing is covered.
func TestG3DockMessagingUncoveredSendPathRefused(t *testing.T) {
	policy := &recordingSendPolicy{dec: Decision{Allow: true, Signed: true}}
	g, err := NewChannels(ChannelsConfig{
		Proxy: policy,
		Covers: func(adapter string) bool {
			return adapter == "adapter-1"
		},
	})
	if err != nil {
		t.Fatalf("NewChannels: %v", err)
	}
	if g.HookCovers("adapter-2") {
		t.Fatal("the hook covers an adapter it does not list")
	}
	if err := g.Register("agent-1", "channel-1", "adapter-2"); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := g.EnableChannel("owner-1", "agent-1", "channel-1", true); !errors.Is(err, ErrSendPathUncovered) {
		t.Fatalf("enable on an uncovered adapter: got %v, want ErrSendPathUncovered", err)
	}
	if g.Enabled("agent-1", "channel-1") {
		t.Fatal("an uncovered adapter turned the channel on")
	}
	if err := g.Register("agent-1", "channel-2", "adapter-1"); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := g.EnableChannel("owner-1", "agent-1", "channel-2", true); err != nil {
		t.Fatalf("EnableChannel on a covered adapter: %v", err)
	}
	if err := g.EnableChannel("owner-1", "agent-1", "channel-2", true); !errors.Is(err, ErrChannelEnabled) {
		t.Fatalf("double enable: got %v, want ErrChannelEnabled", err)
	}

	bare, err := NewChannels(ChannelsConfig{})
	if err != nil {
		t.Fatalf("NewChannels: %v", err)
	}
	if bare.HookCovers("adapter-1") {
		t.Fatal("a gate with no hook covers an adapter")
	}
	if err := bare.Register("agent-1", "channel-1", "adapter-1"); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := bare.EnableChannel("owner-1", "agent-1", "channel-1", true); !errors.Is(err, ErrSendPathUncovered) {
		t.Fatalf("enable with no hook: got %v, want ErrSendPathUncovered", err)
	}

	nopolicy, err := NewChannels(ChannelsConfig{Covers: func(string) bool { return true }})
	if err != nil {
		t.Fatalf("NewChannels: %v", err)
	}
	if err := nopolicy.Register("agent-1", "channel-1", "adapter-1"); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := nopolicy.EnableChannel("owner-1", "agent-1", "channel-1", true); err != nil {
		t.Fatalf("EnableChannel: %v", err)
	}
	if _, err := nopolicy.Send(context.Background(), "agent-1", "channel-1", OutboundMessage{
		To:       "agent-2",
		BodyHash: sendTestHash(t, "synthetic body"),
	}); !errors.Is(err, ErrNoSendPolicy) {
		t.Fatalf("send with no policy: got %v, want ErrNoSendPolicy", err)
	}
}

// TestG3DockMessagingBadMessageRefused: an incomplete outbound message is
// refused before it reaches the send policy.
func TestG3DockMessagingBadMessageRefused(t *testing.T) {
	policy := &recordingSendPolicy{dec: Decision{Allow: true, Signed: true}}
	g, err := NewChannels(ChannelsConfig{
		Proxy:  policy,
		Covers: func(string) bool { return true },
	})
	if err != nil {
		t.Fatalf("NewChannels: %v", err)
	}
	if err := g.Register("agent-1", "channel-1", "adapter-1"); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := g.EnableChannel("owner-1", "agent-1", "channel-1", true); err != nil {
		t.Fatalf("EnableChannel: %v", err)
	}
	good := sendTestHash(t, "synthetic body")
	cases := []OutboundMessage{
		{To: "", BodyHash: good},
		{To: "agent-2", BodyHash: ""},
		{To: "agent-2", BodyHash: "not-a-digest"},
	}
	for i, msg := range cases {
		if _, err := g.Send(context.Background(), "agent-1", "channel-1", msg); !errors.Is(err, ErrBadOutboundMessage) {
			t.Fatalf("case %d: got %v, want ErrBadOutboundMessage", i, err)
		}
	}
	if len(policy.calls) != 0 {
		t.Fatalf("a bad message reached the send policy %d time(s)", len(policy.calls))
	}
}
