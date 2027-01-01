// Package dock: agent messaging channels (Gate 11, G11-14).
//
// An agent's own messaging channel is off by default (proposed default docking,
// open question O4). A channel is turned on only by a signed admin action, and
// only for an adapter whose send path the Hermes hook covers (open question O7,
// represented here as HookCovers). Once a channel is on, every outbound message
// is handed to the send policy as a send action and waits on an approval card;
// nothing is approved by a timer, by the agent or by the server.
//
// The send policy is a seam: this file defines SendPolicy and the send action
// and card it works on, so the node can wire the PolicyProxy from the policy
// slice without this package reaching into it. No process is started, no socket
// is opened and no home directory is read here.
package dock

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"sync"
)

// SendActionKind is the action kind an outbound agent message becomes.
const SendActionKind = "send"

// SendCardVersion prefixes the approval preimage so a card from another domain
// can never be replayed as a send approval.
const SendCardVersion = "skein-agent-send-v1"

// SendMaxIDLen bounds an agent, channel, adapter or recipient id.
const SendMaxIDLen = 128

var (
	ErrChannelUnknown     = errors.New("dock: the agent has no such messaging channel")
	ErrChannelOff         = errors.New("dock: the messaging channel is off")
	ErrChannelEnabled     = errors.New("dock: the messaging channel is already enabled")
	ErrUnsignedEnable     = errors.New("dock: enabling a messaging channel needs a signed admin action")
	ErrSendPathUncovered  = errors.New("dock: the hook does not cover this adapter's send path")
	ErrBadChannelSpec     = errors.New("dock: the channel spec is incomplete")
	ErrBadOutboundMessage = errors.New("dock: the outbound message is incomplete")
	ErrNoSendPolicy       = errors.New("dock: no send policy is installed")
	ErrNoPendingCard      = errors.New("dock: no approval card is pending for this send")
	ErrBadApproval        = errors.New("dock: the approval is not signed by a known admin")
)

// OutboundMessage is one message an agent wants to put on its own channel.
// The body travels as a digest only: a plaintext body never reaches a log, an
// error string or this package's records.
type OutboundMessage struct {
	To       string
	BodyHash string
}

// Valid reports whether the message is complete and well formed.
func (m OutboundMessage) Valid() bool {
	return validSendID(m.To) == nil && validSendHash(m.BodyHash) == nil
}

// SendAction is the send action the policy proxy decides on.
type SendAction struct {
	Kind     string
	Agent    string
	Channel  string
	Adapter  string
	To       string
	BodyHash string
}

// NewSendAction builds the send action for msg on the agent's channel.
func NewSendAction(agent, channel, adapter string, msg OutboundMessage) SendAction {
	return SendAction{
		Kind:     SendActionKind,
		Agent:    agent,
		Channel:  channel,
		Adapter:  adapter,
		To:       msg.To,
		BodyHash: msg.BodyHash,
	}
}

// SigningBytes is the canonical byte string the action is decided and hashed on.
func (a SendAction) SigningBytes() []byte {
	var b []byte
	b = appendSendField(b, SendCardVersion)
	b = appendSendField(b, a.Kind)
	b = appendSendField(b, a.Agent)
	b = appendSendField(b, a.Channel)
	b = appendSendField(b, a.Adapter)
	b = appendSendField(b, a.To)
	b = appendSendField(b, a.BodyHash)
	return b
}

// SendCard is the approval card an outbound message waits on.
type SendCard struct {
	ID       string
	Agent    string
	Channel  string
	Adapter  string
	To       string
	BodyHash string
	Seq      uint64
}

// SendApproval is a principal's ed25519 approval of a send card.
type SendApproval struct {
	CardID string
	Sig    []byte
}

// SendPolicy is the seam the node wires to the policy proxy. DecideSend is
// called for every outbound message on an enabled channel; a decision only
// lifts when it is allowed and signed.
type SendPolicy interface {
	DecideSend(ctx context.Context, agentID string, act SendAction) Decision
}

// AdminKeyFunc returns the ed25519 public key of an approving admin.
type AdminKeyFunc func(principal string) (ed25519.PublicKey, bool)

// ChannelsConfig builds a Channels gate. A nil Covers hook covers nothing and
// a nil Proxy refuses every send: the default is deny.
type ChannelsConfig struct {
	Proxy    SendPolicy
	Covers   func(adapter string) bool
	AdminKey AdminKeyFunc
}

// ChannelStatus is the projection row of one registered channel.
type ChannelStatus struct {
	Agent   string
	Channel string
	Adapter string
	Enabled bool
	Admin   string
}

// SendRecord is one outbound message the gate saw. It carries the body digest
// only, never the body.
type SendRecord struct {
	Agent     string
	Channel   string
	To        string
	BodyHash  string
	CardID    string
	Delivered bool
}

// SendResult is what the gate decided about one outbound message.
type SendResult struct {
	Delivered bool
	CardID    string
	Decision  Decision
}

// Channels holds the agents' own messaging channels. Every channel starts off.
type Channels struct {
	mu      sync.Mutex
	proxy   SendPolicy
	covers  func(adapter string) bool
	admin   AdminKeyFunc
	chans   map[string]*channelRecord
	order   []string
	pending map[string]SendCard
	seen    map[string]bool
	journal []SendRecord
	seq     uint64
}

type channelRecord struct {
	agent   string
	channel string
	adapter string
	enabled bool
	admin   string
}

// NewChannels builds the channel gate. Nothing is enabled by it and no send is
// allowed by it: a gate built without a send policy refuses every send.
func NewChannels(cfg ChannelsConfig) (*Channels, error) {
	return &Channels{
		proxy:   cfg.Proxy,
		covers:  cfg.Covers,
		admin:   cfg.AdminKey,
		chans:   map[string]*channelRecord{},
		pending: map[string]SendCard{},
		seen:    map[string]bool{},
	}, nil
}

// Register binds a channel of an agent to the adapter that would carry it. The
// channel stays off until EnableChannel takes a signed admin action.
func (c *Channels) Register(agent, channel, adapter string) error {
	if c == nil {
		return ErrChannelUnknown
	}
	if validSendID(agent) != nil || validSendID(channel) != nil || validSendID(adapter) != nil {
		return ErrBadChannelSpec
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	k := channelKey(agent, channel)
	if _, dup := c.chans[k]; dup {
		return ErrChannelEnabled
	}
	c.chans[k] = &channelRecord{agent: agent, channel: channel, adapter: adapter}
	c.order = append(c.order, k)
	return nil
}

// EnableChannel turns one channel on. It refuses an unsigned action and refuses
// an adapter whose send path the hook does not cover.
func (c *Channels) EnableChannel(admin, agent, channel string, signedAdmin bool) error {
	if c == nil {
		return ErrChannelUnknown
	}
	if !signedAdmin || strings.TrimSpace(admin) == "" {
		return ErrUnsignedEnable
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	rec, ok := c.chans[channelKey(agent, channel)]
	if !ok {
		return ErrChannelUnknown
	}
	if !c.HookCovers(rec.adapter) {
		return ErrSendPathUncovered
	}
	if rec.enabled {
		return ErrChannelEnabled
	}
	rec.enabled = true
	rec.admin = admin
	return nil
}

// DisableChannel turns one channel back off. It also needs a signed admin
// action, so a channel can never be closed by an agent or by a timer.
func (c *Channels) DisableChannel(admin, agent, channel string, signedAdmin bool) error {
	if c == nil {
		return ErrChannelUnknown
	}
	if !signedAdmin || strings.TrimSpace(admin) == "" {
		return ErrUnsignedEnable
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	rec, ok := c.chans[channelKey(agent, channel)]
	if !ok {
		return ErrChannelUnknown
	}
	rec.enabled = false
	rec.admin = ""
	return nil
}

// HookCovers reports whether the Hermes send path hook covers an adapter. With
// no hook installed it covers nothing.
func (c *Channels) HookCovers(adapter string) bool {
	if c == nil || c.covers == nil {
		return false
	}
	return c.covers(adapter)
}

// Enabled reports whether a channel is on. An unregistered channel is off.
func (c *Channels) Enabled(agent, channel string) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	rec, ok := c.chans[channelKey(agent, channel)]
	return ok && rec.enabled
}

// List is the projection table of registered channels, in registration order.
func (c *Channels) List() []ChannelStatus {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]ChannelStatus, 0, len(c.order))
	for _, k := range c.order {
		rec := c.chans[k]
		out = append(out, ChannelStatus{
			Agent:   rec.agent,
			Channel: rec.channel,
			Adapter: rec.adapter,
			Enabled: rec.enabled,
			Admin:   rec.admin,
		})
	}
	return out
}

// Pending lists the approval cards waiting on an outbound message.
func (c *Channels) Pending() []SendCard {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]SendCard, 0, len(c.pending))
	for _, card := range c.pending {
		out = append(out, card)
	}
	sortSendCards(out)
	return out
}

// Journal lists the outbound messages the gate saw, oldest first.
func (c *Channels) Journal() []SendRecord {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]SendRecord(nil), c.journal...)
}

// Send puts one outbound message through the send policy. The channel must be
// enabled; the message is only delivered when the decision lifts, that is when
// it is allowed and signed. Otherwise an approval card is left pending. With no
// send policy installed the send is refused and nothing is delivered.
func (c *Channels) Send(ctx context.Context, agent, channel string, msg OutboundMessage) (SendResult, error) {
	if c == nil {
		return SendResult{}, ErrChannelUnknown
	}
	if validSendID(agent) != nil || validSendID(channel) != nil {
		return SendResult{}, ErrBadChannelSpec
	}
	if !msg.Valid() {
		return SendResult{}, ErrBadOutboundMessage
	}
	c.mu.Lock()
	rec, ok := c.chans[channelKey(agent, channel)]
	if !ok {
		c.mu.Unlock()
		return SendResult{}, ErrChannelUnknown
	}
	if !rec.enabled {
		c.mu.Unlock()
		return SendResult{}, ErrChannelOff
	}
	adapter := rec.adapter
	proxy := c.proxy
	c.mu.Unlock()

	if proxy == nil {
		return SendResult{}, ErrNoSendPolicy
	}

	c.mu.Lock()
	c.seq++
	seq := c.seq
	c.mu.Unlock()

	act := NewSendAction(agent, channel, adapter, msg)
	dec := proxy.DecideSend(ctx, agent, act)
	if dec.Lifts() {
		c.note(SendRecord{
			Agent:     agent,
			Channel:   channel,
			To:        msg.To,
			BodyHash:  msg.BodyHash,
			Delivered: true,
		})
		return SendResult{Delivered: true, Decision: dec}, nil
	}

	card := SendCard{
		ID:       sendCardID(act, seq),
		Agent:    agent,
		Channel:  channel,
		Adapter:  adapter,
		To:       msg.To,
		BodyHash: msg.BodyHash,
		Seq:      seq,
	}
	c.mu.Lock()
	c.pending[card.ID] = card
	c.note(SendRecord{
		Agent:    agent,
		Channel:  channel,
		To:       msg.To,
		BodyHash: msg.BodyHash,
		CardID:   card.ID,
	})
	c.mu.Unlock()
	return SendResult{CardID: card.ID, Decision: dec}, nil
}

// Approve lifts a pending card with a signed approval. Only a known admin's
// ed25519 signature over the card preimage lifts it.
func (c *Channels) Approve(principal string, ap SendApproval) (SendResult, error) {
	if c == nil {
		return SendResult{}, ErrChannelUnknown
	}
	if strings.TrimSpace(principal) == "" || len(ap.Sig) != ed25519.SignatureSize {
		return SendResult{}, ErrBadApproval
	}
	c.mu.Lock()
	card, ok := c.pending[ap.CardID]
	if !ok {
		c.mu.Unlock()
		return SendResult{}, ErrNoPendingCard
	}
	keyFn := c.admin
	c.mu.Unlock()
	if keyFn == nil {
		return SendResult{}, ErrBadApproval
	}
	pub, known := keyFn(principal)
	if !known {
		return SendResult{}, ErrBadApproval
	}
	if !ed25519.Verify(pub, SendApprovalPreimage(card, principal), ap.Sig) {
		return SendResult{}, ErrBadApproval
	}
	c.mu.Lock()
	delete(c.pending, ap.CardID)
	c.note(SendRecord{
		Agent:     card.Agent,
		Channel:   card.Channel,
		To:        card.To,
		BodyHash:  card.BodyHash,
		CardID:    card.ID,
		Delivered: true,
	})
	c.mu.Unlock()
	return SendResult{
		Delivered: true,
		CardID:    card.ID,
		Decision:  Decision{Allow: true, Signed: true},
	}, nil
}

// SendApprovalPreimage is the byte string an admin signs to approve a card.
func SendApprovalPreimage(card SendCard, principal string) []byte {
	var b []byte
	b = appendSendField(b, SendCardVersion)
	b = appendSendField(b, card.ID)
	b = appendSendField(b, card.Agent)
	b = appendSendField(b, card.Channel)
	b = appendSendField(b, card.Adapter)
	b = appendSendField(b, card.To)
	b = appendSendField(b, card.BodyHash)
	b = strconv.AppendUint(b, card.Seq, 10)
	b = appendSendField(b, principal)
	return b
}

// SignSendApproval signs a card for a principal with an ed25519 key.
func SignSendApproval(priv ed25519.PrivateKey, card SendCard, principal string) (SendApproval, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return SendApproval{}, ErrBadApproval
	}
	if strings.TrimSpace(principal) == "" {
		return SendApproval{}, ErrBadApproval
	}
	return SendApproval{
		CardID: card.ID,
		Sig:    ed25519.Sign(priv, SendApprovalPreimage(card, principal)),
	}, nil
}

func (c *Channels) note(r SendRecord) {
	k := recordKey(r)
	if c.seen[k] {
		return
	}
	c.seen[k] = true
	c.journal = append(c.journal, r)
}

func channelKey(agent, channel string) string { return agent + "\x00" + channel }

func recordKey(r SendRecord) string {
	var b strings.Builder
	b.WriteString(r.Agent)
	b.WriteByte('\x00')
	b.WriteString(r.Channel)
	b.WriteByte('\x00')
	b.WriteString(r.To)
	b.WriteByte('\x00')
	b.WriteString(r.BodyHash)
	b.WriteByte('\x00')
	b.WriteString(r.CardID)
	b.WriteByte('\x00')
	if r.Delivered {
		b.WriteString("delivered")
	}
	return b.String()
}

func sendCardID(act SendAction, seq uint64) string {
	sum := sha256.Sum256(act.SigningBytes())
	return "send-" + hex.EncodeToString(sum[:16]) + "-" + strconv.FormatUint(seq, 10)
}

func appendSendField(b []byte, s string) []byte {
	b = strconv.AppendInt(b, int64(len(s)), 10)
	b = append(b, ':')
	return append(b, s...)
}

func validSendID(id string) error {
	if id == "" || len(id) > SendMaxIDLen {
		return errors.New("dock: id is empty or too long")
	}
	for i := 0; i < len(id); i++ {
		if id[i] < 0x20 || id[i] == 0x7f {
			return errors.New("dock: id carries a control character")
		}
	}
	return nil
}

func validSendHash(h string) error {
	if len(h) != sha256.Size*2 {
		return errors.New("dock: body digest is not a sha-256")
	}
	if _, err := hex.DecodeString(h); err != nil {
		return errors.New("dock: body digest is not hex")
	}
	return nil
}

func sortSendCards(cards []SendCard) {
	for i := 1; i < len(cards); i++ {
		for j := i; j > 0 && cards[j].Seq < cards[j-1].Seq; j-- {
			cards[j], cards[j-1] = cards[j-1], cards[j]
		}
	}
}
