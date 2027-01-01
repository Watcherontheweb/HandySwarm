package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// G3-55: the GUI's client for the node's set B and conversation-log API. Set B (workspaces, rooms, roles, members)
// and messages live on the node now: the GUI database keeps sessions, layout, UI preferences and reminder
// preferences only, and messages are a projection of the per-conversation encrypted logs, held decrypted only in the
// serving node's memory.
//
// The client answers calls only. It never retries, starts nothing in the background, keeps no state between calls,
// reads no clock, logs nothing and is never used for authorization: every answer is checked again on the node.

// maxSetBBody is the largest answer this client reads.
const maxSetBBody = 8 << 20

// maxSetBRequest is the largest body this client sends.
const maxSetBRequest = 64 << 10

// ErrSetBUnavailable reports an answer this client will not use: a transport failure, a status it does not know, an
// oversized or malformed body, or an answer that contradicts what was asked. It never quotes the body.
var ErrSetBUnavailable = errors.New("setb: the node did not answer")

// ErrSigningRequired marks the one wire change this slice makes: a set B or conversation write the node will not take
// until the person signs it. The node answers 202 with a signing request id; the GUI opens the ceremony with the FX9
// popup flow and never navigates the tab.
var ErrSigningRequired = errors.New("setb: the write needs a signing ceremony")

// SigningRequired is the mapped 202. RequestID names the signing request the node opened; SigningHost is the exact
// origin the popup posts back to (empty when the node did not name one).
type SigningRequired struct {
	RequestID   string
	SigningHost string
}

func (e *SigningRequired) Error() string { return "setb: a signing ceremony is required" }

// Is lets errors.Is(err, ErrSigningRequired) match.
func (e *SigningRequired) Is(target error) bool { return target == ErrSigningRequired }

// SetBWorkspace is one workspace as the node reports it.
type SetBWorkspace struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Archived bool   `json:"archived"`
}

// SetBMessage is one message of a conversation log, decrypted by the serving node and handed over once.
type SetBMessage struct {
	ID             string `json:"id"`
	ConversationID string `json:"conversation_id"`
	AuthorID       string `json:"author_id"`
	Content        string `json:"content"`
	CreatedAtMs    int64  `json:"created_at_ms"`
}

// SetBNode is the node half of set B and messages, as the GUI backend uses it. *SetBClient is the production
// implementation over the node's Unix socket; tests use a fake.
type SetBNode interface {
	// Workspaces lists the workspaces the signed-in person belongs to.
	Workspaces(ctx context.Context) ([]SetBWorkspace, error)
	// Messages lists the conversation log of conversation after the sequence number after (0 = from the start).
	Messages(ctx context.Context, conversation string, after int64) ([]SetBMessage, error)
	// SendMessage appends one human message to the conversation log. A write the node will not take without a
	// signature answers *SigningRequired.
	SendMessage(ctx context.Context, conversation, content string) (SetBMessage, error)
}

var _ SetBNode = (*SetBClient)(nil)

type setBAuthorKey struct{}

// WithSetBAuthor attaches the authenticated principal id to ctx so SendMessage
// forwards it to the node over the peer-credential-checked Unix socket.
func WithSetBAuthor(ctx context.Context, author string) context.Context {
	if author == "" {
		return ctx
	}
	return context.WithValue(ctx, setBAuthorKey{}, author)
}

// SetBClient reads /v1/setb/ and /v1/conv/ over the node's Unix socket.
type SetBClient struct {
	hc *http.Client
}

// NewSetBClient returns a client for the node socket at socketPath. Callers bound each call with their context; the
// client sets no timer of its own.
func NewSetBClient(socketPath string) (*SetBClient, error) {
	if socketPath == "" {
		return nil, errors.New("setb: no socket path")
	}
	var d net.Dialer
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return d.DialContext(ctx, "unix", socketPath)
		},
		// A fresh connection per request: the transport never replays a request on a reused connection, so each call
		// makes exactly one request and never retries.
		DisableKeepAlives:  true,
		DisableCompression: true,
		Proxy:              nil,
	}
	return &SetBClient{hc: &http.Client{Transport: tr}}, nil
}

// SetConnectCheck makes check run before every request of c. A nil check removes it.
func (c *SetBClient) SetConnectCheck(check func() error) {
	if check == nil {
		return
	}
	c.hc.Transport = guardedTransport{base: c.hc.Transport, check: check}
}

// setBConvPath is the conversation-log path for conversation, asking for what comes after after.
func setBConvPath(conversation string, after int64) (string, error) {
	if conversation == "" || strings.ContainsAny(conversation, "/?#") {
		return "", fmt.Errorf("%w: no conversation named", ErrSetBUnavailable)
	}
	p := "/v1/conv/" + url.PathEscape(conversation) + "/messages"
	if after > 0 {
		p += "?after=" + strconv.FormatInt(after, 10)
	}
	return p, nil
}

// decodeSetB decodes raw strictly into v: no unknown fields, no trailing data, and no error text taken from the body.
func decodeSetB(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%w: decode", ErrSetBUnavailable)
	}
	if dec.More() {
		return fmt.Errorf("%w: trailing data", ErrSetBUnavailable)
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: trailing data", ErrSetBUnavailable)
	}
	return nil
}

type signingAnswer struct {
	RequestID   string `json:"signing_request_id"`
	SigningHost string `json:"signing_host"`
}

// request makes exactly one request and decodes the answer. A 202 is the signing-required answer; anything the client
// does not understand is ErrSetBUnavailable and is never turned into a result.
func (c *SetBClient) request(ctx context.Context, method, path string, body, v any) error {
	var raw []byte
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		if len(b) > maxSetBRequest {
			return fmt.Errorf("%w: request over %d bytes", ErrSetBUnavailable, maxSetBRequest)
		}
		raw = b
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://skein-node"+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Skein-GUI-Shim", "1")
	if author, _ := ctx.Value(setBAuthorKey{}).(string); author != "" {
		req.Header.Set("X-Skein-Shim-Author", author)
	}
	res, err := c.hc.Do(req)
	if err != nil {
		return fmt.Errorf("%w: the node socket could not be reached", ErrSetBUnavailable)
	}
	defer res.Body.Close()
	got, err := io.ReadAll(io.LimitReader(res.Body, maxSetBBody+1))
	if err != nil {
		return fmt.Errorf("%w: reading the answer", ErrSetBUnavailable)
	}
	if len(got) > maxSetBBody {
		return fmt.Errorf("%w: answer over %d bytes", ErrSetBUnavailable, maxSetBBody)
	}
	if res.StatusCode == http.StatusAccepted {
		var a signingAnswer
		if err := decodeSetB(got, &a); err != nil {
			return err
		}
		if a.RequestID == "" {
			return fmt.Errorf("%w: no signing request id", ErrSetBUnavailable)
		}
		return &SigningRequired{RequestID: a.RequestID, SigningHost: a.SigningHost}
	}
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: status %d", ErrSetBUnavailable, res.StatusCode)
	}
	if v == nil {
		return nil
	}
	return decodeSetB(got, v)
}

type setBWorkspaceAnswer struct {
	Workspaces []SetBWorkspace `json:"workspaces"`
}

// Workspaces lists the workspaces from the node. The GUI keeps no copy of set B to answer this from.
func (c *SetBClient) Workspaces(ctx context.Context) ([]SetBWorkspace, error) {
	var a setBWorkspaceAnswer
	if err := c.request(ctx, http.MethodGet, "/v1/setb/workspaces", nil, &a); err != nil {
		return nil, err
	}
	out := make([]SetBWorkspace, 0, len(a.Workspaces))
	for _, w := range a.Workspaces {
		if w.ID == "" {
			return nil, fmt.Errorf("%w: a workspace has no id", ErrSetBUnavailable)
		}
		out = append(out, w)
	}
	return out, nil
}

type setBMessageAnswer struct {
	After    *int64        `json:"after"`
	Messages []SetBMessage `json:"messages"`
}

// Messages lists the conversation log after after. An answer for a position below the one asked is not used.
func (c *SetBClient) Messages(ctx context.Context, conversation string, after int64) ([]SetBMessage, error) {
	path, err := setBConvPath(conversation, after)
	if err != nil {
		return nil, err
	}
	var a setBMessageAnswer
	if err := c.request(ctx, http.MethodGet, path, nil, &a); err != nil {
		return nil, err
	}
	if a.After == nil {
		return nil, fmt.Errorf("%w: no after", ErrSetBUnavailable)
	}
	if *a.After < after {
		return nil, fmt.Errorf("%w: the answer is older than what was asked", ErrSetBUnavailable)
	}
	out := make([]SetBMessage, 0, len(a.Messages))
	for _, m := range a.Messages {
		if m.ID == "" || m.ConversationID != conversation {
			return nil, fmt.Errorf("%w: a message is not of the conversation asked for", ErrSetBUnavailable)
		}
		out = append(out, m)
	}
	return out, nil
}

// SendMessage appends one message to the conversation log. Nothing is written to the GUI database: the log on the
// node is the only place a new message exists.
func (c *SetBClient) SendMessage(ctx context.Context, conversation, content string) (SetBMessage, error) {
	path, err := setBConvPath(conversation, 0)
	if err != nil {
		return SetBMessage{}, err
	}
	var a struct {
		Message SetBMessage `json:"message"`
	}
	if err := c.request(ctx, http.MethodPost, path, map[string]string{"content": content}, &a); err != nil {
		return SetBMessage{}, err
	}
	if a.Message.ID == "" || a.Message.ConversationID != conversation {
		return SetBMessage{}, fmt.Errorf("%w: the node answered with another message", ErrSetBUnavailable)
	}
	return a.Message, nil
}
