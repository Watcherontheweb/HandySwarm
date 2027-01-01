package server

import (
	"context"
)

// SigningOpen is the GUI-side request to open a signing request for a session.
// Entry is the canonical unsigned entry JSON; Sig is the session key's
// proof-of-possession over signing.RequestBytes.
type SigningOpen struct {
	SessionPub []byte
	ClientNode string
	Entry      []byte
	Sig        []byte
}

// SigningTicket is what the node hands back when a signing request opens.
type SigningTicket struct {
	RequestID   string
	Nonce       string
	SigningHost string
}

// SigningState is the outcome of a signing request. State is one of "pending",
// "committed", "cancelled" or "expired"; EntryHash and FoldPos are set only
// once committed.
type SigningState struct {
	State     string
	EntryHash string
	FoldPos   uint64
}

// OpenSigning opens a signing request on the node over the unix socket.
func (c *Client) OpenSigning(ctx context.Context, o SigningOpen) (SigningTicket, error) {
	var resp struct {
		RequestID   string `json:"request_id"`
		Nonce       string `json:"nonce"`
		SigningHost string `json:"signing_host"`
	}
	body := map[string]any{
		"session_pub": base64RawURL(o.SessionPub),
		"client_node": o.ClientNode,
		"entry":       base64RawURL(o.Entry),
		"sig":         base64RawURL(o.Sig),
	}
	if err := c.do(ctx, "/v1/sign/open", body, &resp); err != nil {
		return SigningTicket{}, err
	}
	return SigningTicket{
		RequestID:   resp.RequestID,
		Nonce:       resp.Nonce,
		SigningHost: resp.SigningHost,
	}, nil
}

// SigningResult polls the node for the outcome of a signing request.
func (c *Client) SigningResult(ctx context.Context, requestID string) (SigningState, error) {
	var resp struct {
		State     string `json:"state"`
		EntryHash string `json:"entry_hash"`
		FoldPos   uint64 `json:"fold_pos"`
	}
	body := map[string]any{"request_id": requestID}
	if err := c.do(ctx, "/v1/sign/result", body, &resp); err != nil {
		return SigningState{}, err
	}
	return SigningState{
		State:     resp.State,
		EntryHash: resp.EntryHash,
		FoldPos:   resp.FoldPos,
	}, nil
}
