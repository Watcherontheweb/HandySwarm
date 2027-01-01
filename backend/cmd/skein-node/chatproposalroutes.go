package main

import (
	"encoding/json"
	"io"
	"net/http"

	"skeinworks/shim/internal/node/api"
)

// Node routes the GUI server (same machine, node socket) uses to run chat
// approvals. They are not relayed to browsers.
const (
	chatProposalAddPath      = "/v1/chat-proposals/add"
	chatProposalWaitPath     = "/v1/chat-proposals/wait"
	chatProposalWithdrawPath = "/v1/chat-proposals/withdraw"
	chatProposalListPath     = "/v1/chat-proposals/list"
)

func registerChatProposals(p *nodeProc) error {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			http.Error(w, "body", http.StatusBadRequest)
			return
		}
		var in struct {
			ID             string       `json:"id"`
			Proposal       chatProposal `json:"proposal"`
			ConversationID string       `json:"conversation_id"`
		}
		if json.Unmarshal(body, &in) != nil {
			http.Error(w, "body", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case chatProposalAddPath:
			if err := nodeProposals.AddChat(in.ID, in.Proposal); err != nil {
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": false})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "binding": chatBinding(&in.Proposal)})
		case chatProposalWaitPath:
			o, err := nodeProposals.WaitChat(r.Context(), in.ID)
			if err != nil {
				return
			}
			_ = json.NewEncoder(w).Encode(o)
		case chatProposalWithdrawPath:
			_ = json.NewEncoder(w).Encode(map[string]any{"withdrawn": nodeProposals.ResolveChat(in.ID, ChatOutcomeWithdrawn, "", "")})
		case chatProposalListPath:
			_ = json.NewEncoder(w).Encode(map[string]any{"proposals": nodeProposals.ChatOpen(in.ConversationID)})
		default:
			http.NotFound(w, r)
		}
	})
	for _, path := range []string{chatProposalAddPath, chatProposalWaitPath, chatProposalWithdrawPath, chatProposalListPath} {
		if err := api.Mount(p.api, path, h); err != nil {
			return err
		}
	}
	return nil
}
