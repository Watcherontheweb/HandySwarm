package main

import (
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"time"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/toolpolicy"
)

const toolGrantClickPath = "/v1/tool-grant/click"

type clickGrant struct {
	grant   toolpolicy.Grant
	expires int64
	left    int
}

var (
	clickMu     sync.Mutex
	clickGrants []clickGrant
)

func addClickGrant(rec api.ToolGrantProposalRecord, option string, minutes int) {
	now := time.Now().UnixMilli()
	exp := now + 15*60*1000
	left := 1
	if option == toolpolicy.OptionTime {
		if minutes < 1 {
			minutes = 1
		}
		if minutes > 15 {
			minutes = 15
		}
		exp = now + int64(minutes)*60*1000
		left = toolpolicy.DefaultCallCap
	}
	clickMu.Lock()
	clickGrants = append(clickGrants, clickGrant{
		grant: toolpolicy.Grant{Tool: rec.Tool, Argv: append([]string(nil), rec.Argv...), Agent: rec.Agent, Root: rec.Root, Live: true},
		expires: exp,
		left: left,
	})
	clickMu.Unlock()
}

func liveClickGrants() []toolpolicy.Grant {
	now := time.Now().UnixMilli()
	clickMu.Lock()
	defer clickMu.Unlock()
	out := []toolpolicy.Grant{}
	keep := clickGrants[:0]
	for _, g := range clickGrants {
		if g.left > 0 && now < g.expires {
			out = append(out, g.grant)
			keep = append(keep, g)
		}
	}
	clickGrants = keep
	return out
}

func registerToolGrantClick(p *nodeProc) error {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<16))
		if err != nil {
			http.Error(w, "body", http.StatusBadRequest)
			return
		}
		var in struct {
			ProposalID string `json:"proposal_id"`
			Option     string `json:"option"`
			Minutes    int    `json:"minutes"`
			Approver   string `json:"approver"`
		}
		if json.Unmarshal(body, &in) != nil || in.ProposalID == "" || in.Approver == "" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if in.Option == "" {
			in.Option = "once"
		}
		prop, ok := nodeProposals.Lookup(in.ProposalID)
		if !ok {
			writeClick(w, http.StatusNotFound, "proposal_not_found")
			return
		}
		offered := false
		for _, o := range prop.Options {
			if o == in.Option {
				offered = true
			}
		}
		if !offered || in.Option == "deny" {
			writeClick(w, http.StatusConflict, "option_not_offered")
			return
		}
		if in.Option == "time" {
			if in.Minutes < 1 || in.Minutes > 15 {
				writeClick(w, http.StatusBadRequest, "minutes")
				return
			}
		} else if in.Minutes != 0 {
			writeClick(w, http.StatusBadRequest, "minutes")
			return
		}
		if in.Option == "always" || in.Option == "modified" {
			writeClick(w, http.StatusConflict, "standing_needs_passkey")
			return
		}
		rec, _ := nodeProposals.Record(in.ProposalID)
		if nodeProposals.ResolveChat(in.ProposalID, ChatOutcomeApproved, in.Approver, in.Option) {
			if in.Option == "time" {
				addClickGrant(rec, in.Option, in.Minutes)
			}
			writeClick(w, http.StatusOK, "")
			return
		}
		if !nodeProposals.Drop(in.ProposalID) {
			writeClick(w, http.StatusNotFound, "proposal_used")
			return
		}
		addClickGrant(rec, in.Option, in.Minutes)
		writeClick(w, http.StatusOK, "")
	})
	return api.Mount(p.api, toolGrantClickPath, h)
}

func writeClick(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if code == "" {
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "entry_hash": "trust-window"})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"error": code, "code": code})
}
