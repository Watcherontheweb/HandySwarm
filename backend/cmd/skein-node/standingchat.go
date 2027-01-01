package main

import (
	"encoding/json"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/node/chatloop"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/grant"
	"skeinworks/shim/internal/server"
	"skeinworks/shim/internal/store"
)

var chatPermissionMu sync.Mutex

type chatPermissionFn func(in chatloop.TurnInput, tool string, obj map[string]any, consume bool, want string) string

var chatPermissionFns sync.Map

func permissionPathWithin(file, prefix string) bool {
	if file == "" || strings.Contains(file, "\\") || strings.HasPrefix(file, "/") || path.Clean(file) != file || file == "." {
		return false
	}
	for _, part := range strings.Split(file, "/") {
		if part == ".." || part == "." || strings.EqualFold(part, ".git") {
			return false
		}
	}
	return prefix == "" || file == prefix || strings.HasPrefix(file, prefix+"/")
}

func samePermissionArgs(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// managedPermissionOption marks permissions made on the Permissions page.
// Their PathPrefix describes a file or folder rather than one exact call.
func permissionScopeMatches(sc grant.Scope, tool string, obj map[string]any) bool {
	tc := sc.ToolCall
	if tc == nil || tc.Tool != tool || tc.Option == "deny" {
		return false
	}
	switch tool {
	case chatloop.ToolWriteFile:
		file := chatloop.PermissionPath(tool, obj)
		if len(sc.Tools) > 0 {
			return permissionPathWithin(file, sc.PathPrefix)
		}
		return samePermissionArgs(tc.Argv, []string{tool, file}) && permissionPathWithin(file, "")
	case chatloop.ToolGenerateImage:
		return true
	case chatloop.ToolRunCommand:
		argv := chatloop.PermissionArgs(obj)
		if len(argv) == 0 {
			return false
		}
		if cwd, ok := obj["cwd"].(string); ok && cwd != "" && cwd != "." {
			return false
		}
		want := append([]string{"--"}, argv...)
		return samePermissionArgs(tc.Argv, want) || samePermissionArgs(tc.Argv, argv)
	}
	return false
}

func wireChatPermissions(p *nodeProc) {
	fn := func(in chatloop.TurnInput, tool string, obj map[string]any, consume bool, want string) string {
		if p == nil || p.committer == nil || in.RequesterID == "" {
			return ""
		}
		st := p.committer.State()
		if st == nil {
			return ""
		}
		mapped := ""
		adult := false
		if p.gui != nil && p.gui.store != nil {
			_ = p.gui.store.View(func(db *store.DB) error {
				u := db.User(in.RequesterID)
				if u != nil && u.AccountType == model.Human && !u.IsMinor {
					v, _ := db.UserPref(u.ID, "account_profile")
					adult = v != "kid"
				}
				return nil
			})
		}
		if !adult {
			return ""
		}
		mapped = p.localGUIOwnerNodePrincipal(in.RequesterID, st)
		if mapped == "" {
			if pr := st.Principals[in.RequesterID]; pr != nil && pr.AccountType == fold.AccountHuman {
				mapped = in.RequesterID
			}
		}
		// The GUI owner can act as its own account or as the node's owner,
		// depending on how the owner enrolled its passkey.
		identities := map[string]bool{}
		for _, who := range []string{mapped, in.RequesterID} {
			if who == "" {
				continue
			}
			pr := st.Principals[who]
			if pr != nil && (pr.AccountType == "" || pr.AccountType == fold.AccountHuman) && fold.RankAtLeast(rankOf(st, who), fold.RankAdult) {
				identities[who] = true
			}
		}
		if len(identities) == 0 {
			return ""
		}
		chatPermissionMu.Lock()
		defer chatPermissionMu.Unlock()
		st = p.committer.State()
		if st == nil {
			return ""
		}
		root := in.Root
		if root == "" {
			root = "/work"
		}
		used := nodeGrantUse.snapshot()
		ids := fold.GrantScopeList(st)
		sort.Strings(ids)
		now := time.Now().UnixMilli()
		for _, id := range ids {
			if consume && id != want {
				continue
			}
			g := st.Grants[id]
			if g == nil || g.RevokedIn != "" || !identities[g.ActingFor] {
				continue
			}
			scope, ok := fold.GrantScopeOf(st, id)
			if !ok || scope.ExpiresAtMs <= now {
				continue
			}
			var sc grant.Scope
			if json.Unmarshal(scope.Canonical, &sc) != nil || sc.ToolCall == nil || sc.MaxCalls <= 0 || int64(used[id]) >= sc.MaxCalls {
				continue
			}
			if sc.ToolCall.Agent != in.BotID || sc.ToolCall.Root != root || !permissionScopeMatches(sc, tool, obj) {
				continue
			}
			if consume {
				nodeGrantUse.bump(id)
			}
			return id
		}
		return ""
	}
	chatPermissionFns.Store(p, chatPermissionFn(fn))
	server.SetSignedPermissions(fn)
}
