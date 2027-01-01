//go:build devnode

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/keystore"
	"skeinworks/shim/internal/node/session"
	"skeinworks/shim/internal/node/toolpolicy"
	"skeinworks/shim/internal/node/wauthn"
)

// G5-19: the Gate 5 exit test that runs the real thing. A node is built the
// way serve builds it, the owner signs in with a test passkey and marks one
// workspace root trusted with a signed entry, and a medium-risk call goes
// through the whole approval loop on the node socket: carded with a proposal
// id, listed by the proposals route, approved once by a real passkey
// assertion through the tool-grant routes, allowed once, carded again. A
// high-risk call is always carded and an agent that is not a member is refused.

const g5eRoot = "/srv/ws-e2e"

// g5eSessionCall posts a body whose proof names its own session, method and
// target (the tool routes), and decodes the JSON answer into out.
func (c *g4eClient) g5eSessionCall(path, method string, fields map[string]any, out any) int {
	c.t.Helper()
	nonce, err := c.p.signIns.IssueNonce(c.session)
	if err != nil {
		c.t.Fatal(err)
	}
	body := map[string]any{"session": c.session, "nonce": nonce, "method": method, "target": path,
		"sig": base64.RawURLEncoding.EncodeToString(ed25519.Sign(c.priv, session.PopPreimage(nonce, method, path)))}
	for k, v := range fields {
		body[k] = v
	}
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, "http://node"+path, strings.NewReader(string(raw)))
	req.Header.Set("Content-Type", "application/json")
	res, err := c.hc.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer res.Body.Close()
	if out != nil {
		_ = json.NewDecoder(res.Body).Decode(out)
	}
	return res.StatusCode
}

type g5eCheck struct {
	Verdict    string   `json:"verdict"`
	Class      string   `json:"class"`
	Reasons    []string `json:"reasons"`
	ProposalID string   `json:"proposal_id"`
}

func TestG5Exit_RealNodeToolApproval(t *testing.T) {
	auth := newSvAuth()
	state := newServeState(t, auth, true)
	bindDevnodeClient(t, state, auth)
	dir := shortSockDir(t)
	modelSock := filepath.Join(dir, "m.sock")
	g4eModel(t, modelSock)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	o := serveOpts{state: state, socket: filepath.Join(dir, "n.sock"), signingHost: svHost, allowUIDs: []uint32{uint32(os.Getuid())},
		gatewaySocket: modelSock, poolTokens: 8, modelUser: g4eUser(t).Username, nodeGroup: g4eGroup(t).Name}
	p, err := buildNode(ctx, o, func() int64 { return time.Now().UnixMilli() }, rand.Reader, g4eWhois{})
	if err != nil {
		t.Fatalf("the node did not build: %v", err)
	}
	defer p.Close()
	if err := p.api.Start(); err != nil {
		t.Fatal(err)
	}

	// The owner marks one root trusted with a passkey-signed workspace_root.set.
	rootBody, _ := json.Marshal(fold.WorkspaceRootSetBody{Root: g5eRoot, Trusted: true})
	signer := entry.Signer{Kind: entry.SignerCredential, ID: auth.id()}
	env, err := p.log.NextEnvelope(signer)
	if err != nil {
		t.Fatal(err)
	}
	re := entry.Entry{V: 1, Kind: fold.KindWorkspaceRootSet, Household: svHousehold, Signer: signer, SignerSeq: env.SignerSeq,
		PrevSignerHash: env.PrevSignerHash, Parents: env.Parents, Body: rootBody}
	reHash, err := entry.Hash(re)
	if err != nil {
		t.Fatal(err)
	}
	cd, ad, sg := auth.sign(wauthn.Challenge(wauthn.EntrySign, []byte(reHash)), 10)
	ps, err := api.PasskeySignature(auth.id(), cd, ad, sg)
	if err != nil {
		t.Fatal(err)
	}
	re.Signatures = append(re.Signatures, ps)
	if _, _, err := p.committer.Commit(re); err != nil {
		t.Fatalf("workspace_root.set did not commit: %v", err)
	}
	if !fold.WorkspaceRootTrusted(p.committer.State(), g5eRoot) {
		t.Fatal("the signed workspace_root.set did not trust the root")
	}

	// A real sign-in, as in the Gate 4 exit test.
	ks, _ := keystore.Open(state)
	nodePriv, _ := ks.LoadNodeKey()
	clientNode := keystore.NodeID(nodePriv.Public().(ed25519.PublicKey))
	spub, spriv, _ := ed25519.GenerateKey(rand.Reader)
	rid, nonce, err := p.signIns.OpenSignIn(ctx, spub, clientNode, "browser-1", session.TierPersonal, "https://"+svHost)
	if err != nil {
		t.Fatalf("open sign-in: %v", err)
	}
	pageCred, err := p.signIns.ExchangeSignIn(nonce, clientNode, "tab-1")
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	view, err := p.signIns.ViewPageSignIn(pageCred, clientNode, "tab-1")
	if err != nil {
		t.Fatalf("view: %v", err)
	}
	cd, ad, sg = auth.sign(view.Challenge, 11)
	assertion, _ := json.Marshal(map[string]any{"type": "session-cert", "result": map[string]string{
		"credId": auth.id(), "clientDataJSON": base64.RawURLEncoding.EncodeToString(cd),
		"authenticatorData": base64.RawURLEncoding.EncodeToString(ad), "signature": base64.RawURLEncoding.EncodeToString(sg)}})
	if err := p.signIns.FinishSignIn(pageCred, clientNode, "tab-1", view.CertBytes, assertion); err != nil {
		t.Fatalf("finish sign-in: %v", err)
	}
	if _, err := p.signIns.BeginSession(rid, "session-g5e", "browser-1"); err != nil {
		t.Fatalf("begin session: %v", err)
	}
	hc := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", o.socket)
	}}}
	c := &g4eClient{t: t, hc: hc, p: p, session: "session-g5e", priv: spriv}

	check := func(root string) g5eCheck {
		t.Helper()
		var out g5eCheck
		if st := c.g5eSessionCall(toolCheckPath, "POST", map[string]any{"tool": "cat", "argv": []string{"notes.txt"}, "root": root}, &out); st != http.StatusOK {
			t.Fatalf("tool check: %d %+v", st, out)
		}
		return out
	}

	// ---- a medium call: card, list, approve once, allowed once, card again ----
	first := check(g5eRoot)
	if first.Verdict != toolpolicy.VerdictCard || first.Class != "medium" || first.ProposalID == "" {
		t.Fatalf("a write inside a trusted root: %+v, want a medium card with a proposal id", first)
	}
	var list struct {
		Proposals []struct {
			ID string `json:"proposal_id"`
		} `json:"proposals"`
	}
	if st := c.g5eSessionCall(toolProposalsPath, toolProposalsPoPMethod, nil, &list); st != http.StatusOK {
		t.Fatalf("proposals: %d", st)
	}
	found := false
	for _, pr := range list.Proposals {
		found = found || pr.ID == first.ProposalID
	}
	if !found {
		t.Fatalf("the card %s is not in the proposals list %+v", first.ProposalID, list)
	}

	st, b := c.call("POST", api.ToolGrantPreparePath, map[string]any{"proposal_id": first.ProposalID, "option": toolpolicy.OptionOnce})
	if st != http.StatusOK {
		t.Fatalf("tool-grant prepare: %d %s", st, b)
	}
	var pr struct {
		PrepareID string `json:"prepare_id"`
		EntryHash string `json:"entry_hash"`
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(b, &pr); err != nil {
		t.Fatal(err)
	}
	ch, err := base64.RawURLEncoding.DecodeString(pr.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	e64 := base64.RawURLEncoding.EncodeToString
	decide := func(cd, ad, sg []byte) (int, []byte) {
		return c.call("POST", api.ToolGrantDecidePath, map[string]any{"prepare_id": pr.PrepareID, "proposal_id": first.ProposalID, "option": toolpolicy.OptionOnce,
			"assertion": map[string]string{"credential_id": auth.id(), "authenticator_data": e64(ad), "client_data_json": e64(cd), "signature": e64(sg)}})
	}
	if len(ch) == 0 || pr.EntryHash == "" {
		t.Fatalf("prepare answered no challenge or entry hash: %s", b)
	}
	// The passkey approval and the allowed-once call (G5-30 made the grant fold).
	t.Run("ApproveOnceThenCardAgain", func(t *testing.T) {
		cd, ad, sg := auth.sign(ch, 12)
		if st, b := decide(cd, ad, sg); st != http.StatusOK || !strings.Contains(string(b), pr.EntryHash) {
			t.Fatalf("tool-grant decide: %d %s", st, b)
		}
		second := check(g5eRoot)
		if second.Verdict != toolpolicy.VerdictAllow {
			t.Fatalf("the approved call was not allowed: %+v", second)
		}
		hasLive := false
		for _, r := range second.Reasons {
			hasLive = hasLive || r == toolpolicy.ReasonLiveGrant
		}
		if !hasLive {
			t.Fatalf("the allow did not come from the grant: %+v", second)
		}
		if third := check(g5eRoot); third.Verdict != toolpolicy.VerdictCard {
			t.Fatalf("a once grant allowed a second call: %+v", third)
		}
	})

	// ---- a high call is always a card ----
	for i := 0; i < 2; i++ {
		if h := check("/srv/ws-untrusted"); h.Verdict != toolpolicy.VerdictCard || h.Class != "high" {
			t.Fatalf("a call in an untrusted root: %+v, want a high card", h)
		}
	}

	// ---- an agent that is not a member is refused ----
	agentPub, agentPriv, _ := ed25519.GenerateKey(rand.Reader)
	_ = agentPub
	an := "agent-nonce-1"
	body, _ := json.Marshal(agentCheckRequest{Agent: "agent-outsider", Nonce: an, Channel: "room-x", Tool: "cat", Argv: []string{"notes.txt"}, Root: g5eRoot,
		Sig: base64.RawURLEncoding.EncodeToString(ed25519.Sign(agentPriv, session.PopPreimage(an, http.MethodPost, agentToolPath)))})
	req, _ := http.NewRequest(http.MethodPost, "http://node"+agentToolPath, strings.NewReader(string(body)))
	res, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized && res.StatusCode != http.StatusForbidden {
		t.Fatalf("an agent that is not a member was answered %d", res.StatusCode)
	}
}
