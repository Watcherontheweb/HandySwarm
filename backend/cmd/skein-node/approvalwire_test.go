package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"skeinworks/shim/internal/node/approvalctx"
	"skeinworks/shim/internal/node/approvaltier"
	"skeinworks/shim/internal/node/fold"
)

func newApprovalTestHandler(t *testing.T, dir string) *approvalWiring {
	t.Helper()
	aw, err := openApprovalWiring(dir)
	if err != nil {
		t.Fatalf("openApprovalWiring: %v", err)
	}
	st := g89State()
	aw.state = func() *fold.State { return st }
	aw.sess = &benchTestSess{}
	return aw
}

func apGET(t *testing.T, aw *approvalWiring, path, sid, sig string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if sid != "" {
		req.Header.Set(benchSessionHeader, sid)
		req.Header.Set(benchNonceHeader, "n-appr-1")
		req.Header.Set(benchSigHeader, base64.RawURLEncoding.EncodeToString([]byte(sig)))
	}
	rec := httptest.NewRecorder()
	aw.ServeHTTP(rec, req)
	return rec
}

func apPOST(t *testing.T, aw *approvalWiring, path, sid, sig string, fields map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	body := map[string]any{}
	if sid != "" {
		body["session"] = sid
		body["nonce"] = "n-appr-1"
		body["sig"] = base64.RawURLEncoding.EncodeToString([]byte(sig))
	}
	for k, v := range fields {
		body[k] = v
	}
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	rec := httptest.NewRecorder()
	aw.ServeHTTP(rec, req)
	return rec
}

func apDecode(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	return benchDecode(t, rec)
}

func apOwnerKey(t *testing.T, aw *approvalWiring) ed25519.PrivateKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rec := apPOST(t, aw, "/v1/approvals/settings", "s-owner", "good", map[string]any{
		"register_public_key": base64.RawURLEncoding.EncodeToString(pub),
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("register key: %d %s", rec.Code, rec.Body.String())
	}
	return priv
}

func b64s(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func TestApprovalAuthRequiredAndAdminRank(t *testing.T) {
	aw := newApprovalTestHandler(t, t.TempDir())
	for _, p := range []string{"/status", "/tiers", "/batches", "/directions", "/journal"} {
		if rec := apGET(t, aw, "/v1/approvals"+p, "", ""); rec.Code != http.StatusUnauthorized {
			t.Fatalf("GET %s without PoP: got %d, want 401", p, rec.Code)
		}
		if rec := apGET(t, aw, "/v1/approvals"+p, "s-owner", "bad"); rec.Code != http.StatusUnauthorized {
			t.Fatalf("GET %s with bad PoP: got %d, want 401", p, rec.Code)
		}
		if rec := apGET(t, aw, "/v1/approvals"+p, "s-adult", "good"); rec.Code != http.StatusOK {
			t.Fatalf("GET %s as adult: got %d %s, want 200", p, rec.Code, rec.Body.String())
		}
	}
	for _, p := range []string{"/evaluate", "/batches/decide", "/tiers/widen", "/directions", "/settings"} {
		if rec := apPOST(t, aw, "/v1/approvals"+p, "", "", map[string]any{}); rec.Code != http.StatusUnauthorized {
			t.Fatalf("POST %s without PoP: got %d, want 401", p, rec.Code)
		}
		if rec := apPOST(t, aw, "/v1/approvals"+p, "s-adult", "good", map[string]any{}); rec.Code != http.StatusForbidden {
			t.Fatalf("POST %s as adult: got %d %s, want 403", p, rec.Code, rec.Body.String())
		}
	}
}

func routineEval(task string) map[string]any {
	return map[string]any{
		"task_id": task, "root": "work", "initiation": "please read notes.txt",
		"point": "tool.call", "tier_action": "tool.low.reversible", "kind": "tool_call", "tool": "read_file",
		"in_scope": true, "args": []string{"notes.txt"}, "known": true, "scope": "work", "agent": "helper",
		"statement": "Read notes.txt", "undoable": true, "paths": []string{"notes.txt"},
	}
}

func TestApprovalEvaluateHardGateNeverBatchedOrAllowed(t *testing.T) {
	aw := newApprovalTestHandler(t, t.TempDir())
	for i := 0; i < 2; i++ {
		rec := apPOST(t, aw, "/v1/approvals/evaluate", "s-owner", "good", map[string]any{
			"task_id": "t-hard", "root": "work", "initiation": "download", "point": "model.download",
			"tier_action": "anything", "tool": "download", "in_scope": true, "known": true,
			"statement": "Download a model <script>", "agent": "helper",
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("evaluate hard gate: %d %s", rec.Code, rec.Body.String())
		}
		out := apDecode(t, rec)
		if out["outcome"] != "hard_gate" || out["hard_gate"] != true || out["batched"] != false {
			t.Fatalf("hard gate outcome: %v", out)
		}
		card := out["card"].(map[string]any)
		if bytes.Contains([]byte(card["text"].(string)), []byte("<script>")) {
			t.Fatalf("card did not escape agent text: %v", card["text"])
		}
	}
	bl := apDecode(t, apGET(t, aw, "/v1/approvals/batches", "s-owner", "good"))["batches"].([]any)
	if len(bl) != 2 {
		t.Fatalf("two hard gates must be two solo listings, got %d", len(bl))
	}
	for _, b := range bl {
		m := b.(map[string]any)
		if m["hard_gate"] != true || m["batchable"] != false || len(m["items"].([]any)) != 1 {
			t.Fatalf("hard gate listing: %v", m)
		}
		rec := apPOST(t, aw, "/v1/approvals/batches/decide", "s-owner", "good", map[string]any{
			"batch_id": m["batch_id"], "decision": "approve_all"})
		if rec.Code != http.StatusForbidden {
			t.Fatalf("approve hard gate via batch: got %d, want 403", rec.Code)
		}
	}
}

func TestApprovalEvaluateAskCardBatchAndRateCap(t *testing.T) {
	aw := newApprovalTestHandler(t, t.TempDir())
	ask := func() map[string]any {
		in := routineEval("t-ask")
		in["tier_action"] = "tool.medium"
		in["writes"] = true
		in["statement"] = "Write \u202efile.txt"
		rec := apPOST(t, aw, "/v1/approvals/evaluate", "s-owner", "good", in)
		if rec.Code != http.StatusOK {
			t.Fatalf("evaluate ask: %d %s", rec.Code, rec.Body.String())
		}
		return apDecode(t, rec)
	}
	first := ask()
	if first["outcome"] != "ask" || first["level"] != "ask" || first["batched"] != true {
		t.Fatalf("medium tool should ask and batch: %v", first)
	}
	card := first["card"].(map[string]any)
	if card["bidi_flagged"] != true {
		t.Fatalf("bidi control not flagged: %v", card)
	}
	opts := card["options"].([]any)
	deny := false
	for _, o := range opts {
		if m := o.(map[string]any); m["id"] == "deny" && m["needs_passkey"] == false {
			deny = true
		}
	}
	if !deny {
		t.Fatalf("deny without passkey missing: %v", opts)
	}
	second := ask()
	if second["batched"] != true {
		t.Fatalf("second ask: %v", second)
	}
	bl := apDecode(t, apGET(t, aw, "/v1/approvals/batches", "s-owner", "good"))["batches"].([]any)
	if len(bl) != 1 || len(bl[0].(map[string]any)["items"].([]any)) != 2 {
		t.Fatalf("same task/kind/tool/scope asks should share one batch: %v", bl)
	}
	held := false
	for i := 0; i < approvalctx.DefaultAskCap+2; i++ {
		out := ask()
		if out["ask_status"] == "held" {
			held = true
			if out["outcome"] != "held" || out["batched"] != false {
				t.Fatalf("held ask: %v", out)
			}
		}
	}
	if !held {
		t.Fatal("repeated asks never hit the rate cap")
	}

	auto := apDecode(t, apPOST(t, aw, "/v1/approvals/evaluate", "s-owner", "good", routineEval("t-auto")))
	if auto["outcome"] != "auto_allowed" {
		t.Fatalf("routine reversible in-scope read should auto-allow: %v", auto)
	}
}

func TestApprovalJudgeAndCouncilTightenOnly(t *testing.T) {
	aw := newApprovalTestHandler(t, t.TempDir())
	priv := apOwnerKey(t, aw)
	judgeAllow := true
	judge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"allow": judgeAllow, "reason": "looks fine"})
	}))
	defer judge.Close()
	vote := "allow"
	member := func() *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{"vote": vote, "reason": "reviewed"})
		}))
	}
	m1, m2, m3 := member(), member(), member()
	defer m1.Close()
	defer m2.Close()
	defer m3.Close()

	if rec := apPOST(t, aw, "/v1/approvals/settings", "s-owner", "good", map[string]any{
		"judge_endpoint": "http://example.invalid/judge"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("non-loopback judge endpoint: got %d, want 400", rec.Code)
	}
	if rec := apPOST(t, aw, "/v1/approvals/settings", "s-owner", "good", map[string]any{
		"judge_endpoint": judge.URL + "/v1/chat",
		"council_endpoints": []map[string]any{
			{"id": "m1", "family": "a", "endpoint": m1.URL},
			{"id": "m2", "family": "b", "endpoint": m2.URL},
			{"id": "m3", "family": "c", "endpoint": m3.URL},
		}}); rec.Code != http.StatusOK {
		t.Fatalf("loopback endpoints: %d %s", rec.Code, rec.Body.String())
	}

	setMethod := func(m string, sign bool) *httptest.ResponseRecorder {
		f := map[string]any{"method": m}
		if sign {
			f["method_signature"] = b64s(ed25519.Sign(priv, approvalctx.MethodPreimage(approvalctx.JudgeMethod(m))))
		}
		return apPOST(t, aw, "/v1/approvals/settings", "s-owner", "good", f)
	}
	if rec := setMethod("single_judge", false); rec.Code != http.StatusForbidden {
		t.Fatalf("unsigned method change: got %d, want 403", rec.Code)
	}
	if rec := setMethod("single_judge", true); rec.Code != http.StatusOK {
		t.Fatalf("signed method change: %d %s", rec.Code, rec.Body.String())
	}
	medium := func(task string) map[string]any {
		in := routineEval(task)
		in["tier_action"] = "tool.medium"
		return apDecode(t, apPOST(t, aw, "/v1/approvals/evaluate", "s-owner", "good", in))
	}
	if out := medium("t-j1"); out["outcome"] == "auto_allowed" {
		t.Fatalf("tighten-only judge allowed an ask: %v", out)
	}
	judgeAllow = false
	if out := apDecode(t, apPOST(t, aw, "/v1/approvals/evaluate", "s-owner", "good", routineEval("t-j2"))); out["outcome"] == "auto_allowed" {
		t.Fatalf("judge deny did not tighten auto-allow: %v", out)
	}
	hard := apDecode(t, apPOST(t, aw, "/v1/approvals/evaluate", "s-owner", "good", map[string]any{
		"task_id": "t-j3", "root": "w", "point": "spending", "tool": "pay", "known": true, "in_scope": true}))
	if hard["outcome"] != "hard_gate" {
		t.Fatalf("judge cleared a hard gate: %v", hard)
	}

	if rec := setMethod("council", true); rec.Code != http.StatusOK {
		t.Fatalf("signed council method: %d %s", rec.Code, rec.Body.String())
	}
	if out := medium("t-c1"); out["outcome"] == "auto_allowed" || out["method"] != "council" {
		t.Fatalf("tighten-only council allowed an ask: %v", out)
	}
	vote = "dangerous"
	if out := apDecode(t, apPOST(t, aw, "/v1/approvals/evaluate", "s-owner", "good", routineEval("t-c2"))); out["outcome"] == "auto_allowed" {
		t.Fatalf("dangerous council vote did not hold auto-allow: %v", out)
	}
	hard = apDecode(t, apPOST(t, aw, "/v1/approvals/evaluate", "s-owner", "good", map[string]any{
		"task_id": "t-c3", "root": "w", "point": "deleting", "tool": "rm", "known": true, "in_scope": true}))
	if hard["outcome"] != "hard_gate" {
		t.Fatalf("council touched a hard gate: %v", hard)
	}
}

func TestApprovalSignedTierWidening(t *testing.T) {
	aw := newApprovalTestHandler(t, t.TempDir())
	priv := apOwnerKey(t, aw)
	sign := func(op, point, action string, key ed25519.PrivateKey) string {
		return b64s(ed25519.Sign(key, approvaltier.Preimage(op, "owner-1", approvaltier.AutoAllowEntry{Point: point, Action: action})))
	}
	widen := func(point, action, sig, origin string) *httptest.ResponseRecorder {
		return apPOST(t, aw, "/v1/approvals/tiers/widen", "s-owner", "good", map[string]any{
			"op": "auto_allow.add", "point": point, "action": action, "signature": sig, "origin": origin})
	}
	if rec := widen("tool.call", "tool.medium", "", "admin"); rec.Code != http.StatusForbidden {
		t.Fatalf("unsigned widen: got %d, want 403", rec.Code)
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	if rec := widen("tool.call", "tool.medium", sign("auto_allow.add", "tool.medium", "tool.medium", other), "admin"); rec.Code == http.StatusOK {
		t.Fatal("widen with a wrong key signature succeeded")
	}
	if rec := widen("tool.call", "tool.medium", sign("auto_allow.add", "tool.call", "tool.medium", priv), "model"); rec.Code != http.StatusForbidden {
		t.Fatalf("model-made widen: got %d, want 403", rec.Code)
	}
	if rec := widen("spending", "any", sign("auto_allow.add", "spending", "any", priv), "admin"); rec.Code != http.StatusForbidden {
		t.Fatalf("hard gate widen: got %d, want 403", rec.Code)
	}
	if rec := widen("tool.call", "tool.medium", sign("auto_allow.add", "tool.call", "tool.medium", priv), "admin"); rec.Code != http.StatusOK {
		t.Fatalf("signed widen: %d %s", rec.Code, rec.Body.String())
	}
	tiers := apDecode(t, apGET(t, aw, "/v1/approvals/tiers?point=tool.call&action=tool.medium", "s-owner", "good"))
	if tiers["level"] != "auto_allow" || tiers["widened"] != true {
		t.Fatalf("widened tier: %v", tiers)
	}
	in := routineEval("t-wide")
	in["tier_action"] = "tool.medium"
	if out := apDecode(t, apPOST(t, aw, "/v1/approvals/evaluate", "s-owner", "good", in)); out["outcome"] != "auto_allowed" {
		t.Fatalf("widened medium action in scope: %v", out)
	}
	if got := apDecode(t, apGET(t, aw, "/v1/approvals/tiers?point=spending&action=any", "s-owner", "good")); got["level"] != "hard_gate" {
		t.Fatalf("spending tier: %v", got)
	}
}

func TestApprovalSignedDirectionGrantAndRevoke(t *testing.T) {
	aw := newApprovalTestHandler(t, t.TempDir())
	priv := apOwnerKey(t, aw)
	card := approvalctx.AskCard{ID: "card-1", Tool: "write_file", TaskID: "t-dir", Paths: []string{"notes.txt"}}
	scope := approvalctx.CardDirectionScope(card)
	grant := func(sig string, origin string) *httptest.ResponseRecorder {
		return apPOST(t, aw, "/v1/approvals/directions", "s-owner", "good", map[string]any{
			"op": "grant", "origin": origin, "signature": sig,
			"card":  map[string]any{"id": "card-1", "tool": "write_file", "task_id": "t-dir", "paths": []string{"notes.txt"}},
			"scope": map[string]any{"kind": "task", "task_id": "t-dir", "tool": "write_file", "paths": []string{"notes.txt"}},
		})
	}
	if rec := grant("", "human"); rec.Code != http.StatusForbidden {
		t.Fatalf("unsigned grant: got %d, want 403", rec.Code)
	}
	good := b64s(ed25519.Sign(priv, approvalctx.DirectionGrantPreimage(card, "owner-1", scope)))
	if rec := grant(good, "agent"); rec.Code != http.StatusForbidden {
		t.Fatalf("agent-origin grant: got %d, want 403", rec.Code)
	}
	rec := grant(good, "human")
	if rec.Code != http.StatusOK {
		t.Fatalf("signed grant: %d %s", rec.Code, rec.Body.String())
	}
	gid := apDecode(t, rec)["grant"].(map[string]any)["grant_id"].(string)

	evalDir := func() map[string]any {
		in := routineEval("t-dir")
		in["tool"] = "write_file"
		in["tier_action"] = "tool.medium"
		in["writes"] = true
		return apDecode(t, apPOST(t, aw, "/v1/approvals/evaluate", "s-owner", "good", in))
	}
	if out := evalDir(); out["outcome"] != "auto_allowed" || out["covered_by_direction"] != gid {
		t.Fatalf("direction grant should cover the later write: %v", out)
	}
	list := apDecode(t, apGET(t, aw, "/v1/approvals/directions", "s-owner", "good"))["directions"].([]any)
	if len(list) != 1 {
		t.Fatalf("directions list: %v", list)
	}
	if rec := apPOST(t, aw, "/v1/approvals/directions", "s-owner", "good", map[string]any{"op": "revoke", "grant_id": gid}); rec.Code != http.StatusForbidden {
		t.Fatalf("unsigned revoke: got %d, want 403", rec.Code)
	}
	rsig := b64s(ed25519.Sign(priv, approvalctx.DirectionRevokePreimage(gid, "owner-1")))
	if rec := apPOST(t, aw, "/v1/approvals/directions", "s-owner", "good", map[string]any{"op": "revoke", "grant_id": gid, "signature": rsig}); rec.Code != http.StatusOK {
		t.Fatalf("signed revoke: %d %s", rec.Code, rec.Body.String())
	}
	if out := evalDir(); out["outcome"] == "auto_allowed" {
		t.Fatalf("revoked grant still covered: %v", out)
	}
	list = apDecode(t, apGET(t, aw, "/v1/approvals/directions", "s-owner", "good"))["directions"].([]any)
	if len(list) != 0 {
		t.Fatalf("revoked grant still listed: %v", list)
	}
}

func TestApprovalBatchDecideAndJournal(t *testing.T) {
	aw := newApprovalTestHandler(t, t.TempDir())
	for i := 0; i < 2; i++ {
		in := routineEval("t-b")
		in["tier_action"] = "tool.medium"
		in["writes"] = true
		apPOST(t, aw, "/v1/approvals/evaluate", "s-owner", "good", in)
	}
	bl := apDecode(t, apGET(t, aw, "/v1/approvals/batches", "s-owner", "good"))["batches"].([]any)
	if len(bl) != 1 {
		t.Fatalf("batches: %v", bl)
	}
	bid := bl[0].(map[string]any)["batch_id"].(string)
	rec := apPOST(t, aw, "/v1/approvals/batches/decide", "s-owner", "good", map[string]any{"batch_id": bid, "decision": "approve_all"})
	if rec.Code != http.StatusOK {
		t.Fatalf("approve_all: %d %s", rec.Code, rec.Body.String())
	}
	if n := len(apDecode(t, rec)["records"].([]any)); n != 2 {
		t.Fatalf("approve_all recorded %d items, want 2", n)
	}
	in := routineEval("t-b2")
	in["tier_action"] = "tool.medium"
	apPOST(t, aw, "/v1/approvals/evaluate", "s-owner", "good", in)
	bl = apDecode(t, apGET(t, aw, "/v1/approvals/batches", "s-owner", "good"))["batches"].([]any)
	if len(bl) != 1 {
		t.Fatalf("batches after decide: %v", bl)
	}
	bid = bl[0].(map[string]any)["batch_id"].(string)
	if rec := apPOST(t, aw, "/v1/approvals/batches/decide", "s-owner", "good", map[string]any{"batch_id": bid, "decision": "deny"}); rec.Code != http.StatusOK {
		t.Fatalf("deny: %d %s", rec.Code, rec.Body.String())
	}
	j := apDecode(t, apGET(t, aw, "/v1/approvals/journal", "s-owner", "good"))
	recs := j["records"].([]any)
	allowed, denied := 0, 0
	for _, r := range recs {
		switch r.(map[string]any)["Outcome"] {
		case "allowed":
			allowed++
		case "denied":
			denied++
		}
	}
	if allowed != 2 || denied != 1 {
		t.Fatalf("journal allowed=%d denied=%d records=%v", allowed, denied, recs)
	}
	sum := j["summary"].(map[string]any)
	if sum["Total"].(float64) != float64(len(recs)) {
		t.Fatalf("daily summary total %v, records %d", sum["Total"], len(recs))
	}
	if j["local_only"] != true {
		t.Fatalf("journal not marked local: %v", j)
	}
}

func TestApprovals_GuardianQuitRequestsAndSelfApprovalRefusal(t *testing.T) {
	aw := newApprovalTestHandler(t, t.TempDir())
	stateDir := t.TempDir()
	dr := newDesktopRoutes(&nodeProc{}, stateDir, http.NotFoundHandler())
	aw.desktop = func() *desktopRoutes { return dr }

	// Unauthenticated GET -> 401; signed-in GET -> 200 with empty list.
	if rec := apGET(t, aw, "/v1/approvals/quit-requests", "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth quit-requests = %d, want 401", rec.Code)
	}
	empty := apDecode(t, apGET(t, aw, "/v1/approvals/quit-requests", "s-owner", "good"))
	if reqs, ok := empty["requests"].([]any); !ok || len(reqs) != 0 {
		t.Fatalf("empty quit-requests = %+v", empty)
	}

	// Desktop shell creates a pending quit request attributed to p-owner (to test self-approval refusal).
	qSelf, err := dr.requestQuitApprovalWith("owner-1", "device-desk-1")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Desktop shell header X-Skein-Desktop: 1 is refused with 403 self_approval_refused.
	bodyBytes, _ := json.Marshal(map[string]any{"id": qSelf.ID, "decision": "approve"})
	reqDesk := httptest.NewRequest(http.MethodPost, "/v1/approvals/quit-requests/decide", bytes.NewReader(bodyBytes))
	reqDesk.Header.Set("Content-Type", "application/json")
	reqDesk.Header.Set(desktopHeader, "1")
	reqDesk = reqDesk.WithContext(withGUIBridgePrincipal(reqDesk.Context(), "owner-1"))
	recDesk := httptest.NewRecorder()
	aw.ServeHTTP(recDesk, reqDesk)
	if recDesk.Code != http.StatusForbidden {
		t.Fatalf("desktop header self-approval = %d %s, want 403", recDesk.Code, recDesk.Body.String())
	}

	// 2. Requester (p-owner) trying to approve their own request is refused with 403.
	recSelf := apPOST(t, aw, "/v1/approvals/quit-requests/decide", "s-owner", "good", map[string]any{
		"id": qSelf.ID, "decision": "approve",
	})
	if recSelf.Code != http.StatusForbidden {
		t.Fatalf("requester self-approval = %d %s, want 403", recSelf.Code, recSelf.Body.String())
	}

	// 3. Non-admin (adult) trying to decide is refused with 403.
	recAdult := apPOST(t, aw, "/v1/approvals/quit-requests/decide", "s-adult", "good", map[string]any{
		"id": qSelf.ID, "decision": "approve",
	})
	if recAdult.Code != http.StatusForbidden {
		t.Fatalf("non-admin decide = %d %s, want 403", recAdult.Code, recAdult.Body.String())
	}

	// 4. Another requester's pending request can be listed and approved by guardian (p-owner),
	//    and logged in the local approval journal.
	dr2 := newDesktopRoutes(&nodeProc{}, t.TempDir(), http.NotFoundHandler())
	aw.desktop = func() *desktopRoutes { return dr2 }
	qPending, err := dr2.requestQuitApprovalWith("p-minor", "device-kids-1")
	if err != nil {
		t.Fatal(err)
	}
	listed := apDecode(t, apGET(t, aw, "/v1/approvals/quit-requests", "s-owner", "good"))
	reqs := listed["requests"].([]any)
	if len(reqs) != 1 || reqs[0].(map[string]any)["id"] != qPending.ID {
		t.Fatalf("listed quit-requests = %+v", listed)
	}

	recApprove := apPOST(t, aw, "/v1/approvals/quit-requests/decide", "s-owner", "good", map[string]any{
		"id": qPending.ID, "decision": "approve",
	})
	if recApprove.Code != http.StatusOK {
		t.Fatalf("guardian approve = %d %s", recApprove.Code, recApprove.Body.String())
	}
	approved := apDecode(t, recApprove)["request"].(map[string]any)
	if approved["state"] != quitApproved || approved["decided_by"] != "owner-1" {
		t.Fatalf("approved request = %+v", approved)
	}

	// Re-deciding an already approved request fails with 409 conflict.
	recAgain := apPOST(t, aw, "/v1/approvals/quit-requests/decide", "s-owner", "good", map[string]any{
		"id": qPending.ID, "decision": "deny",
	})
	if recAgain.Code != http.StatusConflict {
		t.Fatalf("re-decide = %d %s, want 409", recAgain.Code, recAgain.Body.String())
	}

	// Verify audit journal recorded the guardian decision.
	j := apDecode(t, apGET(t, aw, "/v1/approvals/journal", "s-owner", "good"))
	jRecs := j["records"].([]any)
	foundJournal := false
	for _, r := range jRecs {
		m := r.(map[string]any)
		if m["Kind"] == "desktop_quit_decision" || m["kind"] == "desktop_quit_decision" {
			foundJournal = true
		}
	}
	if !foundJournal {
		t.Fatalf("expected desktop_quit_decision in journal, got %+v", jRecs)
	}
}
