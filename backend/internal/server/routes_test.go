package server

import (
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// expectedRoutes is the complete route table. A route that is dropped, renamed or re-methoded by a router change
// fails here instead of in the browser. (The two dev-login routes exist only in -tags devlogin builds.)
var expectedRoutes = []string{
	"GET /api/auth/session",
	"POST /api/auth/login",
	"POST /api/auth/bootstrap",
	"POST /api/auth/recover",
	"POST /api/auth/enroll",
	"POST /api/auth/logout",
	"POST /api/guilds/{id}/invites",
	"GET /api/gateway/ready",
	"POST /api/gateway/poll",
	"GET /api/channels/{id}/messages",
	"POST /api/channels/{id}/messages",
	"POST /api/users/@me/channels", "GET /api/users/@me/private-contacts", "POST /api/webbots", "POST /api/webbots/{id}/test",
	"POST /api/agents",
	"POST /api/agents/{id}/pause",
	"POST /api/agents/{id}/unpause",
	"GET /api/agents/{id}/schedules",
	"POST /api/agents/{id}/schedules",
	"PATCH /api/agents/{id}/schedules/{sid}",
	"POST /api/agents/{id}/schedules/{sid}/cancel",
	"PATCH /api/agents/{id}", "GET /api/agents/{id}/answers", "GET /api/answer-options",
	"DELETE /api/agents/{id}",
	"GET /api/agent-links",
	"GET /api/agents/mine",
	"PUT /api/agent-links/{id}",
	"PUT /api/agents/{id}/tools",
	"GET /api/lines", "GET /api/routing/prefs",
	"GET /api/model-lines", "POST /api/model-lines",
	"DELETE /api/images/backends/{id}", "GET /api/images/backends", "GET /api/images/backends/{id}/models", "GET /api/images/file/{name}", "GET /api/images/managed", "GET /api/images/plugins", "GET /api/images/settings",
	"POST /api/images/backends", "POST /api/images/choices/{id}", "POST /api/images/redo", "POST /api/images/detect", "POST /api/images/generate", "POST /api/images/managed/download", "POST /api/images/managed/start", "POST /api/images/managed/stop", "PUT /api/images/settings",
	"GET /api/agents/{id}/tools",
	"GET /api/bots/{id}/history",
	"GET /api/guilds/{id}/audit-log",
	"GET /api/guilds/{id}/chat-access",
	"PUT /api/guilds/{id}/chat-access/{uid}",
	"POST /api/guilds/{id}/roles",
	"PATCH /api/guilds/{id}/roles/{rid}",
	"DELETE /api/guilds/{id}/roles/{rid}", "DELETE /api/webbots/{id}",
	"PUT /api/guilds/{id}/members/{uid}/roles/{rid}",
	"DELETE /api/guilds/{id}/members/{uid}/roles/{rid}",
	"GET /api/guilds/{id}/templates/{tid}/preview",
	"POST /api/guilds/{id}/templates/{tid}/apply",
	"POST /api/approvals/{id}",
	"GET /api/jobs",
	"POST /api/jobs",
	"POST /api/jobs/{id}/cancel", "GET /api/trust-window", "POST /api/trust-window/lock", "PUT /api/trust-window", "POST /api/jobs/{id}/questions/{call}/answer", "POST /api/jobs/{id}/questions/{call}/dismiss",
	"GET /api/workers/health",
	"GET /api/workspaces",
	"POST /api/guilds",
	"POST /api/guilds/{id}/agents",
	"GET /api/setup-clone/imports", "GET /api/setup-clone/pending-review", "GET /api/setup-clone/status", "GET /api/setup-clone/tools", "GET /api/setup/backupkey",
	"GET /api/tools/capabilities",
	"POST /api/setup/backupkey/generate",
	"POST /api/setup-clone/answer", "POST /api/setup-clone/import", "POST /api/setup-clone/scan", "POST /api/setup-clone/tools/enable", "POST /api/setup-clone/undo", "POST /api/setup/backupkey/confirm",
	"PUT /api/channels/{cid}/messages/{mid}/reactions/{emoji}",
	"DELETE /api/channels/{cid}/messages/{mid}/reactions/{emoji}",
	"GET /api/channels/{cid}/messages/{mid}/reactions/{emoji}",
	"PATCH /api/channels/{cid}/messages/{mid}",
	"DELETE /api/channels/{cid}/messages/{mid}",
	"GET /api/channels/{cid}/messages/{mid}/history",
	"PUT /api/channels/{cid}/pins/{mid}",
	"PUT /api/frontman/background",
	"DELETE /api/channels/{cid}/pins/{mid}",
	"GET /api/channels/{cid}/pins",
	"POST /api/channels/{cid}/attachments",
	"GET /api/attachments/{id}",
	"GET /api/search",
	"POST /api/guilds/{gid}/channels",
	"PATCH /api/channels/{cid}",
	"DELETE /api/channels/{cid}",
	"PATCH /api/guilds/{gid}/channels/positions",
	"PATCH /api/guilds/{gid}",
	"DELETE /api/guilds/{gid}",
	"DELETE /api/guilds/{gid}/members/{uid}",
	"GET /api/users/@me/prefs", "GET /api/webbots", "GET /api/webbots/audit",
	"GET /api/intake/settings", "GET /api/agent-actions/settings", "PUT /api/agent-actions/settings", "POST /api/agent-actions/{id}/confirm", "POST /api/agent-actions/{id}/cancel", "POST /api/agent-actions/{id}/undo", "POST /api/agent-actions/{id}/client-result", "PUT /api/intake/settings", "POST /api/intake/{id}/edited", "GET /api/intake/data", "DELETE /api/intake/data",
	"PUT /api/routing/prefs", "PUT /api/users/@me/prefs",
	"POST /api/support/preview", "POST /api/support/send", "POST /api/support/recording", "POST /api/support/followups",
	"GET /api/guilds/{gid}/account-profiles",
	"PUT /api/guilds/{gid}/members/{uid}/account-profile",
	"POST /api/companion/v1/pair",
	"GET /api/companion/v1/policy",
	"POST /api/companion/v1/ledger",
	"POST /api/companion/v1/activity",
	"POST /api/companion/v1/events",
	"POST /api/companion/v1/heartbeat",
	"POST /api/companion/v1/time-requests",
	"GET /api/companion/swarm-hint", "GET /api/companion/v1/decisions",
	"GET /api/guilds/{gid}/companions",
	"POST /api/guilds/{gid}/companions/pair-offers", "POST /api/guilds/{gid}/kids/{uid}/companion/bonus",
	"GET /api/guilds/{gid}/kids/{uid}/companion",
	"PUT /api/guilds/{gid}/kids/{uid}/companion/plan",
	"GET /api/guilds/{gid}/kids/{uid}/companion/activity", "GET /api/guilds/{gid}/kids/{uid}/companion/digest", "GET /api/guilds/{gid}/kids/{uid}/companion/digest/weekly",
	"GET /api/guilds/{gid}/kids/{uid}/companion/presets",
	"POST /api/guilds/{gid}/kids/{uid}/companion/devices/{cid}/unpair",
	"POST /api/guilds/{gid}/kids/{uid}/companion/devices/{cid}/offline-code",
	"GET /api/guilds/{gid}/kids/{uid}/companion/retention", "PUT /api/guilds/{gid}/kids/{uid}/companion/retention",
	"POST /api/guilds/{gid}/kids/{uid}/companion/activity/clear", "GET /api/guilds/{gid}/kids/{uid}/companion/child-notice", "PUT /api/guilds/{gid}/kids/{uid}/companion/child-notice",
	"POST /api/guilds/{gid}/kids/{uid}/companion/chores/confirm",
	"POST /api/guilds/{gid}/kids/{uid}/companion/plan-design", "GET /api/guilds/{gid}/kids/{uid}/companion/plan-drafts",
	"POST /api/guilds/{gid}/kids/{uid}/companion/plan-drafts", "POST /api/guilds/{gid}/kids/{uid}/companion/plan-drafts/{did}/approve",
	"POST /api/guilds/{gid}/kids/{uid}/companion/plan-drafts/{did}/reject",
	"GET /api/guilds/{gid}/kids/{uid}/companion/digest/delivery", "POST /api/guilds/{gid}/kids/{uid}/companion/digest/deliver",
	"GET /api/engines/paid",
	"GET /api/frontman/background", "GET /api/frontman/background-jobs",
	"POST /api/setup/backupkey/link",
	"POST /api/auth/passkey/register/start",
	"POST /api/auth/passkey/register/finish",
	"GET /api/auth/passkeys",
	"DELETE /api/auth/passkeys/{id}",
	"GET /ws",
}

var devRoutes = []string{"GET /api/auth/dev-personas", "POST /api/auth/dev-login"}

func TestRoutes_TableIsExactlyTheExpectedSet(t *testing.T) {
	e := newEnv(t, nil)
	var got []string
	err := walkRoutes(e.srv.router, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		got = append(got, method+" "+route)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	want := slices.Clone(expectedRoutes)
	if devLoginCompiled {
		want = append(want, devRoutes...)
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("route table changed\n got: %v\nwant: %v", got, want)
	}
}

// Path parameters must arrive through r.PathValue, or every handler reading {id} would see "".
func TestRoutes_PathParametersReachHandlers(t *testing.T) {
	e := newEnv(t, nil)
	c := e.login("u-owner")
	wantStatus(t, e.do("GET", "/api/channels/does-not-exist/messages", nil, reqOpt{cookie: c}), 404, "Unknown room")
	wantStatus(t, e.do("GET", "/api/guilds/does-not-exist/audit-log", nil, reqOpt{cookie: c}), 404, "Unknown workspace")
	wantStatus(t, e.do("POST", "/api/approvals/nope", map[string]string{"decision": "approve"}, reqOpt{cookie: c}), 404, "Unknown approval")
	wantStatus(t, e.do("POST", "/api/jobs/nope/cancel", map[string]any{}, reqOpt{cookie: c}), 404, "Unknown job")
}

// The old "/api/" subtree pattern answered every unregistered API request, including a registered path with the wrong
// method, with the JSON 404, never with a 405 and never with the SPA.
func TestRoutes_UnknownAPIIsJSON404(t *testing.T) {
	dist := t.TempDir()
	writeFile(t, filepath.Join(dist, "index.html"), "<!doctype html>")
	e := newEnv(t, func(o *Options) { o.DistDir = dist })
	c := e.login("u-owner")
	for _, rc := range []struct{ method, path string }{
		{"GET", "/api/nope"}, {"POST", "/api/nope"}, {"GET", "/api/auth/nope"}, {"GET", "/api/guilds/g-home/nope"},
		{"GET", "/api/auth/login"}, {"DELETE", "/api/jobs"}, {"GET", "/api/auth/recover"},
	} {
		r := e.do(rc.method, rc.path, nil, reqOpt{cookie: c})
		wantStatus(t, r, 404, "No such endpoint")
		if ct := r.header.Get("Content-Type"); !strings.Contains(ct, "application/json") {
			t.Errorf("%s %s: Content-Type %q", rc.method, rc.path, ct)
		}
	}
}

// Outside /api/ the static handler answers: the SPA for GET and HEAD, its own JSON 405 for other methods.
func TestRoutes_SPAFallbackAndMethods(t *testing.T) {
	dist := t.TempDir()
	writeFile(t, filepath.Join(dist, "index.html"), "<!doctype html><div id=root></div>")
	e := newEnv(t, func(o *Options) { o.DistDir = dist })
	c := e.login("u-owner")
	for _, p := range []string{"/", "/channels/g-skein/c-m6-spike", "/settings/g-home/roles"} {
		r := e.do("GET", p, nil, reqOpt{cookie: c})
		if r.status != 200 || !strings.Contains(r.header.Get("Content-Type"), "text/html") {
			t.Errorf("GET %s: status %d, Content-Type %q", p, r.status, r.header.Get("Content-Type"))
		}
	}
	if r := e.do("HEAD", "/channels/x", nil, reqOpt{cookie: c}); r.status != 200 || len(r.body) != 0 {
		t.Errorf("HEAD /channels/x: status %d, %d body bytes", r.status, len(r.body))
	}
	for _, rc := range []struct{ method, path string }{{"POST", "/channels/x"}, {"DELETE", "/ws"}, {"PUT", "/"}} {
		wantStatus(t, e.do(rc.method, rc.path, map[string]any{}, reqOpt{cookie: c}), 405, "Method not allowed")
	}
}

// A GET route answers HEAD, as the ServeMux pattern did.
func TestRoutes_HeadFollowsGet(t *testing.T) {
	e := newEnv(t, nil)
	c := e.login("u-owner")
	r := e.do("HEAD", "/api/gateway/ready", nil, reqOpt{cookie: c})
	if r.status != 200 || len(r.body) != 0 {
		t.Fatalf("HEAD /api/gateway/ready: status %d, %d body bytes", r.status, len(r.body))
	}
}

// The Host allow-list and security headers wrap the router (every path, 404s included); the CSRF/Origin check stays in
// each handler wrapper, exactly as before the swap.
func TestRoutes_SecurityLayerWrapsEverything(t *testing.T) {
	e := newEnv(t, nil)
	c := e.login("u-owner")
	wantStatus(t, e.do("GET", "/api/jobs", nil, reqOpt{host: "attacker.example:80"}), 421, "Unknown host")
	wantStatus(t, e.do("GET", "/nowhere", nil, reqOpt{host: "attacker.example:80"}), 421, "Unknown host")
	wantStatus(t, e.do("POST", "/api/jobs", map[string]string{"prompt": "x"}, reqOpt{cookie: c, noCSRF: true}), 403, "X-Skein-Request")
	wantStatus(t, e.do("POST", "/api/jobs", map[string]string{"prompt": "x"}, reqOpt{cookie: c, origin: str("http://evil.example")}), 403, "Origin")
	for _, p := range []string{"/api/jobs", "/api/nope", "/nowhere"} {
		r := e.do("GET", p, nil, reqOpt{cookie: c})
		for _, h := range []string{"Content-Security-Policy", "X-Content-Type-Options", "Referrer-Policy"} {
			if r.header.Get(h) == "" {
				t.Errorf("GET %s: missing %s", p, h)
			}
		}
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// The App Store is not part of this release. Its endpoints behind the node
// bridge must not reach the node, while the rest of the bridge keeps working.
func TestRoutes_AppStoreDisabledUntilV2(t *testing.T) {
	for _, r := range expectedRoutes {
		if strings.Contains(r, "/api/store") || strings.Contains(r, "/v1/store") {
			t.Errorf("App Store route is expected in this release: %s", r)
		}
	}
	e := newEnv(t, nil)
	reached := 0
	AttachNodeBridge(e.srv, func(w http.ResponseWriter, r *http.Request, principal, sessionID, nodePath string) {
		reached++
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("{}"))
	})
	c := e.login("u-owner")
	for _, p := range []string{"/api/node/v1/store", "/api/node/v1/store/list", "/api/node/v1/store/app", "/api/node/v1/store/install-screen", "/api/node/v1/store/prepare", "/api/node/v1/store/refresh"} {
		r := e.do("POST", p, map[string]any{}, reqOpt{cookie: c})
		if appStoreCompiled {
			if r.status != 200 {
				t.Errorf("%s with appstore build = %d, want 200", p, r.status)
			}
		} else {
			wantStatus(t, r, 404, "No such endpoint")
		}
	}
	if !appStoreCompiled && reached != 0 {
		t.Fatalf("disabled App Store reached the node %d times", reached)
	}
	before := reached
	r := e.do("POST", "/api/node/v1/protocols/presets", map[string]any{}, reqOpt{cookie: c})
	if r.status != 200 || reached != before+1 {
		t.Fatalf("protocol presets route = %d, reached %d -> %d", r.status, before, reached)
	}
}
