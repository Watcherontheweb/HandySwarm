package server

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/store"
	"skeinworks/shim/internal/workers"
	"skeinworks/shim/internal/workers/fakeskeind"
)

// recorder wraps an adapter and records every dispatch: the proof that a held or refused job never reached a worker.
type recorder struct {
	workers.Adapter
	mu   sync.Mutex
	reqs []workers.JobRequest
}

func (r *recorder) Dispatch(ctx context.Context, req workers.JobRequest) (<-chan workers.Event, error) {
	r.mu.Lock()
	r.reqs = append(r.reqs, req)
	r.mu.Unlock()
	return r.Adapter.Dispatch(ctx, req)
}

func (r *recorder) sent() []workers.JobRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]workers.JobRequest(nil), r.reqs...)
}

func (e *env) jobs(cookie string) map[string]model.Job {
	var list []model.Job
	if cookie == "" { // every job, straight from the store
		_ = e.db.View(func(db *store.DB) error {
			for _, j := range db.JobsWithStatus("queued", "awaiting_approval", "running", "done", "failed", "canceled", "rejected", "active", "review") {
				list = append(list, j.Clone())
			}
			return nil
		})
	} else {
		r := e.do("GET", "/api/jobs", nil, reqOpt{cookie: cookie})
		wantStatus(e.t, r, 200, "")
		r.json(e.t, &list)
	}
	out := map[string]model.Job{}
	for _, j := range list {
		out[j.ID] = j
	}
	return out
}

// waitJob polls until pred holds for the job (or the newest dispatched job when id is "").
func (e *env) waitJob(cookie, id string, what string, pred func(model.Job) bool) model.Job {
	e.t.Helper()
	cookie = "" // job lists are administrator-only now (chatonly.go); read every job from the store
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		for _, j := range e.jobs(cookie) {
			if (id == "" && j.Kind != "" || j.ID == id) && pred(j) {
				return j
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	e.t.Fatalf("job %q never reached: %s (jobs: %+v)", id, what, e.jobs(cookie)[id])
	return model.Job{}
}

func statuses(j model.Job) string {
	var s []string
	for _, h := range j.History {
		s = append(s, h.Status)
	}
	return strings.Join(s, ">")
}

func newJobEnv(t *testing.T, a workers.Adapter, mut func(*Options)) (*env, *recorder) {
	rec := &recorder{Adapter: a}
	e := newEnv(t, func(o *Options) {
		o.AgentReplies, o.Adapter = true, rec
		if mut != nil {
			mut(o)
		}
	})
	return e, rec
}

func TestJobs_MentionRunsFullLifecycleOnLocal(t *testing.T) {
	e, rec := newJobEnv(t, workers.NewLocal(0.01), nil)
	w := e.login("u-owner")
	ws, _, err := e.dial(w, e.origin, "")
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	next(t, ws) // READY
	wantStatus(t, e.do("POST", "/api/channels/c-m6-spike/messages", map[string]string{"content": "@Coder One please fix the member list"}, reqOpt{cookie: w}), 200, "")
	j := e.waitJob(w, "", "done", func(j model.Job) bool { return j.Status == model.JobDone })
	if statuses(j) != "queued>running>done" || j.Adapter != "local" || j.AgentID != "a-coder-1" || j.Progress != 1 || j.Worker == "" {
		t.Fatalf("job = %s %+v", statuses(j), j)
	}
	if len(j.ToolCalls) != 2 || j.ToolCalls[0].Name != "read_file" || j.ToolCalls[1].Status != "ok" || j.ToolCalls[1].Result == "" {
		t.Fatalf("tool calls %+v", j.ToolCalls)
	}
	if !strings.Contains(j.Output, "fix the member list") || len(rec.sent()) != 1 {
		t.Fatalf("output %q, dispatches %d", j.Output, len(rec.sent()))
	}
	// the gateway carried the lifecycle: JOB_UPDATE running → done, and the reply streamed with tool cards
	var sawRunning, sawDone, sawToolRunning bool
	for !sawDone {
		ev := next(t, ws)
		switch ev.T {
		case "JOB_UPDATE":
			var x model.Job
			_ = jsonUnmarshal(ev.D, &x)
			sawRunning = sawRunning || x.Status == model.JobRunning
			sawDone = x.Status == model.JobDone
		case "MESSAGE_UPDATE":
			var m model.Message
			_ = jsonUnmarshal(ev.D, &m)
			for _, tc := range m.ToolCalls {
				sawToolRunning = sawToolRunning || tc.Status == "running"
			}
		}
	}
	if !sawRunning || !sawToolRunning {
		t.Fatalf("gateway: running=%v tool running=%v", sawRunning, sawToolRunning)
	}
	if !hasAudit(auditOf(e, w, "g-skein"), "job.dispatch", "allowed", "tools: read_file, run_tests") {
		t.Fatal("dispatch not audited")
	}
	var h workers.Health
	e.do("GET", "/api/workers/health", nil, reqOpt{cookie: w}).json(t, &h)
	if !h.OK || h.Adapter != "local" {
		t.Fatalf("health %+v", h)
	}
}

func TestJobs_CancelRunningAndQueued(t *testing.T) {
	e, _ := newJobEnv(t, workers.NewLocal(1), nil) // real timings: run_tests takes ~5 s
	w := e.login("u-owner")
	r := e.do("POST", "/api/jobs", map[string]string{"agent_id": "a-coder-1", "channel_id": "c-m6-spike", "prompt": "run the full test suite"}, reqOpt{cookie: w})
	wantStatus(t, r, 200, "")
	var j model.Job
	r.json(t, &j)
	e.waitJob(w, j.ID, "a tool running", func(j model.Job) bool {
		return j.Status == model.JobRunning && len(j.ToolCalls) > 0 && j.ToolCalls[len(j.ToolCalls)-1].Status == "running"
	})
	madam := e.login("u-madam") // HR in SkeinWorks: can see the job, can't cancel someone else's
	wantStatus(t, e.do("POST", "/api/jobs/"+j.ID+"/cancel", map[string]any{}, reqOpt{cookie: madam}), 403, "only for administrators")
	wantStatus(t, e.do("POST", "/api/jobs/"+j.ID+"/cancel", map[string]any{}, reqOpt{cookie: w}), 200, "")
	done := e.waitJob(w, j.ID, "canceled", func(j model.Job) bool { return j.Status == model.JobCanceled })
	if statuses(done) != "queued>running>canceled" {
		t.Fatalf("history %s", statuses(done))
	}
	var msg model.Message
	_ = e.db.View(func(db *store.DB) error { msg = *db.Message(done.ChannelID, done.MessageID); return nil })
	if msg.Streaming || !strings.Contains(msg.Content, "(canceled)") {
		t.Fatalf("message after cancel %+v", msg)
	}
	wantStatus(t, e.do("POST", "/api/jobs/"+j.ID+"/cancel", map[string]any{}, reqOpt{cookie: w}), 409, "already finished")
	wantStatus(t, e.do("POST", "/api/jobs/nope/cancel", map[string]any{}, reqOpt{cookie: w}), 404, "")
	wantStatus(t, e.do("POST", "/api/jobs/SW-214/cancel", map[string]any{}, reqOpt{cookie: w}), 404, "") // seeded history isn't a live job
	log := auditOf(e, w, "g-skein")
	if !hasAudit(log, "job.cancel", "allowed", "running") || false { // a chat-only member's cancel is refused by the chat-only gate before the job rules, so it is not in the job audit
		t.Fatal("cancels not audited")
	}
}

func TestJobs_GuardianApprovalHoldsThenDispatches(t *testing.T) {
	e, rec := newJobEnv(t, workers.NewLocal(0.01), nil)
	miss, madam, owner := e.login("u-miss"), e.login("u-madam"), e.login("u-owner")
	var room string
	_ = e.db.View(func(db *store.DB) error { room = db.FindRoom("g-home", "homework").ID; return nil })
	wantStatus(t, e.do("POST", "/api/channels/"+room+"/messages", map[string]string{"content": "@Homework Helper can you find volcano pictures for my report?"}, reqOpt{cookie: miss}), 200, "")
	j := e.waitJob(miss, "", "held", func(j model.Job) bool { return j.Status == model.JobAwaitingApproval && j.ID != "HW-1" })
	time.Sleep(150 * time.Millisecond)
	if len(rec.sent()) != 0 {
		t.Fatalf("a held job reached the worker: %+v", rec.sent())
	}
	var ap model.Approval
	_ = e.db.View(func(db *store.DB) error { ap = *db.Approval(j.ApprovalID); return nil })
	if ap.ApproverID != "u-madam" || ap.Status != "pending" || !strings.Contains(ap.Reason, "guardian") {
		t.Fatalf("approval %+v", ap)
	}
	// nobody else can release it: not Owner (owner of the house), not Miss herself
	wantStatus(t, e.do("POST", "/api/approvals/"+ap.ID, map[string]string{"decision": "approve"}, reqOpt{cookie: owner}), 403, "routed to someone else")
	wantStatus(t, e.do("POST", "/api/approvals/"+ap.ID, map[string]string{"decision": "approve"}, reqOpt{cookie: miss}), 403, "")
	if len(rec.sent()) != 0 {
		t.Fatal("refused approvals dispatched the job")
	}
	wantStatus(t, e.do("POST", "/api/approvals/"+ap.ID, map[string]string{"decision": "approve"}, reqOpt{cookie: madam}), 200, "")
	done := e.waitJob(miss, j.ID, "done", func(j model.Job) bool { return j.Status == model.JobDone })
	if statuses(done) != "awaiting_approval>queued>running>done" || done.ApprovedBy != "Madam" {
		t.Fatalf("history %s, approved by %q", statuses(done), done.ApprovedBy)
	}
	sent := rec.sent()
	if len(sent) != 1 || sent[0].JobID != j.ID || sent[0].ApprovedBy != "Madam" || strings.Join(sent[0].Grants, ",") != "Use Tools,Web Access" || sent[0].Tools[0].Name != "search_web" {
		t.Fatalf("dispatch %+v", sent)
	}
	if !strings.Contains(done.Output, "Thank you, Madam") {
		t.Fatalf("output %q", done.Output)
	}
	log := auditOf(e, e.login("u-owner"), "g-home")
	for _, a := range []string{"job.hold", "approval.decide", "job.resume"} {
		if !hasAudit(log, a, "allowed", "") {
			t.Fatalf("no %s audit", a)
		}
	}
	// The seeded request (ap-1 / HW-1) denied: rejected, never dispatched.
	wantStatus(t, e.do("POST", "/api/approvals/ap-1", map[string]string{"decision": "deny"}, reqOpt{cookie: madam}), 200, "")
	hw := e.waitJob(miss, "HW-1", "rejected", func(j model.Job) bool { return j.Status == model.JobRejected })
	if len(rec.sent()) != 1 || !strings.Contains(hw.Note, "Denied by Madam") {
		t.Fatalf("denied job dispatched or unexplained: %d %q", len(rec.sent()), hw.Note)
	}
	// Cancelling a held job withdraws its approval.
	wantStatus(t, e.do("POST", "/api/channels/"+room+"/messages", map[string]string{"content": "@Homework Helper search the web for lava photos"}, reqOpt{cookie: miss}), 200, "")
	h2 := e.waitJob(miss, "", "held again", func(x model.Job) bool { return x.Status == model.JobAwaitingApproval && x.ID != "HW-1" && x.ID != j.ID })
	wantStatus(t, e.do("POST", "/api/jobs/"+h2.ID+"/cancel", map[string]any{}, reqOpt{cookie: miss}), 403, "only for administrators") // chat-only minors cannot use the job API
	wantStatus(t, e.do("POST", "/api/jobs/"+h2.ID+"/cancel", map[string]any{}, reqOpt{cookie: e.login("u-owner")}), 200, "")
	wantStatus(t, e.do("POST", "/api/approvals/"+h2.ApprovalID, map[string]string{"decision": "approve"}, reqOpt{cookie: madam}), 409, "Already decided")
	if len(rec.sent()) != 1 {
		t.Fatal("canceled held job was dispatched")
	}
}

func TestJobs_RefusedJobsNeverDispatch(t *testing.T) {
	e, rec := newJobEnv(t, workers.NewLocal(0.01), nil)
	ym := e.login("u-ym")
	var room string
	_ = e.db.View(func(db *store.DB) error { room = db.FindRoom("g-home", "family").ID; return nil })
	// children and teens can't queue explicit jobs
	r := e.do("POST", "/api/jobs", map[string]string{"agent_id": "a-aide", "channel_id": room, "prompt": "do my homework"}, reqOpt{cookie: ym})
	wantStatus(t, r, 403, "only for administrators")
	// an agent outside the room's workspace is refused
	w := e.login("u-owner")
	wantStatus(t, e.do("POST", "/api/jobs", map[string]string{"agent_id": "a-coder-1", "channel_id": room, "prompt": "x"}, reqOpt{cookie: w}), 403, "not in this workspace")
	// a room you can't see is 404 before anything is planned
	wantStatus(t, e.do("POST", "/api/jobs", map[string]string{"agent_id": "a-coder-1", "channel_id": "c-m6-spike", "prompt": "x"}, reqOpt{cookie: ym}), 403, "only for administrators")
	wantStatus(t, e.do("POST", "/api/jobs", map[string]string{"agent_id": "a-aide", "channel_id": room, "prompt": "  "}, reqOpt{cookie: w}), 400, "")
	time.Sleep(100 * time.Millisecond)
	if len(rec.sent()) != 0 {
		t.Fatalf("refused jobs dispatched: %+v", rec.sent())
	}
	rejected := 0
	for _, j := range e.jobs(w) {
		if j.Status == model.JobRejected {
			rejected++
		}
	}
	if rejected != 1 { // the minor's explicit job is refused by the chat-only gate, so it is not recorded as a job
		t.Fatalf("rejections not recorded/audited (%d)", rejected)
	}
}

func TestJobs_PersistAcrossRestartAndRecover(t *testing.T) {
	e, _ := newJobEnv(t, workers.NewLocal(0.01), nil)
	w := e.login("u-owner")
	wantStatus(t, e.do("POST", "/api/channels/c-m6-spike/messages", map[string]string{"content": "@Checker check the diff"}, reqOpt{cookie: w}), 200, "")
	done := e.waitJob(w, "", "done", func(j model.Job) bool { return j.Status == model.JobDone })
	// leave one job "running" and one "queued" in the database, as a crash would
	_ = e.db.Update(func(db *store.DB) error {
		run := db.Job(done.ID).Clone()
		run.ID, run.Status, run.MessageID = "job-crashed", model.JobRunning, ""
		db.AddJob(&run)
		q := db.Job(done.ID).Clone()
		q.ID, q.Status, q.MessageID, q.ToolCalls, q.Output, q.History = "job-pending", model.JobQueued, "", nil, "", nil
		db.AddJob(&q)
		return nil
	})
	path := e.dbPath
	e.stop()
	f, _ := newJobEnvOn(t, path, workers.NewLocal(0.01))
	w = f.login("u-owner")
	after := f.jobs(w)[done.ID]
	if after.Status != model.JobDone || len(after.ToolCalls) != 1 || after.Output != done.Output || statuses(after) != "queued>running>done" {
		t.Fatalf("job changed across restart: %+v", after)
	}
	if c := f.jobs(w)["job-crashed"]; c.Status != model.JobFailed || !strings.Contains(statuses(c), "failed") {
		t.Fatalf("interrupted job: %+v", c)
	}
	f.waitJob(w, "job-pending", "re-dispatched after restart", func(j model.Job) bool { return j.Status == model.JobDone })
	if !hasAudit(auditOf(f, w, "g-skein"), "job.recover", "allowed", "restarted") {
		t.Fatal("recovery not audited")
	}
}

func newJobEnvOn(t *testing.T, path string, a workers.Adapter) (*env, *recorder) {
	rec := &recorder{Adapter: a}
	return newEnvOn(t, openDB(t, path), path, func(o *Options) { o.AgentReplies, o.Adapter = true, rec }), rec
}

func TestJobs_SkeindAdapterEndToEnd(t *testing.T) {
	fake := fakeskeind.New("tok-123", 0.01)
	sock := filepath.Join(t.TempDir(), "skeind.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{Handler: fake}
	go hs.Serve(ln)
	defer hs.Close()
	k, err := workers.NewSkeind("unix://"+sock, "tok-123", workers.SkeindOptions{})
	if err != nil {
		t.Fatal(err)
	}
	e, _ := newJobEnv(t, k, nil)
	w := e.login("u-owner")
	wantStatus(t, e.do("POST", "/api/channels/c-m6-spike/messages", map[string]string{"content": "@Coder Three tidy the store package"}, reqOpt{cookie: w}), 200, "")
	j := e.waitJob(w, "", "done via skeind", func(j model.Job) bool { return j.Status == model.JobDone })
	if j.Adapter != "skeind" || len(j.ToolCalls) != 2 || !strings.Contains(j.Worker, "Coder Three") {
		t.Fatalf("skeind job %+v", j)
	}
	var h workers.Health
	e.do("GET", "/api/workers/health", nil, reqOpt{cookie: w}).json(t, &h)
	if !h.OK || h.Adapter != "skeind" || h.Workers != 3 {
		t.Fatalf("health %+v", h)
	}
	// a worker that reaches for a tool outside the plan is stopped and audited
	fake.SetFaults(fakeskeind.Faults{RogueTool: "shell_exec"})
	fake.Local().SetDelay(1)
	wantStatus(t, e.do("POST", "/api/channels/c-m6-spike/messages", map[string]string{"content": "@Coder Two refactor the hub"}, reqOpt{cookie: w}), 200, "")
	rj := e.waitJob(w, "", "stopped", func(x model.Job) bool { return x.ID != j.ID && x.Status == model.JobCanceled })
	blocked := false
	for _, tc := range rj.ToolCalls {
		blocked = blocked || (tc.Name == "shell_exec" && tc.Status == "blocked")
	}
	if !blocked || !hasAudit(auditOf(e, w, "g-skein"), "job.tool_blocked", "blocked", "outside the approved plan") {
		t.Fatalf("rogue tool not blocked: %+v", rj.ToolCalls)
	}
	// skeind down: the job fails with the reason, nothing hangs
	fake.SetFaults(fakeskeind.Faults{FailWith: http.StatusServiceUnavailable})
	wantStatus(t, e.do("POST", "/api/channels/c-m6-spike/messages", map[string]string{"content": "@Coder One one more"}, reqOpt{cookie: w}), 200, "")
	fj := e.waitJob(w, "", "failed", func(x model.Job) bool { return x.Status == model.JobFailed })
	if !strings.Contains(fj.Note, "503") {
		t.Fatalf("failure note %q", fj.Note)
	}
	for _, a := range fake.Auths() {
		if a != "Bearer tok-123" {
			t.Fatalf("auth header %q", a)
		}
	}
}

func TestJobs_DMJobsStayPrivate(t *testing.T) {
	e, _ := newJobEnv(t, workers.NewLocal(0.01), nil)
	w, madam := e.login("u-owner"), e.login("u-madam")
	wantStatus(t, e.do("POST", "/api/channels/dm-a-aide/messages", map[string]string{"content": "private errand"}, reqOpt{cookie: w}), 200, "")
	j := e.waitJob(w, "", "done", func(j model.Job) bool { return j.Status == model.JobDone && j.ChannelID == "dm-a-aide" })
	wantStatus(t, e.do("GET", "/api/jobs", nil, reqOpt{cookie: madam}), 403, "only for administrators") // chat-only: no job list at all
	wantStatus(t, e.do("POST", "/api/jobs/"+j.ID+"/cancel", map[string]any{}, reqOpt{cookie: madam}), 403, "only for administrators")
	for _, a := range auditOf(e, e.login("u-owner"), "g-home") {
		if strings.Contains(a.Target, j.ID) {
			t.Fatal("routine DM job in the workspace audit log")
		}
	}
}

func jsonUnmarshal(d any, v any) error { return json.Unmarshal(d.(json.RawMessage), v) }

// addPermissiveWorkspace gives Miss and Homework Helper a second shared workspace in which they hold every permission.
func addPermissiveWorkspace(t *testing.T, e *env) {
	t.Helper()
	err := e.db.Update(func(db *store.DB) error {
		// (owned by an adult: the schema refuses a minor as a workspace owner)
		db.AddGuild(&model.Guild{ID: "g-lax", Name: "Lax", IconColor: "#000000", OwnerID: "u-owner"})
		db.AddRole(&model.Role{ID: "r-lax-all", GuildID: "g-lax", Name: "Everything", Permissions: ^uint64(0) >> 1, Scope: "any"})
		for _, u := range []string{"u-miss", "a-homework"} {
			db.AddMember(&model.Member{GuildID: "g-lax", UserID: u, Roles: []string{"r-lax-all"}, JoinedAt: db.Ago(1)})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func openDM(t *testing.T, e *env, cookie, agent string) string {
	t.Helper()
	var ch model.Channel
	r := e.do("POST", "/api/users/@me/channels", map[string]string{"recipient_id": agent}, reqOpt{cookie: cookie})
	wantStatus(t, r, 200, "")
	r.json(t, &ch)
	return ch.ID
}

// A minor with two shared workspaces, one permissive and one that needs a guardian: the DM gets the stricter rule.
func TestJobs_MinorDMMostRestrictiveWorkspaceWins(t *testing.T) {
	e, rec := newJobEnv(t, workers.NewLocal(0.01), nil)
	addPermissiveWorkspace(t, e)
	miss, madam := e.login("u-miss"), e.login("u-madam")
	dm := openDM(t, e, miss, "a-homework")
	wantStatus(t, e.do("POST", "/api/channels/"+dm+"/messages", map[string]string{"content": "can you find pictures of volcanoes?"}, reqOpt{cookie: miss}), 200, "")
	j := e.waitJob(miss, "", "held", func(j model.Job) bool { return j.ChannelID == dm && j.Status == model.JobAwaitingApproval })
	if j.GuildID != "g-home" || j.ApprovalID == "" {
		t.Fatalf("hold should come from g-home with an approval: %+v", j)
	}
	time.Sleep(300 * time.Millisecond)
	if len(rec.sent()) != 0 {
		t.Fatalf("a held DM reached a worker: %+v", rec.sent())
	}
	// Madam (the guardian) approves in g-home; only then does it dispatch.
	wantStatus(t, e.do("POST", "/api/approvals/"+j.ApprovalID, map[string]string{"decision": "approve"}, reqOpt{cookie: madam}), 200, "")
	done := e.waitJob(miss, j.ID, "done", func(x model.Job) bool { return x.Status == model.JobDone })
	if statuses(done) != "awaiting_approval>queued>running>done" || len(rec.sent()) != 1 {
		t.Fatalf("after approval: %s, %d dispatches", statuses(done), len(rec.sent()))
	}
	holds := 0
	for _, a := range auditOf(e, e.login("u-owner"), "g-home") {
		if a.Action == "job.hold" && strings.Contains(a.Target, j.ID) {
			holds++
		}
	}
	if holds != 1 {
		t.Fatalf("hold audited %d times in g-home", holds)
	}
}

// Every job in a minor's DM is in the workspace audit log (in each shared workspace), even a routine allowed one;
// an adult's routine DM still is not.
func TestJobs_MinorDMsAreAlwaysAudited(t *testing.T) {
	e, _ := newJobEnv(t, workers.NewLocal(0.01), nil)
	addPermissiveWorkspace(t, e)
	miss, owner := e.login("u-miss"), e.login("u-owner")
	dm := openDM(t, e, miss, "a-homework")
	wantStatus(t, e.do("POST", "/api/channels/"+dm+"/messages", map[string]string{"content": "what does a volcano do?"}, reqOpt{cookie: miss}), 200, "")
	j := e.waitJob(miss, "", "done", func(j model.Job) bool { return j.ChannelID == dm && j.Status == model.JobDone })
	if j.Need != 0 {
		t.Fatalf("test needs a routine, permission-free job: %+v", j)
	}
	n := 0
	for _, a := range auditOf(e, e.login("u-owner"), "g-home") {
		if a.Action == "job.dispatch" && strings.Contains(a.Target, j.ID) && a.Outcome == "allowed" && a.ActorID == "u-miss" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("minor's allowed DM job audited %d times in g-home (want 1)", n)
	}
	// ...and in the other shared workspace as well, for the people who can audit it.
	var lax int
	for _, a := range auditOf(e, miss, "g-lax") {
		if a.Action == "job.dispatch" && strings.Contains(a.Target, j.ID) {
			lax++
		}
	}
	if lax != 1 {
		t.Fatalf("minor's allowed DM job audited %d times in g-lax (want 1)", lax)
	}
	// An adult's routine DM job is unchanged: not in any workspace audit log.
	wantStatus(t, e.do("POST", "/api/channels/dm-a-aide/messages", map[string]string{"content": "private errand"}, reqOpt{cookie: owner}), 200, "")
	adult := e.waitJob(owner, "", "done", func(j model.Job) bool { return j.ChannelID == "dm-a-aide" && j.Status == model.JobDone })
	for _, g := range []string{"g-home", "g-skein"} {
		for _, a := range auditOf(e, owner, g) {
			if strings.Contains(a.Target, adult.ID) {
				t.Fatalf("adult's routine DM job in the %s audit log: %+v", g, a)
			}
		}
	}
}
