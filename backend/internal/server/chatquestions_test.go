package server

import (
	"testing"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/node/chatloop"
	"skeinworks/shim/internal/store"
)

func TestAskQuestionAnswerFromPasswordSession(t *testing.T) {
	e := newEnv(t, nil)
	owner := e.login("u-owner")
	other := e.login("u-madam")

	rt := e.srv.chatTools()
	args, _, err := chatloop.ParseAskUser("{\"question\":\"Pick\",\"options\":[\"Red\",\"Blue\"],\"allow_custom\":true}")
	if err != nil {
		t.Fatal(err)
	}
	rt.loop.Ask.Hold("job-q", "call-q", "u-owner", args)

	if err := e.db.Update(func(db *store.DB) error {
		db.AddJob(&model.Job{
			ID: "job-q", RequestedBy: "u-owner", Status: model.JobRunning, CreatedAt: "2026-12-30T16:00:00.000Z", UpdatedAt: "2026-12-30T16:00:00.000Z",
			ToolCalls: []model.ToolCall{{ID: "call-q", Name: chatloop.ToolAskUser, Status: "waiting", Args: "{\"question\":\"Pick\",\"options\":[\"Red\",\"Blue\"]}"}},
		})
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	r := e.do("POST", "/api/jobs/job-q/questions/call-q/answer", map[string]any{"option": 0}, reqOpt{})
	if r.status != 401 {
		t.Fatalf("signed out: %d %s", r.status, r.body)
	}
	r = e.do("POST", "/api/jobs/job-q/questions/call-q/answer", map[string]any{"option": 0}, reqOpt{cookie: other})
	if r.status != 403 {
		t.Fatalf("other person: %d %s", r.status, r.body)
	}
	r = e.do("POST", "/api/jobs/job-q/questions/call-q/answer", map[string]any{"option": 9}, reqOpt{cookie: owner})
	if r.status != 409 {
		t.Fatalf("option not offered: %d %s", r.status, r.body)
	}
	// A password sign-in may answer: answering runs nothing.
	r = e.do("POST", "/api/jobs/job-q/questions/call-q/answer", map[string]any{"option": 1}, reqOpt{cookie: owner})
	if r.status != 200 {
		t.Fatalf("password session answer: %d %s", r.status, r.body)
	}
	r = e.do("POST", "/api/jobs/job-q/questions/call-q/answer", map[string]any{"option": 0}, reqOpt{cookie: owner})
	if r.status != 409 {
		t.Fatalf("second answer: %d %s", r.status, r.body)
	}
}
