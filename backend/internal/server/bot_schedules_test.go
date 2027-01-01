package server

import (
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/store"
)

func TestBotPauseEnforcesChatAndPersistsRestart(t *testing.T) {
	profiles := filepath.Join(t.TempDir(), "profiles.json")
	e := newEnv(t, func(o *Options) { o.BotProfilesPath = profiles; o.AgentReplies = true })
	c := e.login("u-owner")
	bot := makeBot(t, e, c, "PauseBot")

	// Pause via POST /api/agents/{id}/pause
	r := e.do("POST", "/api/agents/"+bot.ID+"/pause", nil, reqOpt{cookie: c})
	wantStatus(t, r, 200, "")
	var pausedUser model.User
	r.json(t, &pausedUser)
	if pausedUser.Agent == nil || !pausedUser.Agent.Paused {
		t.Fatalf("expected Paused=true after pause, got %+v", pausedUser.Agent)
	}

	// DM the paused bot -> rejected with paused notice
	dmID := dmBot(t, e, c, bot.ID, "hello while paused")
	var sawPausedNotice bool
	for deadline := time.Now().Add(3 * time.Second); !sawPausedNotice && time.Now().Before(deadline); time.Sleep(25 * time.Millisecond) {
		_ = e.db.View(func(db *store.DB) error {
			for _, m := range db.Messages(dmID) {
				if m.AuthorID == bot.ID && strings.Contains(strings.ToLower(m.Content), "paused") {
					sawPausedNotice = true
				}
			}
			return nil
		})
	}
	if !sawPausedNotice {
		t.Fatalf("expected paused bot to refuse turn with paused notice")
	}

	// Restart server on the same SQLite DB
	dbPath := e.dbPath
	e.srv.Close()
	_ = e.db.Close()
	st2 := openDB(t, dbPath)
	e2 := newEnvOn(t, st2, dbPath, func(o *Options) { o.BotProfilesPath = profiles })
	var stillPaused bool
	_ = st2.View(func(db *store.DB) error {
		stillPaused = db.ChatToolPaused(bot.ID)
		return nil
	})
	if !stillPaused {
		t.Fatalf("expected paused state to persist across server restart")
	}

	// Resume via POST /api/agents/{id}/unpause
	c2 := e2.login("u-owner")
	r = e2.do("POST", "/api/agents/"+bot.ID+"/unpause", nil, reqOpt{cookie: c2})
	wantStatus(t, r, 200, "")
	_ = st2.View(func(db *store.DB) error {
		stillPaused = db.ChatToolPaused(bot.ID)
		return nil
	})
	if stillPaused {
		t.Fatalf("expected bot to be resumed after unpause")
	}
}

func TestBotSchedulesLifecycleValidationPauseRestart(t *testing.T) {
	profiles := filepath.Join(t.TempDir(), "profiles.json")
	now := time.Date(2026, 12, 29, 15, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clockFn := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }

	e := newEnv(t, func(o *Options) { o.Now = clockFn; o.BotProfilesPath = profiles })
	ownerCookie := e.login("u-owner")
	minorCookie := e.login("u-ym")
	bot := makeBot(t, e, ownerCookie, "SchedBot")

	// Minor cannot create a scheduled task
	r := e.do("POST", "/api/agents/"+bot.ID+"/schedules", map[string]any{
		"title": "Minor try", "kind": "interval", "interval_minutes": 10, "timezone": "UTC",
	}, reqOpt{cookie: minorCookie})
	wantStatus(t, r, 403, "")

	// Past one-time schedule rejected clearly
	r = e.do("POST", "/api/agents/"+bot.ID+"/schedules", map[string]any{
		"title": "Past task", "kind": "once", "run_at": now.Add(-5 * time.Minute).Format(time.RFC3339), "timezone": "UTC",
	}, reqOpt{cookie: ownerCookie})
	wantStatus(t, r, 400, "future")

	// Invalid timezone rejected
	r = e.do("POST", "/api/agents/"+bot.ID+"/schedules", map[string]any{
		"title": "Bad tz", "kind": "daily", "time_of_day": "09:00", "timezone": "Mars/Olympus",
	}, reqOpt{cookie: ownerCookie})
	wantStatus(t, r, 400, "time zone")

	// Create a valid one-time task 1 minute ahead
	r = e.do("POST", "/api/agents/"+bot.ID+"/schedules", map[string]any{
		"title": "Summarize workspace status", "kind": "once",
		"run_at": now.Add(1 * time.Minute).Format(time.RFC3339), "timezone": "UTC",
	}, reqOpt{cookie: ownerCookie})
	wantStatus(t, r, 200, "")
	var onceTask store.BotSchedule
	r.json(t, &onceTask)

	// Advance clock 2 minutes -> runs once, never twice
	mu.Lock()
	now = now.Add(2 * time.Minute)
	mu.Unlock()
	if n := e.srv.RunDueBotSchedules(); n != 1 {
		t.Fatalf("expected 1 due task run, got %d", n)
	}
	if n := e.srv.RunDueBotSchedules(); n != 0 {
		t.Fatalf("expected 0 on second tick (never run twice), got %d", n)
	}

	// Interval task -> edit -> pause bot -> held while paused
	r = e.do("POST", "/api/agents/"+bot.ID+"/schedules", map[string]any{
		"title": "Periodic check", "kind": "interval", "interval_minutes": 5, "timezone": "UTC",
	}, reqOpt{cookie: ownerCookie})
	wantStatus(t, r, 200, "")
	var intTask store.BotSchedule
	r.json(t, &intTask)

	r = e.do("PATCH", "/api/agents/"+bot.ID+"/schedules/"+intTask.ID, map[string]any{
		"title": "Periodic check updated",
	}, reqOpt{cookie: ownerCookie})
	wantStatus(t, r, 200, "")

	wantStatus(t, e.do("POST", "/api/agents/"+bot.ID+"/pause", nil, reqOpt{cookie: ownerCookie}), 200, "")
	mu.Lock()
	now = now.Add(6 * time.Minute)
	mu.Unlock()
	if n := e.srv.RunDueBotSchedules(); n != 0 {
		t.Fatalf("expected 0 tasks dispatched while paused, got %d", n)
	}
	var afterPaused store.BotSchedule
	_ = e.db.View(func(db *store.DB) error {
		afterPaused, _ = db.GetBotSchedule(intTask.ID)
		return nil
	})
	if afterPaused.LastRunStatus != "paused" {
		t.Fatalf("expected last_run_status=paused, got %q", afterPaused.LastRunStatus)
	}

	// Cancel interval task -> stops future runs, keeps past result
	r = e.do("POST", "/api/agents/"+bot.ID+"/schedules/"+intTask.ID+"/cancel", nil, reqOpt{cookie: ownerCookie})
	wantStatus(t, r, 200, "")
	var cancelled store.BotSchedule
	r.json(t, &cancelled)
	if cancelled.Enabled || cancelled.CancelledAt == "" || cancelled.LastRunStatus != "paused" {
		t.Fatalf("cancel should disable and keep last_run_status: %+v", cancelled)
	}

	// Create a task missed while server is off, then restart 10 minutes later
	r = e.do("POST", "/api/agents/"+bot.ID+"/schedules", map[string]any{
		"title": "Missed while off", "kind": "once",
		"run_at": now.Add(1 * time.Minute).Format(time.RFC3339), "timezone": "UTC",
	}, reqOpt{cookie: ownerCookie})
	wantStatus(t, r, 200, "")
	var missedTask store.BotSchedule
	r.json(t, &missedTask)

	dbPath := e.dbPath
	e.srv.Close()
	_ = e.db.Close()
	mu.Lock()
	now = now.Add(10 * time.Minute)
	mu.Unlock()
	st2 := openDB(t, dbPath)
	e2 := newEnvOn(t, st2, dbPath, func(o *Options) { o.Now = clockFn; o.BotProfilesPath = profiles })
	_ = e2

	var recovered store.BotSchedule
	_ = st2.View(func(db *store.DB) error {
		recovered, _ = db.GetBotSchedule(missedTask.ID)
		return nil
	})
	if recovered.LastRunStatus != "missed" || recovered.Enabled {
		t.Fatalf("expected missed once task to be marked missed and disabled, got %+v", recovered)
	}
}

func TestBotSchedulesNeverBypassApproval(t *testing.T) {
	now := time.Date(2026, 12, 29, 15, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clockFn := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	e := newEnv(t, func(o *Options) { o.Now = clockFn; o.BotProfilesPath = filepath.Join(t.TempDir(), "profiles.json") })
	c := e.login("u-owner")
	bot := makeBot(t, e, c, "PermBot")
	r := e.do("POST", "/api/agents/"+bot.ID+"/schedules", map[string]any{
		"title": "deploy release to production", "kind": "once",
		"run_at": now.Add(1 * time.Minute).Format(time.RFC3339), "timezone": "UTC",
	}, reqOpt{cookie: c})
	wantStatus(t, r, 200, "")
	mu.Lock()
	now = now.Add(2 * time.Minute)
	mu.Unlock()
	if n := e.srv.RunDueBotSchedules(); n != 1 {
		t.Fatalf("expected 1 run, got %d", n)
	}
	var list struct {
		Schedules []store.BotSchedule `json:"schedules"`
	}
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(25 * time.Millisecond) {
		r = e.do("GET", "/api/agents/"+bot.ID+"/schedules", nil, reqOpt{cookie: c})
		wantStatus(t, r, 200, "")
		r.json(t, &list)
		if len(list.Schedules) == 1 && list.Schedules[0].LastRunStatus != "" && list.Schedules[0].LastRunStatus != "running" {
			break
		}
	}
	if len(list.Schedules) != 1 || list.Schedules[0].LastRunStatus == "" || list.Schedules[0].LastRunStatus == "running" {
		t.Fatalf("expected terminal/approval run status, got %+v", list.Schedules)
	}
}

func TestBotSchedulesNoOverlapAndMidRunRestartOutcome(t *testing.T) {
	profiles := filepath.Join(t.TempDir(), "profiles.json")
	now := time.Date(2026, 12, 29, 15, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clockFn := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	e := newEnv(t, func(o *Options) { o.Now = clockFn; o.BotProfilesPath = profiles })
	c := e.login("u-owner")
	bot := makeBot(t, e, c, "OverlapBot")

	// Stub runner that stays in "running" state to simulate a long-running turn
	calls := 0
	e.srv.scheduledRunner = func(task store.BotSchedule) (string, string, string, string) {
		calls++
		return "running", "Running", "", ""
	}

	r := e.do("POST", "/api/agents/"+bot.ID+"/schedules", map[string]any{
		"title": "Fast 1m task", "kind": "interval", "interval_minutes": 1, "timezone": "UTC",
	}, reqOpt{cookie: c})
	wantStatus(t, r, 200, "")
	var task store.BotSchedule
	r.json(t, &task)

	// First due tick starts the run
	mu.Lock(); now = now.Add(2 * time.Minute); mu.Unlock()
	if n := e.srv.RunDueBotSchedules(); n != 1 || calls != 1 {
		t.Fatalf("expected 1 run, got n=%d calls=%d", n, calls)
	}
	// Next due tick while previous run is still "running" MUST NOT overlap
	mu.Lock(); now = now.Add(2 * time.Minute); mu.Unlock()
	if n := e.srv.RunDueBotSchedules(); n != 0 || calls != 1 {
		t.Fatalf("expected 0 overlapping runs while still running, got n=%d calls=%d", n, calls)
	}

	// Restart mid-run -> task outcome updates to "failed" ("Interrupted when app restarted")
	dbPath := e.dbPath
	e.srv.Close()
	_ = e.db.Close()
	st2 := openDB(t, dbPath)
	_ = newEnvOn(t, st2, dbPath, func(o *Options) { o.Now = clockFn; o.BotProfilesPath = profiles })
	var afterRestart store.BotSchedule
	_ = st2.View(func(db *store.DB) error {
		afterRestart, _ = db.GetBotSchedule(task.ID)
		return nil
	})
	if afterRestart.LastRunStatus != "failed" || !strings.Contains(afterRestart.LastRunSummary, "restarted") {
		t.Fatalf("expected mid-run restart to mark failed/restarted, got %+v", afterRestart)
	}
}
