package server

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/store"
)

// ScheduledTurnRunner is the narrow execution seam for bot scheduled tasks.
// Today it uses the existing local chat turn path (invoke + dispatch); future
// cross-machine orchestration can plug in without changing schedule storage.
type ScheduledTurnRunner func(task store.BotSchedule) (status, summary, channelID, jobID string)

const missedScheduleGrace = 2 * time.Minute

func parseTimeOfDay(s string) (int, int, error) {
	parts := strings.Split(strings.TrimSpace(s), ":")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("time must be in HH:MM format")
	}
	h, err1 := strconv.Atoi(parts[0])
	m, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, 0, fmt.Errorf("time must be between 00:00 and 23:59")
	}
	return h, m, nil
}

func computeNextRun(kind, runAt, timeOfDay string, weekday, intervalMinutes int, tzName string, ref time.Time) (string, error) {
	tzName = strings.TrimSpace(tzName)
	if tzName == "" {
		tzName = "UTC"
	}
	loc, err := time.LoadLocation(tzName)
	if err != nil {
		return "", fmt.Errorf("unknown time zone %q", tzName)
	}
	refLocal := ref.In(loc)

	switch kind {
	case "once":
		if strings.TrimSpace(runAt) == "" {
			return "", fmt.Errorf("pick a date and time for a one-time task")
		}
		t, err := time.Parse(time.RFC3339, strings.TrimSpace(runAt))
		if err != nil {
			t, err = time.ParseInLocation("2006-01-02T15:04", strings.TrimSpace(runAt), loc)
			if err != nil {
				return "", fmt.Errorf("invalid date/time format")
			}
		}
		if !t.After(ref) {
			return "", fmt.Errorf("scheduled time must be in the future")
		}
		return t.UTC().Format(time.RFC3339), nil

	case "daily":
		h, m, err := parseTimeOfDay(timeOfDay)
		if err != nil {
			return "", err
		}
		cand := time.Date(refLocal.Year(), refLocal.Month(), refLocal.Day(), h, m, 0, 0, loc)
		if !cand.After(refLocal) {
			cand = cand.AddDate(0, 0, 1)
		}
		return cand.UTC().Format(time.RFC3339), nil

	case "weekly":
		if weekday < 0 || weekday > 6 {
			return "", fmt.Errorf("weekday must be 0 (Sunday) through 6 (Saturday)")
		}
		h, m, err := parseTimeOfDay(timeOfDay)
		if err != nil {
			return "", err
		}
		daysAhead := (weekday - int(refLocal.Weekday()) + 7) % 7
		cand := time.Date(refLocal.Year(), refLocal.Month(), refLocal.Day()+daysAhead, h, m, 0, 0, loc)
		if !cand.After(refLocal) {
			cand = cand.AddDate(0, 0, 7)
		}
		return cand.UTC().Format(time.RFC3339), nil

	case "interval":
		if intervalMinutes < 1 || intervalMinutes > 43200 {
			return "", fmt.Errorf("interval must be between 1 and 43200 minutes")
		}
		cand := ref.UTC().Add(time.Duration(intervalMinutes) * time.Minute).Truncate(time.Second)
		return cand.Format(time.RFC3339), nil

	default:
		return "", fmt.Errorf("schedule type must be once, daily, weekly, or interval")
	}
}

func (s *Server) canEditBotSchedules(db *store.DB, me, botID string) error {
	actor := db.User(me)
	if actor == nil || actor.AccountType != model.Human || actor.IsMinor {
		return fail(http.StatusForbidden, "Only adult members can manage scheduled tasks for a bot")
	}
	u := db.User(botID)
	if u == nil || u.AccountType != model.Agent || s.botProfiles.isDeleted(botID) {
		return fail(http.StatusNotFound, "Unknown bot")
	}
	return nil
}

func (s *Server) listBotSchedules(r *http.Request, me string) (any, error) {
	botID := r.PathValue("id")
	var out []store.BotSchedule
	err := s.opt.Store.View(func(db *store.DB) error {
		u := db.User(botID)
		if u == nil || u.AccountType != model.Agent || s.botProfiles.isDeleted(botID) {
			return fail(http.StatusNotFound, "Unknown bot")
		}
		out = db.ListBotSchedules(botID)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"schedules": out}, nil
}

type botSchedulePayload struct {
	Title           string `json:"title"`
	Kind            string `json:"kind"`
	RunAt           string `json:"run_at"`
	TimeOfDay       string `json:"time_of_day"`
	Weekday         int    `json:"weekday"`
	IntervalMinutes int    `json:"interval_minutes"`
	Timezone        string `json:"timezone"`
	Enabled         *bool  `json:"enabled"`
}

func (s *Server) createBotSchedule(r *http.Request, me string) (any, error) {
	botID := r.PathValue("id")
	var body botSchedulePayload
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	title := strings.TrimSpace(body.Title)
	if title == "" || len(title) > 1000 {
		return nil, fail(http.StatusBadRequest, "Describe what the bot should do (1-1000 characters)")
	}
	tz := strings.TrimSpace(body.Timezone)
	if tz == "" {
		tz = "UTC"
	}
	now := s.opt.Now().UTC()
	nextRun, err := computeNextRun(body.Kind, body.RunAt, body.TimeOfDay, body.Weekday, body.IntervalMinutes, tz, now)
	if err != nil {
		return nil, fail(http.StatusBadRequest, err.Error())
	}
	enabled := true
	if body.Enabled != nil {
		enabled = *body.Enabled
	}
	var created store.BotSchedule
	err = s.update(me, func(t *tx) error {
		if err := s.canEditBotSchedules(t.db, me, botID); err != nil {
			return err
		}
		nowISO := now.Format(time.RFC3339)
		created = store.BotSchedule{
			ID:              t.db.ID("sch"),
			BotID:           botID,
			CreatedBy:       me,
			Title:           title,
			Kind:            body.Kind,
			RunAt:           strings.TrimSpace(body.RunAt),
			TimeOfDay:       strings.TrimSpace(body.TimeOfDay),
			Weekday:         body.Weekday,
			IntervalMinutes: body.IntervalMinutes,
			Timezone:        tz,
			Enabled:         enabled,
			NextRunAt:       nextRun,
			CreatedAt:       nowISO,
			UpdatedAt:       nowISO,
		}
		if !enabled {
			created.NextRunAt = ""
		}
		t.db.PutBotSchedule(created)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return created, nil
}

func (s *Server) patchBotSchedule(r *http.Request, me string) (any, error) {
	botID := r.PathValue("id")
	sid := r.PathValue("sid")
	var body struct {
		Title           *string `json:"title"`
		Kind            *string `json:"kind"`
		RunAt           *string `json:"run_at"`
		TimeOfDay       *string `json:"time_of_day"`
		Weekday         *int    `json:"weekday"`
		IntervalMinutes *int    `json:"interval_minutes"`
		Timezone        *string `json:"timezone"`
		Enabled         *bool   `json:"enabled"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	now := s.opt.Now().UTC()
	var updated store.BotSchedule
	err := s.update(me, func(t *tx) error {
		if err := s.canEditBotSchedules(t.db, me, botID); err != nil {
			return err
		}
		cur, ok := t.db.GetBotSchedule(sid)
		if !ok || cur.BotID != botID {
			return fail(http.StatusNotFound, "Scheduled task not found")
		}
		if cur.CancelledAt != "" {
			return fail(http.StatusBadRequest, "Cancelled tasks cannot be edited; create a new task instead")
		}
		if body.Title != nil {
			tv := strings.TrimSpace(*body.Title)
			if tv == "" || len(tv) > 1000 {
				return fail(http.StatusBadRequest, "Describe what the bot should do (1-1000 characters)")
			}
			cur.Title = tv
		}
		if body.Kind != nil {
			cur.Kind = *body.Kind
		}
		if body.RunAt != nil {
			cur.RunAt = strings.TrimSpace(*body.RunAt)
		}
		if body.TimeOfDay != nil {
			cur.TimeOfDay = strings.TrimSpace(*body.TimeOfDay)
		}
		if body.Weekday != nil {
			cur.Weekday = *body.Weekday
		}
		if body.IntervalMinutes != nil {
			cur.IntervalMinutes = *body.IntervalMinutes
		}
		if body.Timezone != nil && strings.TrimSpace(*body.Timezone) != "" {
			cur.Timezone = strings.TrimSpace(*body.Timezone)
		}
		if body.Enabled != nil {
			cur.Enabled = *body.Enabled
		}
		if cur.Enabled {
			nextRun, err := computeNextRun(cur.Kind, cur.RunAt, cur.TimeOfDay, cur.Weekday, cur.IntervalMinutes, cur.Timezone, now)
			if err != nil {
				return fail(http.StatusBadRequest, err.Error())
			}
			cur.NextRunAt = nextRun
		} else {
			cur.NextRunAt = ""
		}
		cur.UpdatedAt = now.Format(time.RFC3339)
		t.db.PutBotSchedule(cur)
		updated = cur
		return nil
	})
	if err != nil {
		return nil, err
	}
	return updated, nil
}

// cancelBotSchedule: POST /api/agents/{id}/schedules/{sid}/cancel
// Stops future runs while keeping past run results. Any run already
// in progress finishes its current step (or may be cancelled in chat).
func (s *Server) cancelBotSchedule(r *http.Request, me string) (any, error) {
	botID := r.PathValue("id")
	sid := r.PathValue("sid")
	now := s.opt.Now().UTC()
	var updated store.BotSchedule
	err := s.update(me, func(t *tx) error {
		if err := s.canEditBotSchedules(t.db, me, botID); err != nil {
			return err
		}
		cur, ok := t.db.GetBotSchedule(sid)
		if !ok || cur.BotID != botID {
			return fail(http.StatusNotFound, "Scheduled task not found")
		}
		nowISO := now.Format(time.RFC3339)
		cur.Enabled = false
		cur.NextRunAt = ""
		if cur.CancelledAt == "" {
			cur.CancelledAt = nowISO
		}
		cur.UpdatedAt = nowISO
		t.db.PutBotSchedule(cur)
		updated = cur
		return nil
	})
	if err != nil {
		return nil, err
	}
	return updated, nil
}

func (s *Server) recoverMissedBotSchedules() {
	now := s.opt.Now().UTC()
	cutoff := now.Add(-missedScheduleGrace)
	_ = s.opt.Store.Update(func(db *store.DB) error {
		db.EnsureChatToolsTables()
		db.EnsureBotScheduleTables()
		for _, task := range db.ListAllEnabledBotSchedules() {
			changed := false
			if task.RunningRunID != "" || task.LastRunStatus == "running" {
				task.RunningRunID = ""
				task.LastRunAt = now.Format(time.RFC3339)
				task.LastRunStatus = "failed"
				task.LastRunSummary = "Interrupted when app restarted"
				task.UpdatedAt = now.Format(time.RFC3339)
				changed = true
			}
			if task.NextRunAt != "" {
				if due, err := time.Parse(time.RFC3339, task.NextRunAt); err == nil && due.Before(cutoff) {
					task.LastRunAt = now.Format(time.RFC3339)
					task.LastRunStatus = "missed"
					task.LastRunSummary = "Skipped: app was off at the scheduled time"
					if task.Kind == "once" {
						task.Enabled = false
						task.NextRunAt = ""
					} else if next, err := computeNextRun(task.Kind, task.RunAt, task.TimeOfDay, task.Weekday, task.IntervalMinutes, task.Timezone, now); err == nil {
						task.NextRunAt = next
					}
					task.UpdatedAt = now.Format(time.RFC3339)
					changed = true
				}
			}
			if changed {
				db.PutBotSchedule(task)
			}
		}
		return nil
	})
}

func (s *Server) startBotScheduler() {
	s.recoverMissedBotSchedules()
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-t.C:
				s.RunDueBotSchedules()
			}
		}
	}()
}

// RunDueBotSchedules claims and runs every due scheduled task once.
func (s *Server) RunDueBotSchedules() int {
	now := s.opt.Now().UTC()
	nowISO := now.Format(time.RFC3339)

	var claimed []store.BotSchedule
	_ = s.opt.Store.Update(func(db *store.DB) error {
		db.EnsureBotScheduleTables()
		for _, task := range db.ListAllEnabledBotSchedules() {
			// Never overlap: skip if previous run is still in progress.
			if task.RunningRunID != "" || task.LastRunStatus == "running" || task.NextRunAt == "" {
				continue
			}
			due, err := time.Parse(time.RFC3339, task.NextRunAt)
			if err != nil || due.After(now) {
				continue
			}
			// Paused bot takes no scheduled runs: mark held without claiming or dispatching.
			if db.ChatToolPaused(task.BotID) {
				task.LastRunAt = nowISO
				task.LastRunStatus = "paused"
				task.LastRunSummary = "Held while bot is paused"
				if task.Kind != "once" {
					if next, err := computeNextRun(task.Kind, task.RunAt, task.TimeOfDay, task.Weekday, task.IntervalMinutes, task.Timezone, now); err == nil {
						task.NextRunAt = next
					}
				}
				task.UpdatedAt = nowISO
				db.PutBotSchedule(task)
				continue
			}
			// Atomically claim and advance next_run_at before dispatching so a task never runs twice.
			runID := db.ID("srun")
			task.RunningRunID = runID
			task.LastRunAt = nowISO
			task.LastRunStatus = "running"
			task.LastRunSummary = "Running scheduled task"
			if task.Kind == "once" {
				task.Enabled = false
				task.NextRunAt = ""
			} else if next, err := computeNextRun(task.Kind, task.RunAt, task.TimeOfDay, task.Weekday, task.IntervalMinutes, task.Timezone, now); err == nil {
				task.NextRunAt = next
			} else {
				task.Enabled = false
				task.NextRunAt = ""
			}
			task.UpdatedAt = nowISO
			db.PutBotSchedule(task)
			claimed = append(claimed, task)
		}
		return nil
	})

	for _, task := range claimed {
		runner := s.scheduledRunner
		if runner == nil {
			runner = s.defaultScheduledTurnRunner
		}
		status, summary, chID, jobID := runner(task)
		doneISO := s.opt.Now().UTC().Format(time.RFC3339)
		_ = s.opt.Store.Update(func(db *store.DB) error {
			cur, ok := db.GetBotSchedule(task.ID)
			if !ok {
				return nil
			}
			if chID != "" {
				cur.LastRunChannelID = chID
			}
			if jobID != "" {
				cur.LastRunJobID = jobID
				if j := db.Job(jobID); j != nil {
					switch j.Status {
					case model.JobDone:
						status, summary = "finished", "Finished"
					case model.JobAwaitingApproval:
						status, summary = "awaiting_approval", "Waiting for approval"
					case model.JobRejected:
						status = "blocked"
						if j.Note != "" { summary = j.Note } else { summary = "Blocked by current permissions" }
					case model.JobFailed, model.JobCanceled:
						status = "failed"
						if j.Note != "" { summary = j.Note } else { summary = "Failed" }
					}
				}
			}
			if status != "running" {
				cur.RunningRunID = ""
			}
			cur.LastRunAt = doneISO
			cur.LastRunStatus = status
			cur.LastRunSummary = summary
			cur.UpdatedAt = doneISO
			db.PutBotSchedule(cur)
			return nil
		})
	}
	return len(claimed)
}

func (s *Server) defaultScheduledTurnRunner(task store.BotSchedule) (string, string, string, string) {
	var chID string
	var earlyStatus, earlySummary string

	err := s.update(task.CreatedBy, func(t *tx) error {
		bot := t.db.User(task.BotID)
		if bot == nil || bot.AccountType != model.Agent || s.botProfiles.isDeleted(task.BotID) {
			earlyStatus, earlySummary = "error", "Bot no longer exists"
			return nil
		}
		if t.db.ChatToolPaused(task.BotID) {
			earlyStatus, earlySummary = "paused", "Held while bot is paused"
			return nil
		}
		dm := t.db.FindDM(task.CreatedBy, task.BotID)
		if dm == nil {
			dm = &model.Channel{
				ID:         t.db.ID("dm"),
				Kind:       "dm",
				Name:       bot.DisplayName,
				Recipients: []string{task.CreatedBy, task.BotID},
				AgentIDs:   []string{task.BotID},
			}
			t.db.AddChannel(dm)
			t.emit("CHANNEL_CREATE", *dm, map[string]bool{task.CreatedBy: true})
		}
		chID = dm.ID
		m := &model.Message{
			ID:        t.db.ID("m"),
			ChannelID: dm.ID,
			AuthorID:  task.CreatedBy,
			Content:   "[Scheduled] " + task.Title,
			CreatedAt: t.db.NowISO(),
		}
		t.db.AddMessage(m)
		t.emit("MESSAGE_CREATE", *m, audChannel(t.db, dm))
		return nil
	})
	if err != nil {
		return "failed", err.Error(), chID, ""
	}
	if earlyStatus != "" {
		return earlyStatus, earlySummary, chID, ""
	}
	job, invErr := s.dispatch(invocation{
		requester: task.CreatedBy,
		agentID:   task.BotID,
		channelID: chID,
		prompt:    task.Title,
		kind:      "dm",
	})
	if invErr != nil {
		return "blocked", invErr.Error(), chID, ""
	}
	if job == nil {
		return "failed", "No job created", chID, ""
	}
	switch job.Status {
	case model.JobDone:
		return "finished", "Finished", chID, job.ID
	case model.JobAwaitingApproval:
		return "awaiting_approval", "Waiting for approval", chID, job.ID
	case model.JobRejected:
		return "blocked", "Blocked by current permissions", chID, job.ID
	case model.JobFailed, model.JobCanceled:
		return "failed", "Failed", chID, job.ID
	default:
		return "running", "Running", chID, job.ID
	}
}
