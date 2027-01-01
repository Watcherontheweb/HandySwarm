package swarmdecomp

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

func (r *JobRunner) RecheckJob(_ context.Context, jobID string) (JobState, error) {
	r.mu.Lock()
	entry, ok := r.jobs[jobID]
	if !ok {
		r.mu.Unlock()
		return JobState{}, fmt.Errorf("unknown job %q", jobID)
	}
	st := cloneJobState(entry.state)
	req := entry.req
	if st.Status == JobStatusRunning || st.Status == JobStatusPlanning || st.Status == JobStatusRecombining || st.Status == JobStatusChecking {
		r.mu.Unlock()
		return JobState{}, errors.New("job is still running")
	}
	if st.Recombine.Status != "completed" {
		r.mu.Unlock()
		return JobState{}, errors.New("parts have not finished combining yet; cannot re-run check")
	}
	if st.Checker.Status == "approved" {
		r.mu.Unlock()
		return st, nil
	}
	if strings.TrimSpace(req.JobID) == "" {
		req.JobID = st.JobID
		req.Objective = st.Objective
		req.PassCondition = st.PassCondition
		req.TaskClass = st.TaskClass
		req.RepoDir = st.RepoDir
		req.BaseRef = st.BaseRef
		req.VerifyCommand = append([]string(nil), st.VerifyCommand...)
		if req.UnitTimeoutSec <= 0 {
			req.UnitTimeoutSec = 180
		}
	}
	unitWorkers := make(map[string]Worker, len(st.Units))
	for _, u := range st.Units {
		unitWorkers[u.UnitID] = Worker{
			ID:          u.ModelID,
			Model:       u.ModelID,
			ModelFamily: u.ModelFamily,
			HostID:      u.MachineID,
		}
	}
	runCtx, cancel := context.WithCancel(context.Background())
	entry.cancel = cancel
	entry.done = make(chan struct{})
	r.mu.Unlock()

	r.updateState(entry, func(s *JobState) {
		s.Status = JobStatusChecking
		s.Phase = "checking"
		s.Error = ""
		s.FinishedAt = nil
		s.Checker.Status = "pending"
		s.Checker.Reason = ""
	})

	go func() {
		defer close(entry.done)
		defer cancel()
		merged := st.Recombine.MergedText
		kind := kindOf(req, nil)
		fullEvidence := r.buildCheckerEvidence(req, entry, merged)
		checkErr := r.runCrossFamilyChecker(runCtx, entry, req, unitWorkers, nil, fullEvidence, "", merged, kind)
		if checkErr != nil {
			r.failJob(entry, "checking", checkErr.Error())
			return
		}
		now := r.cfg.Clock()
		r.updateState(entry, func(s *JobState) {
			s.Status = JobStatusCompleted
			s.Phase = "completed"
			s.Error = ""
			s.WaitingForModel = ""
			s.WaitingSince = nil
			s.FinishedAt = &now
		})
	}()

	return r.GetJob(jobID)
}
