package swarmdecomp

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
)

type JobDiffFile struct {
	Path      string `json:"path"`
	Status    string `json:"status"`
	Additions int    `json:"additions"`
	Deletions int    `json:"deletions"`
}

type JobDiffResult struct {
	JobID             string        `json:"job_id"`
	BaseRef           string        `json:"base_ref"`
	MergedBranch      string        `json:"merged_branch"`
	Diff              string        `json:"diff"`
	Files             []JobDiffFile `json:"files"`
	CanApply          bool          `json:"can_apply"`
	CannotApplyReason string        `json:"cannot_apply_reason,omitempty"`
}

type JobApplyResult struct {
	Applied      bool   `json:"applied"`
	MergedBranch string `json:"merged_branch"`
	Message      string `json:"message"`
}

func checkApplyEligibility(st JobState) (bool, string) {
	if st.Status != JobStatusCompleted {
		return false, "Job has not completed."
	}
	if st.Recombine.Status != "completed" || strings.TrimSpace(st.Recombine.MergedBranch) == "" {
		return false, "Combined review branch is not ready."
	}
	if len(st.VerifyCommand) > 0 {
		if st.Recombine.CombinedVerification == nil || st.Recombine.CombinedVerification.ExitCode != 0 {
			return false, "Combined tests must pass before changes can be applied."
		}
	}
	if st.Checker.Status != "approved" {
		return false, "Changes can only be applied after an independent model approves the check."
	}
	if strings.TrimSpace(st.RepoDir) == "" {
		return false, "No project workspace is attached to this job."
	}
	return true, ""
}

func (r *JobRunner) GetJobDiff(ctx context.Context, jobID string) (JobDiffResult, error) {
	st, err := r.GetJob(jobID)
	if err != nil {
		return JobDiffResult{}, err
	}
	canApply, reason := checkApplyEligibility(st)
	res := JobDiffResult{
		JobID:             st.JobID,
		BaseRef:           st.BaseRef,
		MergedBranch:      st.Recombine.MergedBranch,
		CanApply:          canApply,
		CannotApplyReason: reason,
	}
	if strings.TrimSpace(st.RepoDir) == "" || strings.TrimSpace(st.Recombine.MergedBranch) == "" {
		return res, nil
	}
	base := strings.TrimSpace(st.BaseRef)
	if base == "" {
		base = "HEAD"
	}
	spec := base + ".." + st.Recombine.MergedBranch

	numstatCmd := exec.CommandContext(ctx, "git", "-C", st.RepoDir, "diff", "--numstat", spec)
	if out, err := numstatCmd.Output(); err == nil {
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			parts := strings.Split(line, "\t")
			if len(parts) < 3 {
				continue
			}
			add, _ := strconv.Atoi(parts[0])
			del, _ := strconv.Atoi(parts[1])
			res.Files = append(res.Files, JobDiffFile{
				Path:      parts[2],
				Status:    "modified",
				Additions: add,
				Deletions: del,
			})
		}
	}

	diffCmd := exec.CommandContext(ctx, "git", "-C", st.RepoDir, "diff", spec)
	if out, err := diffCmd.Output(); err == nil {
		res.Diff = truncateString(string(out), 256*1024)
	}
	return res, nil
}

func (r *JobRunner) ApplyJob(ctx context.Context, jobID string) (JobApplyResult, error) {
	st, err := r.GetJob(jobID)
	if err != nil {
		return JobApplyResult{}, err
	}
	if ok, reason := checkApplyEligibility(st); !ok {
		return JobApplyResult{}, errors.New(reason)
	}
	if st.AppliedAt != nil {
		return JobApplyResult{
			Applied:      true,
			MergedBranch: st.Recombine.MergedBranch,
			Message:      "These changes were already applied to your project.",
		}, nil
	}

	statusOut, err := exec.CommandContext(ctx, "git", "-C", st.RepoDir, "status", "--porcelain").Output()
	if err != nil {
		return JobApplyResult{}, fmt.Errorf("could not check project status: %w", err)
	}
	if strings.TrimSpace(string(statusOut)) != "" {
		return JobApplyResult{}, errors.New("refused: the project has uncommitted changes since the job began")
	}

	headOut, err := exec.CommandContext(ctx, "git", "-C", st.RepoDir, "rev-parse", "HEAD").Output()
	if err != nil {
		return JobApplyResult{}, fmt.Errorf("could not read project HEAD: %w", err)
	}
	currentHead := strings.TrimSpace(string(headOut))
	if strings.TrimSpace(st.BaseRef) != "" && st.BaseRef != "HEAD" {
		baseOut, baseErr := exec.CommandContext(ctx, "git", "-C", st.RepoDir, "rev-parse", st.BaseRef).Output()
		if baseErr == nil {
			expectedHead := strings.TrimSpace(string(baseOut))
			if expectedHead != "" && currentHead != expectedHead {
				return JobApplyResult{}, errors.New("refused: the project changed since this job began")
			}
		}
	}

	mergeCmd := exec.CommandContext(ctx, "git", "-C", st.RepoDir, "merge", "--ff-only", st.Recombine.MergedBranch)
	if out, mErr := mergeCmd.CombinedOutput(); mErr != nil {
		return JobApplyResult{}, fmt.Errorf("could not apply review branch cleanly: %s", strings.TrimSpace(string(out)))
	}

	now := r.cfg.Clock()
	r.mu.Lock()
	if entry, ok := r.jobs[jobID]; ok {
		r.mu.Unlock()
		r.updateState(entry, func(s *JobState) {
			s.AppliedAt = &now
		})
	} else {
		r.mu.Unlock()
	}

	return JobApplyResult{
		Applied:      true,
		MergedBranch: st.Recombine.MergedBranch,
		Message:      "Changes applied locally to your project. Nothing was pushed.",
	}, nil
}

func resolveGitHEAD(repoDir string) (string, error) {
	out, err := exec.Command("git", "-C", repoDir, "rev-parse", "HEAD").Output()
	if err != nil { return "", err }
	return strings.TrimSpace(string(out)), nil
}
