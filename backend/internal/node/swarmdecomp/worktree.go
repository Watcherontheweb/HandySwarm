package swarmdecomp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

// WorktreeSpec defines an isolated git worktree assigned to a coding WorkUnit
// so parallel coding workers never collide on the same working tree.
type WorktreeSpec struct {
	UnitID       string `json:"unit_id"`
	BranchName   string `json:"branch_name"`
	WorktreePath string `json:"worktree_path"`
	BaseRef      string `json:"base_ref"`
}

// WorktreeEntry describes a worktree reported by git worktree list.
type WorktreeEntry struct {
	Path   string `json:"path"`
	Head   string `json:"head,omitempty"`
	Branch string `json:"branch,omitempty"`
}

var (
	branchSegmentUnsafeRe = regexp.MustCompile(`[^a-z0-9._-]+`)
	safeBranchFullRe      = regexp.MustCompile(`^[a-z0-9][a-z0-9._/-]{0,120}[a-z0-9]$`)
	safeBaseRefRe         = regexp.MustCompile(`^[A-Za-z0-9._/@~^-]{1,128}$`)
)

// SanitizeBranchSegment converts an arbitrary identifier into a safe,
// deterministic git branch/path segment.
func SanitizeBranchSegment(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = branchSegmentUnsafeRe.ReplaceAllString(s, "-")
	for strings.Contains(s, "..") {
		s = strings.ReplaceAll(s, "..", "-")
	}
	s = strings.Trim(s, ".-_")
	if strings.HasSuffix(s, ".lock") {
		s = strings.TrimSuffix(s, ".lock") + "-lock"
	}
	if len(s) > 40 {
		s = strings.TrimRight(s[:40], ".-_")
	}
	if s == "" {
		return "unit"
	}
	return s
}

// ValidateBranchName enforces fail-closed git branch naming rules.
func ValidateBranchName(branch string) error {
	b := strings.TrimSpace(branch)
	if !safeBranchFullRe.MatchString(b) {
		return fmt.Errorf("invalid_branch_name: %q", branch)
	}
	if strings.Contains(b, "..") || strings.Contains(b, "//") || strings.Contains(b, "@{") ||
		strings.HasPrefix(b, "-") || strings.HasSuffix(b, ".lock") || strings.HasSuffix(b, "/") {
		return fmt.Errorf("unsafe_branch_name: %q", branch)
	}
	for _, seg := range strings.Split(b, "/") {
		if seg == "" || strings.HasPrefix(seg, ".") || strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, ".lock") {
			return fmt.Errorf("unsafe_branch_segment: %q in %q", seg, branch)
		}
	}
	return nil
}

// BuildWorktreeSpec deterministically builds and validates an isolated
// WorktreeSpec under rootDir with strict path traversal checks.
func BuildWorktreeSpec(rootDir, jobID, unitID, baseRef string) (WorktreeSpec, error) {
	rootClean := filepath.Clean(strings.TrimSpace(rootDir))
	if rootClean == "" || rootClean == "." || rootClean == string(filepath.Separator) {
		return WorktreeSpec{}, errors.New("invalid_worktree_root: rootDir must be a dedicated directory")
	}
	if !stringsTrimNonEmpty(unitID) {
		return WorktreeSpec{}, errors.New("invalid_unit_id: unitID is required")
	}
	if baseRef == "" {
		baseRef = "HEAD"
	}
	if !safeBaseRefRe.MatchString(baseRef) || strings.HasPrefix(baseRef, "-") || strings.Contains(baseRef, "..") {
		return WorktreeSpec{}, fmt.Errorf("invalid_base_ref: %q", baseRef)
	}

	jobSeg := SanitizeBranchSegment(jobID)
	unitSeg := SanitizeBranchSegment(unitID)
	branch := fmt.Sprintf("swarm/%s/%s", jobSeg, unitSeg)
	if err := ValidateBranchName(branch); err != nil {
		return WorktreeSpec{}, err
	}

	targetPath := filepath.Join(rootClean, jobSeg, unitSeg)
	if err := ensureSubpath(rootClean, targetPath); err != nil {
		return WorktreeSpec{}, err
	}

	return WorktreeSpec{
		UnitID:       unitID,
		BranchName:   branch,
		WorktreePath: targetPath,
		BaseRef:      baseRef,
	}, nil
}

func ensureSubpath(rootDir, targetPath string) error {
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return fmt.Errorf("resolve_root: %w", err)
	}
	absTarget, err := filepath.Abs(targetPath)
	if err != nil {
		return fmt.Errorf("resolve_target: %w", err)
	}
	rel, err := filepath.Rel(absRoot, absTarget)
	if err != nil {
		return fmt.Errorf("path_traversal: %w", err)
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return fmt.Errorf("path_traversal: target %q escapes root %q", targetPath, rootDir)
	}
	// If rootDir already exists on disk, verify symlink-resolved containment too.
	if resolvedRoot, err := filepath.EvalSymlinks(absRoot); err == nil {
		parent := filepath.Dir(absTarget)
		for parent != absRoot && parent != string(filepath.Separator) && parent != "." {
			if _, statErr := os.Lstat(parent); statErr == nil {
				resolvedParent, evalErr := filepath.EvalSymlinks(parent)
				if evalErr != nil {
					return fmt.Errorf("symlink_check_failed: %w", evalErr)
				}
				relResolved, relErr := filepath.Rel(resolvedRoot, resolvedParent)
				if relErr != nil || relResolved == ".." || strings.HasPrefix(relResolved, ".."+string(filepath.Separator)) {
					return fmt.Errorf("symlink_escape: %q resolves outside %q", targetPath, rootDir)
				}
				break
			}
			parent = filepath.Dir(parent)
		}
	}
	return nil
}

// WorktreeManager manages per-unit git worktree lifecycles for isolated
// parallel coding execution.
type WorktreeManager struct {
	repoDir      string
	worktreeRoot string
}

// NewWorktreeManager constructs a WorktreeManager after validating repoDir and
// worktreeRoot.
func NewWorktreeManager(repoDir, worktreeRoot string) (*WorktreeManager, error) {
	if !stringsTrimNonEmpty(repoDir) {
		return nil, errors.New("repoDir is required")
	}
	if !stringsTrimNonEmpty(worktreeRoot) {
		return nil, errors.New("worktreeRoot is required")
	}
	absRepo, err := filepath.Abs(repoDir)
	if err != nil {
		return nil, fmt.Errorf("invalid repoDir: %w", err)
	}
	absRoot, err := filepath.Abs(worktreeRoot)
	if err != nil {
		return nil, fmt.Errorf("invalid worktreeRoot: %w", err)
	}
	if absRoot == string(filepath.Separator) {
		return nil, errors.New("worktreeRoot cannot be filesystem root")
	}
	return &WorktreeManager{
		repoDir:      absRepo,
		worktreeRoot: absRoot,
	}, nil
}

// VerifyCleanBaseline fails closed if the base repository has uncommitted
// changes or is not a valid git repository.
func (m *WorktreeManager) VerifyCleanBaseline(ctx context.Context) error {
	out, err := m.runGit(ctx, "status", "--porcelain")
	if err != nil {
		return fmt.Errorf("baseline_check_failed: %w", err)
	}
	if strings.TrimSpace(out) != "" {
		return errors.New("dirty_baseline: base repository has uncommitted changes")
	}
	return nil
}

// Create provisions an isolated git worktree for spec after re-validating
// branch name, base ref, and sandboxed path containment.
func (m *WorktreeManager) Create(ctx context.Context, spec WorktreeSpec) (WorktreeSpec, error) {
	if err := ValidateBranchName(spec.BranchName); err != nil {
		return WorktreeSpec{}, err
	}
	baseRef := spec.BaseRef
	if baseRef == "" {
		baseRef = "HEAD"
	}
	if !safeBaseRefRe.MatchString(baseRef) || strings.HasPrefix(baseRef, "-") || strings.Contains(baseRef, "..") {
		return WorktreeSpec{}, fmt.Errorf("invalid_base_ref: %q", baseRef)
	}
	if err := ensureSubpath(m.worktreeRoot, spec.WorktreePath); err != nil {
		return WorktreeSpec{}, err
	}
	if err := os.MkdirAll(filepath.Dir(spec.WorktreePath), 0o750); err != nil {
		return WorktreeSpec{}, fmt.Errorf("mkdir_worktree_parent: %w", err)
	}
	if _, err := m.runGit(ctx, "worktree", "add", "-b", spec.BranchName, spec.WorktreePath, baseRef); err != nil {
		return WorktreeSpec{}, fmt.Errorf("worktree_create_failed: %w", err)
	}
	spec.BaseRef = baseRef
	return spec, nil
}

// List returns all git worktrees registered for the repository.
func (m *WorktreeManager) List(ctx context.Context) ([]WorktreeEntry, error) {
	out, err := m.runGit(ctx, "worktree", "list", "--porcelain")
	if err != nil {
		return nil, fmt.Errorf("worktree_list_failed: %w", err)
	}
	var entries []WorktreeEntry
	var cur *WorktreeEntry
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			if cur != nil {
				entries = append(entries, *cur)
				cur = nil
			}
			continue
		}
		switch {
		case strings.HasPrefix(line, "worktree "):
			if cur != nil {
				entries = append(entries, *cur)
			}
			cur = &WorktreeEntry{Path: strings.TrimPrefix(line, "worktree ")}
		case cur != nil && strings.HasPrefix(line, "HEAD "):
			cur.Head = strings.TrimPrefix(line, "HEAD ")
		case cur != nil && strings.HasPrefix(line, "branch "):
			cur.Branch = strings.TrimPrefix(line, "branch ")
		}
	}
	if cur != nil {
		entries = append(entries, *cur)
	}
	return entries, nil
}

// Cleanup removes a previously created isolated worktree and optionally deletes
// its temporary unit branch. Refuses to touch any path outside worktreeRoot.
func (m *WorktreeManager) Cleanup(ctx context.Context, spec WorktreeSpec, deleteBranch bool) error {
	if err := ensureSubpath(m.worktreeRoot, spec.WorktreePath); err != nil {
		return err
	}
	if _, err := m.runGit(ctx, "worktree", "remove", "--force", spec.WorktreePath); err != nil {
		return fmt.Errorf("worktree_remove_failed: %w", err)
	}
	if deleteBranch && stringsTrimNonEmpty(spec.BranchName) {
		if err := ValidateBranchName(spec.BranchName); err != nil {
			return err
		}
		if _, err := m.runGit(ctx, "branch", "-D", spec.BranchName); err != nil {
			return fmt.Errorf("branch_delete_failed: %w", err)
		}
	}
	return nil
}

func (m *WorktreeManager) runGit(ctx context.Context, args ...string) (string, error) {
	fullArgs := append([]string{"-C", m.repoDir}, args...)
	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git %s: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}
