package backup

import (
	"errors"
	"path"
	"strings"
)

// Target kinds ParseTarget accepts. Nothing else is a backup target.
const (
	KindDir = "dir"
	KindS3  = "s3"
)

// Fixed, plain setup warnings. They never name a path, a bucket or a credential, so they are safe to show on a
// shared screen and to log.
const (
	// NoTargetWarning is shown while no off-host backup target is set.
	NoTargetWarning = "No off-host backup is set. If this computer is lost, history not on another device is lost too."
	// NotAppendOnlyWarning is shown for a target that anything reaching it can change or delete.
	NotAppendOnlyWarning = "This backup target can be changed or deleted by anything that can reach it, so choose a target that only lets new backups be added."
)

// Target is an off-host backup destination. AppendOnly is set by the caller that knows whether the destination
// refuses overwrites; ParseTarget never turns it on by itself.
//
// The init flow that reads a target from the setup page and stores it is the next slice; this file only parses and
// warns, so nothing here touches the node yet.
type Target struct {
	Kind       string // KindDir or KindS3
	Location   string // a clean absolute path, or "bucket/prefix"
	AppendOnly bool
}

// Refusals. Every message is fixed and carries no part of the target string, so a target that accidentally holds a
// credential can never be echoed back through an error.
var (
	ErrEmpty       = errors.New("backup: no backup target given")
	ErrScheme      = errors.New("backup: unknown backup target scheme")
	ErrCredentials = errors.New("backup: a backup target must not carry credentials")
	ErrRelative    = errors.New("backup: a backup target path must be absolute")
	ErrUnclean     = errors.New("backup: a backup target path must be clean")
	ErrBucket      = errors.New("backup: an s3 backup target needs a bucket")
	ErrS3Form      = errors.New("backup: an s3 backup target must look like s3://bucket/prefix")
)

// ParseTarget reads one target string. It accepts "dir:/abs/path" and "s3://bucket/prefix" and nothing else: a
// relative path, a path that is not already clean (so no ".." and no doubled slash), an empty string, any other
// scheme and any string carrying credentials (a "user:pass@" part or a "?query") are refused.
func ParseTarget(s string) (Target, error) {
	if strings.TrimSpace(s) == "" {
		return Target{}, ErrEmpty
	}
	// Checked before the scheme is looked at, so a credential can never travel through any branch.
	if strings.Contains(s, "@") || strings.Contains(s, "?") {
		return Target{}, ErrCredentials
	}
	scheme, rest, ok := strings.Cut(s, ":")
	if !ok {
		return Target{}, ErrScheme
	}
	switch scheme {
	case KindDir:
		return parseDirTarget(rest)
	case KindS3:
		return parseS3Target(rest)
	default:
		return Target{}, ErrScheme
	}
}

func parseDirTarget(rest string) (Target, error) {
	if rest == "" {
		return Target{}, ErrEmpty
	}
	if !strings.HasPrefix(rest, "/") {
		return Target{}, ErrRelative
	}
	if path.Clean(rest) != rest {
		return Target{}, ErrUnclean
	}
	return Target{Kind: KindDir, Location: rest}, nil
}

func parseS3Target(rest string) (Target, error) {
	if !strings.HasPrefix(rest, "//") {
		return Target{}, ErrS3Form
	}
	body := rest[2:]
	if body == "" {
		return Target{}, ErrBucket
	}
	bucket, prefix, _ := strings.Cut(body, "/")
	if bucket == "" {
		return Target{}, ErrBucket
	}
	if prefix != "" && path.Clean(prefix) != prefix {
		return Target{}, ErrUnclean
	}
	loc := bucket
	if prefix != "" {
		loc = bucket + "/" + prefix
	}
	return Target{Kind: KindS3, Location: loc}, nil
}

// Warning returns the fixed sentence to show for t: the loss warning when no target is set, the recommendation when
// the target can be changed or deleted, and nothing at all for a target that only accepts new backups.
func Warning(t *Target) string {
	if t == nil || t.Location == "" {
		return NoTargetWarning
	}
	if t.AppendOnly {
		return ""
	}
	return NotAppendOnlyWarning
}
