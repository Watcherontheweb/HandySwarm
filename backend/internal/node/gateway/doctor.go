// Package gateway holds the Gate 4 model gateway pieces. This file is the
// pure doctor: a checker over a file-system view that fails when anyone but
// skein-node can reach the model socket. It reads metadata only; it never
// opens, reads or quotes file contents.
package gateway

import (
	"fmt"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
)

// FS is the read-only file-system view the doctor checks. Stat reports
// metadata only; Group and User resolve names to ids.
type FS interface {
	Stat(path string) (Info, error)
	Group(name string) (Group, error)
	User(name string) (uint32, error)
}

// Info is the metadata the doctor needs about one path.
type Info struct {
	Mode     fs.FileMode
	UID      uint32
	GID      uint32
	IsDir    bool
	IsSocket bool
}

// Group is one group as the doctor sees it.
type Group struct {
	GID     uint32
	Members []uint32
}

// Spec names the socket and the accounts that may reach it.
type Spec struct {
	SocketPath string
	ModelUser  string
	NodeUser   string
	NodeGroup  string
}

// Finding is one refusal. Rule names the rule that fired; Detail names the
// path and the mode. Detail never carries file contents.
type Finding struct {
	Rule   string
	Detail string
}

// realFS is installed by doctor_os.go on linux and stays nil elsewhere.
// Tests use it to reach the real file-system view without a build tag.
var realFS func() FS

// Rule names, one per refusal the doctor makes.
const (
	RuleSocketMissing         = "socket-missing"
	RuleSocketNotSocket       = "socket-not-socket"
	RuleDirOwner              = "dir-owner"
	RuleDirWorld              = "dir-world"
	RuleSocketWorld           = "socket-world"
	RuleSocketGroup           = "socket-group"
	RuleSocketMode            = "socket-mode"
	RuleGroupMembers          = "group-members"
	RuleAncestorWorldWritable = "ancestor-world-writable"
)

// Check runs every rule over the view and returns the findings. An empty
// slice means the layout passes. Every finding names the path and the mode;
// nothing here reads or quotes contents.
func Check(fsys FS, s Spec) []Finding {
	var out []Finding
	info, err := fsys.Stat(s.SocketPath)
	if err != nil {
		return append(out, Finding{Rule: RuleSocketMissing,
			Detail: fmt.Sprintf("%s: stat failed (%v), mode unknown", s.SocketPath, err)})
	}
	if !info.IsSocket {
		out = append(out, Finding{Rule: RuleSocketNotSocket,
			Detail: fmt.Sprintf("%s mode %04o: not a socket", s.SocketPath, info.Mode.Perm())})
	}
	if info.Mode.Perm()&0o007 != 0 {
		out = append(out, Finding{Rule: RuleSocketWorld,
			Detail: fmt.Sprintf("%s mode %04o: permission bits for others", s.SocketPath, info.Mode.Perm())})
	}
	if info.Mode.Perm() != 0o660 {
		out = append(out, Finding{Rule: RuleSocketMode,
			Detail: fmt.Sprintf("%s mode %04o: want group read and write, nothing for others", s.SocketPath, info.Mode.Perm())})
	}

	dir := filepath.Dir(s.SocketPath)
	dinfo, derr := fsys.Stat(dir)
	if derr != nil {
		return append(out, Finding{Rule: RuleSocketMissing,
			Detail: fmt.Sprintf("%s: stat failed (%v), mode unknown", dir, derr)})
	}
	modelUID, merr := fsys.User(s.ModelUser)
	switch {
	case merr != nil:
		out = append(out, Finding{Rule: RuleDirOwner,
			Detail: fmt.Sprintf("%s mode %04o: user %s cannot be resolved", dir, dinfo.Mode.Perm(), s.ModelUser)})
	case dinfo.UID != modelUID:
		out = append(out, Finding{Rule: RuleDirOwner,
			Detail: fmt.Sprintf("%s mode %04o owned by uid %d, want %s", dir, dinfo.Mode.Perm(), dinfo.UID, s.ModelUser)})
	}
	if dinfo.Mode.Perm()&0o007 != 0 {
		out = append(out, Finding{Rule: RuleDirWorld,
			Detail: fmt.Sprintf("%s mode %04o: permission bits for others", dir, dinfo.Mode.Perm())})
	}

	group, gerr := fsys.Group(s.NodeGroup)
	if gerr != nil {
		out = append(out, Finding{Rule: RuleSocketGroup,
			Detail: fmt.Sprintf("%s mode %04o: group %s cannot be resolved", s.SocketPath, info.Mode.Perm(), s.NodeGroup)})
	} else {
		if info.GID != group.GID {
			out = append(out, Finding{Rule: RuleSocketGroup,
				Detail: fmt.Sprintf("%s mode %04o group gid %d, want %s gid %d", s.SocketPath, info.Mode.Perm(), info.GID, s.NodeGroup, group.GID)})
		}
		allowed := map[uint32]bool{}
		if merr == nil {
			allowed[modelUID] = true
		}
		nodeUID, nerr := fsys.User(s.NodeUser)
		if nerr == nil {
			allowed[nodeUID] = true
		}
		for _, m := range group.Members {
			if !allowed[m] {
				out = append(out, Finding{Rule: RuleGroupMembers,
					Detail: fmt.Sprintf("%s mode %04o: group %s has member uid %d beyond %s and %s",
						s.SocketPath, info.Mode.Perm(), s.NodeGroup, m, s.NodeUser, s.ModelUser)})
			}
		}
	}

	for p := filepath.Dir(dir); ; {
		ainfo, aerr := fsys.Stat(p)
		if aerr != nil {
			out = append(out, Finding{Rule: RuleSocketMissing,
				Detail: fmt.Sprintf("%s: stat failed (%v), mode unknown", p, aerr)})
			break
		}
		if ainfo.Mode.Perm()&0o002 != 0 && ainfo.Mode&fs.ModeSticky == 0 {
			out = append(out, Finding{Rule: RuleAncestorWorldWritable,
				Detail: fmt.Sprintf("%s mode %04o: writable by others without the sticky bit", p, ainfo.Mode.Perm())})
		}
		parent := filepath.Dir(p)
		if parent == p {
			break
		}
		p = parent
	}
	return out
}

// Rules returns the sorted, unique rule names of the findings. It is used in
// error strings so that no finding detail is ever repeated there.
func Rules(findings []Finding) []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range findings {
		if !seen[f.Rule] {
			seen[f.Rule] = true
			out = append(out, f.Rule)
		}
	}
	sort.Strings(out)
	return out
}

// RulesString joins rule names for error messages.
func RulesString(findings []Finding) string {
	return strings.Join(Rules(findings), ", ")
}
