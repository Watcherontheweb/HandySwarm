// Per-user agent profiles for the agent dock (Gate 11).
//
// ProfileDir, ProfilePath and Visible are the seams the node wiring calls;
// the agent dock slice that follows this one mounts them into the node.
// Nothing here starts a process, opens a socket or reads a real home
// directory: the filesystem is reached only through the root the caller
// passes in, and visibility is injected.
package dock

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
)

const maxProfileIDLen = 63

var (
	ErrInvalidID   = errors.New("dock: the id is not a valid profile id")
	ErrInvalidRoot = errors.New("dock: the profile root is empty")
	ErrSymlink     = errors.New("dock: a profile path component is a symlink")
	ErrNotDir      = errors.New("dock: a profile path component is not a directory")
	ErrNoProfile   = errors.New("dock: no profile exists for that user and agent")
)

// ValidID reports whether id is usable as a user or agent id: lower-case
// letters, digits, dash and underscore, at most maxProfileIDLen bytes, and
// never a path component.
func ValidID(id string) error {
	if id == "" || len(id) > maxProfileIDLen || id == "." || id == ".." {
		return ErrInvalidID
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return ErrInvalidID
		}
	}
	return nil
}

// refuseProfileSymlink returns ErrSymlink when path exists and is a symlink.
// A missing path is fine: the caller is about to create it.
func refuseProfileSymlink(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return ErrSymlink
	}
	return nil
}

// ensureProfileDir creates path with mode 0700 and refuses any symlink or
// non-directory already sitting on it.
func ensureProfileDir(path string) error {
	if err := refuseProfileSymlink(path); err != nil {
		return err
	}
	err := os.Mkdir(path, 0o700)
	if err == nil {
		return nil
	}
	if !errors.Is(err, os.ErrExist) {
		return err
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return ErrSymlink
	}
	if !fi.IsDir() {
		return ErrNotDir
	}
	return nil
}

// ProfileDir creates and returns root/<user>/<agent> with mode 0700. Every
// component is validated and every existing component must be a real
// directory: a symlink anywhere on the path is refused. One profile exists
// per SkeinWorks user per agent and profiles are never shared between users.
func ProfileDir(root, user, agent string) (string, error) {
	if root == "" {
		return "", ErrInvalidRoot
	}
	if err := ValidID(user); err != nil {
		return "", err
	}
	if err := ValidID(agent); err != nil {
		return "", err
	}
	if err := ensureProfileDir(root); err != nil {
		return "", err
	}
	userDir := filepath.Join(root, user)
	if err := ensureProfileDir(userDir); err != nil {
		return "", err
	}
	agentDir := filepath.Join(userDir, agent)
	if err := ensureProfileDir(agentDir); err != nil {
		return "", err
	}
	return agentDir, nil
}

// ProfilePath returns the existing profile directory for user and agent. It
// refuses symlinks on every component and refuses when the profile does not
// exist, so one user can never reach another user's profile.
func ProfilePath(root, user, agent string) (string, error) {
	if root == "" {
		return "", ErrInvalidRoot
	}
	if err := ValidID(user); err != nil {
		return "", err
	}
	if err := ValidID(agent); err != nil {
		return "", err
	}
	if err := refuseProfileSymlink(root); err != nil {
		return "", err
	}
	userDir := filepath.Join(root, user)
	if err := refuseProfileSymlink(userDir); err != nil {
		return "", err
	}
	agentDir := filepath.Join(userDir, agent)
	fi, err := os.Lstat(agentDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", ErrNoProfile
		}
		return "", err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return "", ErrSymlink
	}
	if !fi.IsDir() {
		return "", ErrNotDir
	}
	return agentDir, nil
}

// Viewer is the machine asking for content.
type Viewer struct {
	Principal      string
	Node           string
	Adult          bool
	TrustedMachine bool
}

// Content is the unit of content D1 governs.
type Content struct {
	ID           string
	Participants []string
}

// Visibility is the injected seam the node adapts its D1 helpers to.
type Visibility interface {
	Visible(content Content, viewer Viewer) (bool, error)
}

var ErrNoVisibility = errors.New("dock: no visibility source is installed")

// Visible asks v whether viewer may see content. Default deny: with no
// source installed nothing is visible.
func Visible(v Visibility, content Content, viewer Viewer) (bool, error) {
	if v == nil {
		return false, ErrNoVisibility
	}
	return v.Visible(content, viewer)
}

// D1Visibility is the default D1 rule: content goes only to participants'
// machines and to adults' trusted machines. Everyone else is refused.
type D1Visibility struct{}

func (D1Visibility) Visible(content Content, viewer Viewer) (bool, error) {
	for _, p := range content.Participants {
		if p != "" && p == viewer.Principal {
			return true, nil
		}
	}
	if viewer.Adult && viewer.TrustedMachine {
		return true, nil
	}
	return false, nil
}

// AgentMember is an agent as a member of a room: its own key, owned by one
// user.
type AgentMember struct {
	User  string
	Agent string
	KeyID string
}

var (
	ErrNoAdmin        = errors.New("dock: the room add names no admin")
	ErrUnsignedAdmin  = errors.New("dock: an agent joins a room only on a signed admin add")
	ErrDuplicateAgent = errors.New("dock: the agent is already a member of the room")
)

// Room is a room's agent membership. Agents join only when an admin adds
// them with a signed action; nothing joins on a timer or by itself.
type Room struct {
	id      string
	members map[string]AgentMember
}

func NewRoom(id string) (*Room, error) {
	if err := ValidID(id); err != nil {
		return nil, err
	}
	return &Room{id: id, members: map[string]AgentMember{}}, nil
}

func (r *Room) ID() string { return r.id }

func (r *Room) Add(admin string, signed bool, m AgentMember) error {
	if admin == "" {
		return ErrNoAdmin
	}
	if !signed {
		return ErrUnsignedAdmin
	}
	if err := ValidID(m.User); err != nil {
		return err
	}
	if err := ValidID(m.Agent); err != nil {
		return err
	}
	if _, dup := r.members[m.Agent]; dup {
		return ErrDuplicateAgent
	}
	r.members[m.Agent] = m
	return nil
}

func (r *Room) Member(agent string) (AgentMember, bool) {
	m, ok := r.members[agent]
	return m, ok
}

func (r *Room) Members() []AgentMember {
	out := make([]AgentMember, 0, len(r.members))
	for _, m := range r.members {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Agent < out[j].Agent })
	return out
}
