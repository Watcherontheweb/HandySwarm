//go:build linux || darwin

package gateway

import (
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"strconv"
	"strings"
	"syscall"
)

func init() { realFS = NewOSFS }

// NewOSFS returns the real file-system view: syscall.Stat for metadata and
// owner ids, os/user for name lookups.
func NewOSFS() FS { return osFS{} }

type osFS struct{}

func (osFS) Stat(path string) (Info, error) {
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		return Info{}, err
	}
	return Info{
		Mode:     sysMode(uint32(st.Mode)),
		UID:      st.Uid,
		GID:      st.Gid,
		IsDir:    st.Mode&syscall.S_IFMT == syscall.S_IFDIR,
		IsSocket: st.Mode&syscall.S_IFMT == syscall.S_IFSOCK,
	}, nil
}

func (osFS) Group(name string) (Group, error) {
	g, err := user.LookupGroup(name)
	if err != nil {
		return Group{}, err
	}
	gid, err := strconv.ParseUint(g.Gid, 10, 32)
	if err != nil {
		return Group{}, err
	}
	members, err := groupMemberUIDs(name)
	if err != nil {
		return Group{}, err
	}
	return Group{GID: uint32(gid), Members: members}, nil
}

// groupMemberUIDs returns the uids listed as supplementary members of the
// named group. user.LookupGroup does not expose members, so the group
// database is parsed directly.
func groupMemberUIDs(name string) ([]uint32, error) {
	data, err := os.ReadFile("/etc/group")
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Split(line, ":")
		if len(fields) < 4 || fields[0] != name {
			continue
		}
		var out []uint32
		for _, m := range strings.Split(fields[3], ",") {
			m = strings.TrimSpace(m)
			if m == "" {
				continue
			}
			uid, err := strconv.ParseUint(m, 10, 32)
			if err != nil {
				continue
			}
			out = append(out, uint32(uid))
		}
		return out, nil
	}
	return nil, fmt.Errorf("gateway: group %s is not in the group database", name)
}

func (osFS) User(name string) (uint32, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, err
	}
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return 0, err
	}
	return uint32(uid), nil
}

func sysMode(m uint32) fs.FileMode {
	var mode fs.FileMode
	switch m & syscall.S_IFMT {
	case syscall.S_IFDIR:
		mode |= fs.ModeDir
	case syscall.S_IFSOCK:
		mode |= fs.ModeSocket
	case syscall.S_IFLNK:
		mode |= fs.ModeSymlink
	case syscall.S_IFREG:
	default:
		mode |= fs.ModeDevice
	}
	mode |= fs.FileMode(m & 0o777)
	// The Go mode keeps the special bits apart from the permission bits; the doctor tests ModeSticky.
	if m&syscall.S_ISVTX != 0 {
		mode |= fs.ModeSticky
	}
	if m&syscall.S_ISUID != 0 {
		mode |= fs.ModeSetuid
	}
	if m&syscall.S_ISGID != 0 {
		mode |= fs.ModeSetgid
	}
	return mode
}
