//go:build !linux && !darwin

package gateway

import (
	"errors"
	"io/fs"
)

// NewOSFS returns a file-system view that refuses everything: the doctor reads owners, groups and modes through
// Unix file metadata, which is wired for Linux and macOS, so on any other system the gate stays closed and no
// model socket is ever trusted.
func NewOSFS() FS { return noFS{} }

type noFS struct{}

var errNoFS = errors.New("gateway: the model socket check is only available on Linux and macOS")

func (noFS) Stat(string) (Info, error)   { return Info{Mode: fs.FileMode(0)}, errNoFS }
func (noFS) Group(string) (Group, error) { return Group{}, errNoFS }
func (noFS) User(string) (uint32, error) { return 0, errNoFS }
