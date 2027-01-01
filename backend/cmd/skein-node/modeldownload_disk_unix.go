//go:build linux || darwin || freebsd || openbsd || netbsd

package main

import "golang.org/x/sys/unix"

func modelFreeDisk(dir string) (int64, error) {
	var s unix.Statfs_t
	if err := unix.Statfs(dir, &s); err != nil {
		return -1, err
	}
	return int64(s.Bavail) * int64(s.Bsize), nil
}
