//go:build !linux && !darwin && !freebsd && !openbsd && !netbsd && !windows

package main

import "errors"

func modelFreeDisk(string) (int64, error) {
	return -1, errors.New("free disk space is unavailable on this system")
}
