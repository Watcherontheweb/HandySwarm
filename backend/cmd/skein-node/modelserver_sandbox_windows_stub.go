//go:build !windows

package main

import "errors"

func (windowsModelSandbox) Check() error {
	return errors.New("Windows sandbox is only available on Windows")
}

func (windowsModelSandbox) Build(modelSandboxInput) ([]string, error) {
	return nil, errors.New("Windows sandbox is only available on Windows")
}
