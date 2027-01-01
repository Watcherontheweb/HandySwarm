//go:build !linux && !windows && !darwin

package main

import (
	"context"
	"errors"
)

func listModelListeners(context.Context) ([]listeningModelPort, error) {
	return nil, errors.New("listing listening ports is not supported on this system")
}
