//go:build !windows

package lifecycle

func defaultRunKey() RunKeyStore { return nil }
