package main

import (
	"bytes"
	"testing"
)

func TestG5RunnerCmd_MissingRequiredFlags(t *testing.T) {
	var stderr bytes.Buffer
	if code := run(nil, &stderr); code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
}

func TestG5RunnerCmd_MissingTokenFlag(t *testing.T) {
	var stderr bytes.Buffer
	args := []string{"-id", "inv-1", "-root", "workspace", "-socket", "node.sock"}
	if code := run(args, &stderr); code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
}

func TestG5RunnerCmd_BadFlag(t *testing.T) {
	var stderr bytes.Buffer
	if code := run([]string{"-nope"}, &stderr); code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
}

func TestG5RunnerCmd_NoClientWiredRefuses(t *testing.T) {
	var stderr bytes.Buffer
	args := []string{"-id", "inv-1", "-token", "1", "-root", "workspace", "-socket", "node.sock"}
	if code := run(args, &stderr); code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
}
