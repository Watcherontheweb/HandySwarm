package bugreport

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestRecordingLifecycle(t *testing.T) {
	defer GetRecording("recorder-test", "discard")
	stopped := 0
	start, err := StartRecording("recorder-test", RecordingLimit, func() func() {
		return func() { stopped++ }
	})
	if err != nil || !start.Active {
		t.Fatalf("start: %+v %v", start, err)
	}
	Debug("test", "during recording")
	_, _ = (&EngineWriter{}).Write([]byte("engine partial"))
	w := &EngineWriter{}
	_, _ = w.Write([]byte("engine line one\n"))
	if got := GetRecording("someone-else", "stop"); got.Log != "" || !RecordingEnabled() {
		t.Fatal("another owner accessed or stopped the recording")
	}
	if _, err := StartRecording("someone-else", time.Minute, nil); err == nil {
		t.Fatal("another owner replaced the recording")
	}
	end := GetRecording("recorder-test", "stop")
	if end.Active || stopped != 1 {
		t.Fatalf("stop: %+v, callbacks %d", end, stopped)
	}
	Debug("test", "after recording stopped")
	end = GetRecording("recorder-test", "status")
	if !strings.Contains(end.Log, "during recording") || !strings.Contains(end.Log, "engine line one") || strings.Contains(end.Log, "after recording stopped") {
		t.Fatalf("recorded content: %s", end.Log)
	}

	_, err = StartRecording("recorder-test", 40*time.Millisecond, func() func() {
		return func() { stopped++ }
	})
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for RecordingEnabled() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	expired := GetRecording("recorder-test", "status")
	if expired.Active || !expired.Expired || stopped != 2 {
		t.Fatalf("automatic stop: %+v, callbacks %d", expired, stopped)
	}
	if strings.Contains(expired.Log, "during recording") {
		t.Fatal("new recording retained the previous recording")
	}

	_, _ = StartRecording("recorder-test", time.Minute, nil)
	for i := 0; i < 100; i++ {
		Debug("test", "%d %s", i, strings.Repeat("x", 2000))
	}
	if n := len(GetRecording("recorder-test", "status").Log); n > recordingBytes {
		t.Fatalf("recording size %d", n)
	}
	GetRecording("recorder-test", "discard")
	if RecordingEnabled() || GetRecording("recorder-test", "status").Log != "" {
		t.Fatal("discard did not clear recording")
	}
}

func TestRecentWarningsKeepLast200(t *testing.T) {
	for i := 0; i < 250; i++ {
		Problem("test", "bounded warning %03d", i)
	}
	lines := strings.Split(RecentWarnings(), "\n")
	if len(lines) != 200 || !strings.Contains(lines[0], "bounded warning 050") || !strings.Contains(lines[199], "bounded warning 249") {
		t.Fatalf("warning buffer: %d lines", len(lines))
	}
}

func TestRecordingIsOffInNewProcess(t *testing.T) {
	if os.Getenv("HANDYSWARM_RECORDING_TEST_CHILD") == "1" {
		if RecordingEnabled() || GetRecording("restart-test", "status").Log != "" {
			fmt.Println("recording survived restart")
			os.Exit(1)
		}
		log.SetOutput(io.Discard)
		if _, err := StartRecording("restart-test", time.Minute, nil); err != nil {
			os.Exit(2)
		}
		os.Exit(0)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestRecordingIsOffInNewProcess$")
	cmd.Env = append(os.Environ(), "HANDYSWARM_RECORDING_TEST_CHILD=1")
	for i := 0; i < 2; i++ {
		next := exec.Command(os.Args[0], "-test.run=^TestRecordingIsOffInNewProcess$")
		next.Env = cmd.Env
		var out bytes.Buffer
		next.Stdout, next.Stderr = &out, &out
		if err := next.Run(); err != nil {
			t.Fatalf("new process: %v %s", err, out.String())
		}
	}
}
