package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTransformLlamaArgsWindows(t *testing.T) {
	in := []string{"--host", "127.0.0.1", "--port", "18080", "--model", "/model-data/model.gguf", "--mmproj", "/model-data/mmproj.gguf"}
	out := transformLlamaArgs(in, `C:\models\a.gguf`, `C:\models\mm.gguf`, 8189)
	joined := strings.Join(out, " ")
	if strings.Contains(joined, "18080") || strings.Contains(joined, "/model-data") {
		t.Fatalf("bubblewrap values leaked: %v", out)
	}
	if !strings.Contains(joined, "8189") || !strings.Contains(joined, `C:\models\a.gguf`) {
		t.Fatalf("expected real port/model: %v", out)
	}
}

func TestWindowsCommandIsNotDirectLlama(t *testing.T) {
	sandbox := windowsModelSandbox{}
	if _, err := sandbox.Build(modelSandboxInput{Engine: "x", Model: "y"}); err == nil {
		t.Fatal("expected refusal on non-Windows")
	}
	script := windowsOuterScript("SbxLaunch.exe", "BoxInner.exe", "inner.ps1", "sandbox.log", "stop.txt", "cwd")
	if !strings.Contains(script, "SbxLaunch") || !strings.Contains(script, "--no-container") || !strings.Contains(script, "--job") || !strings.Contains(script, "sandbox.log") {
		t.Fatalf("outer script missing sandbox launch/logfile: %s", script)
	}
	if strings.Contains(script, "--job SwarmGlimmer inner.ps1") {
		t.Fatal("inner script used as logfile")
	}
	if strings.Count(script, "Start-Process") != 1 {
		t.Fatalf("outer script must launch SbxLaunch exactly once: %s", script)
	}
	inner := windowsInnerScript(`C:\llama.exe`, []string{"--port", "8189"}, "stop.txt")
	if !strings.Contains(inner, "Stop-Process") {
		t.Fatalf("inner script does not stop llama-server: %s", inner)
	}
}

func TestFindWindowsLaunchersMissing(t *testing.T) {
	if _, _, err := findWindowsLaunchers(); err == nil {
		t.Skip("launchers present in this environment")
	}
}

func TestStopFileRoundTrip(t *testing.T) {
	dir := t.TempDir()
	if err := writeModelStopFile(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(windowsStopFilePath(dir)); err != nil {
		t.Fatalf("stop file missing: %v", err)
	}
	if filepath.Base(windowsStopFilePath(dir)) != "stop.txt" {
		t.Fatal("unexpected stop file name")
	}
}
