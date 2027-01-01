//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

func (windowsModelSandbox) Check() error {
	sbx, box, err := findWindowsLaunchers()
	if err != nil {
		return err
	}
	_ = sbx
	_ = box
	if !fileExists(windowsCredentialPath()) {
		return errors.New("The AISandbox DPAPI credential was not found at %LOCALAPPDATA%\\AISandbox\\aisandbox.cred. The model was not started.")
	}
	if out, err := exec.Command("net", "user", "AISandbox").CombinedOutput(); err != nil {
		return fmt.Errorf("The AISandbox account could not be verified: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func (windowsModelSandbox) Build(in modelSandboxInput) ([]string, error) {
	sandbox := windowsModelSandbox{}
	if err := sandbox.Check(); err != nil {
		return nil, err
	}
	sbx, box, err := findWindowsLaunchers()
	if err != nil {
		return nil, err
	}
	if !fileExists(in.Engine) {
		return nil, errors.New("The installed llama.cpp engine could not be read by AISandbox. The model was not started.")
	}
	if !fileExists(in.Model) {
		return nil, errors.New("The model file could not be read by AISandbox. The model was not started.")
	}
	if in.MMProj != "" && !fileExists(in.MMProj) {
		return nil, errors.New("The vision projector file could not be read by AISandbox. The model was not started.")
	}
	innerPort, err := allocateLoopbackPort()
	if err != nil {
		return nil, err
	}
	llamaArgs := transformLlamaArgs(in.Args, in.Model, in.MMProj, innerPort)
	hasHost, hasPort := false, false
	for _, a := range llamaArgs {
		if a == "--host" || strings.HasPrefix(a, "--host=") {
			hasHost = true
		}
		if a == "--port" || strings.HasPrefix(a, "--port=") {
			hasPort = true
		}
	}
	if !hasHost {
		llamaArgs = append([]string{"--host", "127.0.0.1"}, llamaArgs...)
	}
	if !hasPort {
		llamaArgs = append([]string{"--port", strconv.Itoa(innerPort)}, llamaArgs...)
	}
	if in.BridgeDir == "" {
		return nil, errors.New("no bridge directory for the Windows sandbox")
	}
	if err := os.MkdirAll(in.BridgeDir, 0o755); err != nil {
		return nil, err
	}
	stopFile := windowsStopFilePath(in.BridgeDir)
	innerPath := filepath.Join(in.BridgeDir, "inner.ps1")
	outerPath := filepath.Join(in.BridgeDir, "outer.ps1")
	logFile := filepath.Join(in.BridgeDir, "sandbox.log")
	if err := os.WriteFile(innerPath, []byte(windowsInnerScript(in.Engine, llamaArgs, stopFile)), 0o644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(outerPath, []byte(windowsOuterScript(sbx, box, innerPath, logFile, stopFile, in.BridgeDir)), 0o644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(windowsInnerPortFile(in.BridgeDir), []byte(strconv.Itoa(innerPort)+"\n"), 0o644); err != nil {
		return nil, err
	}
	return []string{"powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File", outerPath}, nil
}
