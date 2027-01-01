package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/node/voice"
)

var byovMu sync.Mutex

const byovMaxModel = 256 << 20
const byovPrefix = "local-voice:"

func byovID(path string) string {
	h := sha256.Sum256([]byte(path))
	return byovPrefix + hex.EncodeToString(h[:12])
}

func findBYOV(dir, id string) (voice.LocalVoice, bool) {
	for _, v := range voice.LoadLocalVoices(dir) {
		if byovID(v.Path) == id || v.Path == id {
			return v, true
		}
	}
	return voice.LocalVoice{}, false
}

func findPiper(dir string) string {
	names := []string{"piper", "piper-tts"}
	if runtime.GOOS == "windows" {
		names = []string{"piper.exe", "piper-tts.exe"}
	}
	exe, _ := os.Executable()
	dirs := []string{filepath.Join(dir, "piper"), dir}
	if exe != "" {
		dirs = append(dirs, filepath.Dir(exe), filepath.Join(filepath.Dir(exe), "piper"))
	}
	home, _ := os.UserHomeDir()
	if home != "" {
		dirs = append(dirs, filepath.Join(home, ".local", "bin"), filepath.Join(home, "piper"))
	}
	for _, n := range names {
		for _, d := range dirs {
			p := filepath.Join(d, n)
			if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() && (runtime.GOOS == "windows" || st.Mode()&0111 != 0) {
				return p
			}
		}
		if p, err := exec.LookPath(n); err == nil {
			return p
		}
	}
	return ""
}

func byovName(n string) string {
	n = filepath.Base(strings.ReplaceAll(n, "\\", "/"))
	var b strings.Builder
	for _, r := range n {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || strings.ContainsRune("._- ", r) {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	out := strings.TrimSpace(b.String())
	if len(out) > 150 {
		out = out[len(out)-150:]
	}
	return out
}

func validPiperConfig(data []byte) error {
	var c struct {
		Audio struct {
			SampleRate int `json:"sample_rate"`
		} `json:"audio"`
		Phonemes map[string]json.RawMessage `json:"phoneme_id_map"`
	}
	if json.Unmarshal(data, &c) != nil || c.Audio.SampleRate <= 0 || len(c.Phonemes) == 0 {
		return errors.New("The .onnx.json file is not a valid Piper voice configuration.")
	}
	return nil
}

func (v *voiceWiring) handleBYOVImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		writeVoiceErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
		return
	}
	if _, err := v.authenticateHeaders(r); err != nil {
		writeVoiceErr(w, err)
		return
	}
	dir := v.store.Dir()
	fail := func(code int, message string) {
		writeVoiceJSON(w, code, map[string]string{"error": message})
	}
	if r.Method == http.MethodGet {
		writeVoiceJSON(w, http.StatusOK, map[string]any{"piper_available": findPiper(dir) != "", "server_configured": strings.TrimSpace(v.store.GetInternal().TTSEndpoint) != ""})
		return
	}
	if dir == "" {
		fail(500, "The voice storage folder is unavailable.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, byovMaxModel+(3<<20))
	if err := r.ParseMultipartForm(4 << 20); err != nil {
		fail(400, "Could not read the voice files. The voice model must be smaller than 256 MB.")
		return
	}
	if r.MultipartForm != nil {
		defer r.MultipartForm.RemoveAll()
	}
	f, h, err := r.FormFile("voice")
	if err != nil {
		fail(400, "Choose a voice file first.")
		return
	}
	defer f.Close()
	name := byovName(h.Filename)
	ext := strings.ToLower(filepath.Ext(name))
	if !voice.LocalVoiceExtOK(name) || ext == ".json" || h.Size == 0 {
		fail(400, "Choose a Piper voice model (.onnx) together with its matching .onnx.json file.")
		return
	}
	if h.Size > byovMaxModel {
		fail(400, "The voice model must be smaller than 256 MB.")
		return
	}
	var config []byte
	if ext == ".onnx" {
		c, ch, err := r.FormFile("config")
		if err != nil {
			fail(400, "Select both files: the .onnx voice model and the matching .onnx.json configuration.")
			return
		}
		defer c.Close()
		if !strings.EqualFold(byovName(ch.Filename), name+".json") {
			fail(400, "The two files do not match. The configuration must have the same name as the voice model, followed by .json.")
			return
		}
		config, err = io.ReadAll(io.LimitReader(c, (2<<20)+1))
		if err != nil || len(config) > 2<<20 {
			fail(400, "Could not read the voice configuration.")
			return
		}
		if err := validPiperConfig(config); err != nil {
			fail(400, err.Error())
			return
		}
		if len(name) >= 5 && !strings.HasSuffix(name, ".onnx") {
			name = name[:len(name)-5] + ".onnx"
		}
	} else if strings.TrimSpace(v.store.GetInternal().TTSEndpoint) == "" {
		fail(400, "This file type needs a compatible voice server. Use a Piper .onnx voice with its .onnx.json file, or set up a voice server first.")
		return
	}

	byovMu.Lock()
	defer byovMu.Unlock()
	parent := filepath.Join(dir, "local-voices")
	if err := os.MkdirAll(parent, 0700); err != nil {
		fail(500, "Could not create the voice storage folder.")
		return
	}
	tmp, err := os.MkdirTemp(parent, "import-")
	if err != nil {
		fail(500, "Could not create the voice storage folder.")
		return
	}
	defer os.RemoveAll(tmp)
	out, err := os.OpenFile(filepath.Join(tmp, name), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		fail(500, "Could not save the voice file.")
		return
	}
	hash := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(out, hash), io.LimitReader(f, byovMaxModel+1))
	closeErr := out.Close()
	if copyErr != nil || closeErr != nil || n == 0 || n > byovMaxModel {
		fail(400, "Could not save the voice file.")
		return
	}
	if config != nil {
		hash.Write(config)
		if err := os.WriteFile(filepath.Join(tmp, name+".json"), config, 0600); err != nil {
			fail(500, "Could not save the voice configuration.")
			return
		}
	}
	hash.Write([]byte(name))
	dstDir := filepath.Join(parent, hex.EncodeToString(hash.Sum(nil))[:24])
	dst := filepath.Join(dstDir, name)
	if _, err := os.Stat(dstDir); os.IsNotExist(err) {
		if err := os.Rename(tmp, dstDir); err != nil {
			fail(500, "Could not save the voice file.")
			return
		}
	} else if err != nil {
		fail(500, "Could not save the voice file.")
		return
	}
	lv, err := voice.AddLocalVoicePath(dir, dst)
	if err != nil {
		fail(500, err.Error())
		return
	}
	writeVoiceJSON(w, 200, map[string]string{"id": byovID(lv.Path), "path": lv.Path, "name": lv.Name})
}

type byovLimitedBuffer struct {
	b bytes.Buffer
}

func (b *byovLimitedBuffer) Write(p []byte) (int, error) {
	if remaining := 4096 - b.b.Len(); remaining > 0 {
		if len(p) > remaining {
			b.b.Write(p[:remaining])
		} else {
			b.b.Write(p)
		}
	}
	return len(p), nil
}

// speakLocalVoice handles voices registered by the user. It never executes an
// uploaded file; Piper is a separately installed speech engine.
func (v *voiceWiring) speakLocalVoice(ctx context.Context, req voice.SpeakRequest) (bool, voice.SpeakResponse, error) {
	cfg := v.store.GetInternal()
	id := strings.TrimSpace(req.VoiceID)
	if id == "" {
		id = cfg.SelectedVoiceID
	}
	if id == "byo-custom" {
		if req.BYOVoiceID != "" {
			id = req.BYOVoiceID
		} else {
			id = cfg.BYOVoiceID
		}
	}
	if id == "" {
		return false, voice.SpeakResponse{}, nil
	}
	lv, ok := findBYOV(v.store.Dir(), id)
	if !ok {
		if strings.HasPrefix(id, byovPrefix) {
			return true, voice.SpeakResponse{}, errors.New("This saved voice could not be found. Add the voice file again.")
		}
		return false, voice.SpeakResponse{}, nil
	}
	text := strings.TrimSpace(req.Text)
	if text == "" {
		return true, voice.SpeakResponse{}, voice.ErrTextEmpty
	}
	if len([]rune(text)) > 4000 {
		return true, voice.SpeakResponse{}, voice.ErrTextTooLong
	}
	speed := req.Speed
	if speed == 0 {
		speed = 1
	}
	if speed < 0.25 || speed > 4 {
		return true, voice.SpeakResponse{}, voice.ErrInvalidSpeed
	}
	if _, err := os.Stat(lv.Path); err != nil {
		return true, voice.SpeakResponse{}, errors.New("The saved voice file is missing. Add the voice file again.")
	}
	if strings.EqualFold(filepath.Ext(lv.Path), ".onnx") {
		configPath := lv.Path + ".json"
		if data, err := os.ReadFile(configPath); err != nil || validPiperConfig(data) != nil {
			return true, voice.SpeakResponse{}, errors.New("The matching Piper .onnx.json configuration is missing or invalid. Add both voice files again.")
		}
		piper := findPiper(v.store.Dir())
		if piper != "" {
			tmp, err := os.MkdirTemp("", "handyswarm-voice-")
			if err != nil {
				return true, voice.SpeakResponse{}, err
			}
			defer os.RemoveAll(tmp)
			output := filepath.Join(tmp, "speech.wav")
			ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, piper, "-m", lv.Path, "-c", configPath, "-f", output, "--length-scale", strconv.FormatFloat(1/speed, 'f', 3, 64))
			hideBYOVWindow(cmd)
			cmd.Stdin = strings.NewReader(strings.Join(strings.Fields(text), " ") + "\n")
			var stderr byovLimitedBuffer
			cmd.Stderr = &stderr
			if err := cmd.Run(); err != nil {
				return true, voice.SpeakResponse{}, fmt.Errorf("Piper could not speak with this voice: %v. %s", err, strings.TrimSpace(stderr.b.String()))
			}
			audio, err := os.ReadFile(output)
			if err != nil || len(audio) <= 44 || string(audio[:4]) != "RIFF" {
				return true, voice.SpeakResponse{}, errors.New("Piper did not produce playable audio.")
			}
			return true, voice.SpeakResponse{Audio: audio, ContentType: "audio/wav", VoiceID: id}, nil
		}
	}
	if strings.TrimSpace(cfg.TTSEndpoint) != "" {
		req.VoiceID = lv.Path
		res, err := v.client.Speak(ctx, cfg, req)
		return true, res, err
	}
	if strings.EqualFold(filepath.Ext(lv.Path), ".onnx") {
		return true, voice.SpeakResponse{}, errors.New("The voice is saved, but Piper is not installed. Install Piper to speak with this voice, or connect a compatible voice server.")
	}
	return true, voice.SpeakResponse{}, errors.New("This voice needs a compatible voice server.")
}
