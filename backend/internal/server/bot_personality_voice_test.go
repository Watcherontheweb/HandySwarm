package server

import (
	"path/filepath"
	"strings"
	"testing"

	"skeinworks/shim/internal/model"
)

// The personality saved in Bot Control must come back when the bot is loaded
// again, and it must be part of the instructions sent to the model.
func TestBotPersonalitySavesReloadsAndReachesModel(t *testing.T) {
	eng := newStubEngine(t, true, func(int, []byte) string { return sseText("ahoy") })
	e := chatEnv(t, eng, filepath.Join(t.TempDir(), "bot-profiles.json"))
	c := e.login("u-owner")
	bot := makeBot(t, e, c, "Pirate")
	voicePath := filepath.Join(t.TempDir(), "pirate.onnx")
	const personality = "Talk like a cheerful pirate and end every reply with arr."
	r := e.do("PATCH", "/api/agents/"+bot.ID, map[string]any{"soul_file": personality, "voice": voicePath}, reqOpt{cookie: c})
	wantStatus(t, r, 200, "")

	var reloaded model.User
	r.json(t, &reloaded)
	if reloaded.Agent == nil || reloaded.Agent.SoulFile != personality {
		t.Fatalf("personality did not come back after save: %+v", reloaded.Agent)
	}
	if reloaded.Agent.Voice != voicePath {
		t.Fatalf("voice file path did not come back after save: %+v", reloaded.Agent)
	}

	var ch model.Channel
	r = e.do("POST", "/api/users/@me/channels", map[string]string{"recipient_id": bot.ID}, reqOpt{cookie: c})
	wantStatus(t, r, 200, "")
	r.json(t, &ch)
	wantStatus(t, e.do("POST", "/api/channels/"+ch.ID+"/messages", map[string]string{"content": "hello"}, reqOpt{cookie: c}), 200, "")
	bodies := waitBodies(t, eng, 1)
	last := string(bodies[len(bodies)-1])
	if !strings.Contains(last, "cheerful pirate") {
		t.Fatalf("personality missing from model request: %s", last)
	}
}
