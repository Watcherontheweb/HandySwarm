package server

import (
	"testing"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/node/frontman"
)

func TestFrontmanIntent(t *testing.T) {
	cases := []struct {
		prompt string
		jobs   bool
		want   frontmanIntent
	}{
		{"how's that going?", true, intentStatus},
		{"How is it going", true, intentStatus},
		{"what's the status of the job", true, intentStatus},
		{"cancel that", true, intentCancel},
		{"please stop the job", true, intentCancel},
		{"also tell it to add tests", true, intentAdd},
		{"tell it to use tabs", true, intentAdd},
		{"what is the capital of France?", true, intentChat},
		{"cancel that", false, intentChat},
		{"how's that going?", false, intentChat},
	}
	for _, c := range cases {
		if got := classifyFrontmanIntent(c.prompt, c.jobs); got != c.want {
			t.Errorf("%q jobs=%v: got %d want %d", c.prompt, c.jobs, got, c.want)
		}
	}
}

func TestFrontmanHeavyCategory(t *testing.T) {
	cfg := frontman.DefaultConfig()
	if c := frontmanHeavyCategory("Write a python script that parses CSV files and implements unit tests", cfg); c != "coding" {
		t.Errorf("coding prompt: got %q", c)
	}
	if c := frontmanHeavyCategory("hello there", cfg); c != "" {
		t.Errorf("quick prompt: got %q", c)
	}
	if c := frontmanHeavyCategory("/code explain this", cfg); c != "coding" {
		t.Errorf("override: got %q", c)
	}
}

func TestPickFrontmanFastPrefersIdleSmall(t *testing.T) {
	models := []frontmanModel{
		{model: "big-30b", params: 30, idle: false, local: true},
		{model: "small-2b", params: 2, idle: true, local: true},
		{model: "mid-8b", params: 8, idle: true, local: true},
	}
	got, ok := pickFrontmanFast(models, frontman.DefaultConfig())
	if !ok || got.model != "small-2b" {
		t.Fatalf("got %+v ok=%v", got, ok)
	}
	busy := []frontmanModel{{model: "big-30b", params: 30, idle: false}}
	if _, ok := pickFrontmanFast(busy, frontman.DefaultConfig()); ok {
		t.Fatal("a busy heavy model must not be chosen as the fast model")
	}
	cfg := frontman.DefaultConfig()
	cfg.Frontman.Model = "mid-8b"
	got, _ = pickFrontmanFast(models, cfg)
	if got.model != "mid-8b" {
		t.Fatalf("configured fast model ignored: %s", got.model)
	}
	if r := recommendFrontmanFast(models); r != "small-2b" {
		t.Fatalf("recommended %q", r)
	}
}

func TestFrontmanBackgroundSwitchRoundTrip(t *testing.T) {
	st, err := frontman.OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if st.Get().BackgroundChat != nil {
		t.Fatal("default should be automatic")
	}
	off := false
	if _, err := st.Update(frontman.Patch{BackgroundChat: &off}); err != nil {
		t.Fatal(err)
	}
	if v := st.Get().BackgroundChat; v == nil || *v {
		t.Fatal("off not saved")
	}
	auto := true
	if _, err := st.Update(frontman.Patch{BackgroundChatAuto: &auto}); err != nil {
		t.Fatal(err)
	}
	if st.Get().BackgroundChat != nil {
		t.Fatal("auto not restored")
	}
}

func TestStripThinking(t *testing.T) {
	if got := frontmanStripThinking("<think>hmm</think>\nHello"); got != "Hello" {
		t.Fatalf("got %q", got)
	}
}

func TestJobStatusWords(t *testing.T) {
	if jobStatusWords(model.Job{Status: model.JobRunning}) != "still working" {
		t.Fatal("running")
	}
}
