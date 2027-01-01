package chatloop

import (
	"strings"
	"testing"
)

func TestGitPreviewPlainWords(t *testing.T) {
	p := proposalPreviewFor(ToolRunCommand, `{"argv":["git","commit","-m","save work"]}`, "windows")
	for _, want := range []string{"Run git commit.", "A commit saves the staged changes.", "no network", "Run ["} {
		if !strings.Contains(p, want) {
			t.Errorf("commit preview missing %q: %s", want, p)
		}
	}
	p = proposalPreviewFor(ToolRunCommand, `{"argv":["git","status"]}`, "windows")
	if !strings.Contains(p, "Run git status.") || !strings.Contains(p, "changes nothing") {
		t.Errorf("status preview: %s", p)
	}
	if p := proposalPreviewFor(ToolRunCommand, `{"argv":["git","status"]}`, "linux"); strings.Contains(p, "Run git status.") {
		t.Errorf("linux preview should stay unchanged: %s", p)
	}
}
