package dock

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

type nuiAdmins map[string]bool

func (a nuiAdmins) IsAdmin(user string) bool { return a[user] }

type nuiJournal struct {
	lines []NativeUIAudit
	err   error
}

func (j *nuiJournal) Append(a NativeUIAudit) error {
	if j.err != nil {
		return j.err
	}
	j.lines = append(j.lines, a)
	return nil
}

func newPanel(t *testing.T, j NativeUIJournal) *NativeUIPanel {
	t.Helper()
	p, err := NewNativeUIPanel(nuiAdmins{"admin-1": true}, j, "127.0.0.1:47100")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestG1109NativeUI_DefaultOff(t *testing.T) {
	p := newPanel(t, &nuiJournal{})
	if s := p.Setting("agent-1"); s.Enabled || s.Pinned {
		t.Fatalf("a fresh agent's native UI: %+v", s)
	}
	var zero NativeUISetting
	if zero.Enabled {
		t.Fatal("the zero setting is on")
	}
}

func TestG1109NativeUI_NonAdminRefused(t *testing.T) {
	j := &nuiJournal{}
	p := newPanel(t, j)
	if _, err := p.Open(NativeUISetting{}, "user-2", "agent-1"); !errors.Is(err, ErrNativeUIAdminOnly) {
		t.Fatalf("non-admin open: %v", err)
	}
	if _, err := p.Close("user-2", "agent-1"); !errors.Is(err, ErrNativeUIAdminOnly) {
		t.Fatalf("non-admin close: %v", err)
	}
	if p.Setting("agent-1").Enabled || len(j.lines) != 0 {
		t.Fatal("a refused open changed state or wrote the journal")
	}
	noAdmins, _ := NewNativeUIPanel(nil, j, "127.0.0.1:47100")
	if _, err := noAdmins.Open(NativeUISetting{}, "admin-1", "agent-1"); !errors.Is(err, ErrNativeUIAdminOnly) {
		t.Fatalf("no admin source: %v", err)
	}
}

func TestG1109NativeUI_JournalWithoutContent(t *testing.T) {
	j := &nuiJournal{}
	p := newPanel(t, j)
	if _, err := p.Open(NativeUISetting{}, "admin-1", "agent-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Close("admin-1", "agent-1"); err != nil {
		t.Fatal(err)
	}
	want := []NativeUIAudit{{User: "admin-1", Agent: "agent-1", Action: NativeUIActionOpen}, {User: "admin-1", Agent: "agent-1", Action: NativeUIActionClose}}
	if !reflect.DeepEqual(j.lines, want) {
		t.Fatalf("journal %+v", j.lines)
	}
	if n := reflect.TypeOf(NativeUIAudit{}).NumField(); n != 3 {
		t.Fatalf("the audit line has %d fields; it carries user, agent and action only", n)
	}
}

func TestG1109NativeUI_UnauditedChangeRefused(t *testing.T) {
	broken := &nuiJournal{err: errors.New("journal full")}
	p := newPanel(t, broken)
	if _, err := p.Open(NativeUISetting{}, "admin-1", "agent-1"); err == nil {
		t.Fatal("open succeeded with a failing journal")
	}
	if p.Setting("agent-1").Enabled {
		t.Fatal("an unjournalled open took effect")
	}
	none := newPanel(t, nil)
	if _, err := none.Open(NativeUISetting{}, "admin-1", "agent-1"); !errors.Is(err, ErrNativeUINoJournal) {
		t.Fatalf("no journal: %v", err)
	}
}

func TestG1109NativeUI_LoopbackOnly(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:8080", "192.0.2.10:8080", ":8080"} {
		if _, err := NewNativeUIPanel(nuiAdmins{}, &nuiJournal{}, addr); !errors.Is(err, ErrNativeUIBind) {
			t.Fatalf("%s: %v", addr, err)
		}
	}
}

func TestG1109NativeUI_RestartResetsUnlessPinned(t *testing.T) {
	if s := AfterRestart(NativeUISetting{Enabled: true}); s.Enabled {
		t.Fatal("an unpinned panel stayed on after restart")
	}
	if s := AfterRestart(NativeUISetting{Enabled: true, Pinned: true}); !s.Enabled || !s.Pinned {
		t.Fatalf("a pinned panel: %+v", s)
	}
}

func TestG1109NativeUI_ExternalOpenBlocked(t *testing.T) {
	p := newPanel(t, &nuiJournal{})
	b, err := p.ExternalOpen("https://example.com/")
	if !errors.Is(err, ErrNativeUIExternalOpen) || b.Notice != NativeUIBlockedNotice {
		t.Fatalf("external open: %+v %v", b, err)
	}
	if strings.Contains(b.Notice, "example.com") {
		t.Fatal("the notice echoes the target")
	}
}
