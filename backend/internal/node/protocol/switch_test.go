package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
)

type switchSigner struct {
	name   string
	admin  bool
	priv   ed25519.PrivateKey
	broken bool
}

func newSwitchSigner(t *testing.T, name string, admin bool) *switchSigner {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	return &switchSigner{name: name, admin: admin, priv: priv}
}

func (s *switchSigner) Principal() string {
	return s.name
}

func (s *switchSigner) IsAdmin() bool {
	return s.admin
}

func (s *switchSigner) PublicKey() ed25519.PublicKey {
	return s.priv.Public().(ed25519.PublicKey)
}

// Sign returns a real Ed25519 signature, or a malformed one when the
// signer is marked broken.
func (s *switchSigner) Sign(p []byte) ([]byte, error) {
	if s.broken {
		return []byte("not-a-signature"), nil
	}
	return ed25519.Sign(s.priv, p), nil
}

func switchAssign(t *testing.T) (map[string]string, string, string, string) {
	t.Helper()
	cats := KnownCategories()
	prots := KnownProtocols()
	if len(cats) == 0 || len(prots) == 0 {
		t.Fatal("no categories or protocols")
	}
	m := map[string]string{}
	for i, c := range cats {
		m[c] = prots[i%len(prots)]
	}
	cat := cats[0]
	cur := m[cat]
	target := prots[0]
	if target == cur && len(prots) > 1 {
		target = prots[1]
	}
	return m, cat, cur, target
}

func TestG8ProtocolSwitch_CurrentTaskOnly(t *testing.T) {
	assign, cat, cur, target := switchAssign(t)
	s, err := NewSwitcher(assign)
	if err != nil {
		t.Fatalf("switcher: %v", err)
	}
	s.SetTask(CurrentTask{ID: "task-1", Category: cat, Protocol: cur})
	res, err := s.Switch(CurrentTask{ID: "task-1", Category: cat, Protocol: cur}, target, false, newSwitchSigner(t, "owner-1", false))
	if err != nil {
		t.Fatalf("switch: %v", err)
	}
	if res.Protocol != target || res.DefaultChanged || res.Pending {
		t.Fatalf("result = %+v", res)
	}
	task, ok := s.Task()
	if !ok || task.Protocol != target || task.ID != "task-1" {
		t.Fatalf("task = %+v ok=%v", task, ok)
	}
	if got, _ := s.Map().Protocol(cat); got != cur {
		t.Fatalf("category assignment changed without makeDefault: %q", got)
	}
	if len(s.Pending()) != 0 {
		t.Fatalf("pending = %v", s.Pending())
	}
	if !res.Guard.Enabled() {
		t.Fatal("the injection guard is off after a switch")
	}
}

func TestG8ProtocolSwitch_MakeDefaultByAdmin(t *testing.T) {
	assign, cat, _, target := switchAssign(t)
	s, err := NewSwitcher(assign)
	if err != nil {
		t.Fatalf("switcher: %v", err)
	}
	s.SetTask(CurrentTask{ID: "task-2", Category: cat, Protocol: target})
	res, err := s.Switch(CurrentTask{ID: "task-2", Category: cat, Protocol: target}, target, true, newSwitchSigner(t, "owner-1", true))
	if err != nil {
		t.Fatalf("switch: %v", err)
	}
	if !res.DefaultChanged || res.Pending {
		t.Fatalf("result = %+v", res)
	}
	if got, _ := s.Map().Protocol(cat); got != target {
		t.Fatalf("assignment = %q, want %q", got, target)
	}
	if len(s.Pending()) != 0 {
		t.Fatalf("pending = %v", s.Pending())
	}
}

func TestG8ProtocolSwitch_MakeDefaultByNonAdminPending(t *testing.T) {
	assign, cat, _, target := switchAssign(t)
	s, err := NewSwitcher(assign)
	if err != nil {
		t.Fatalf("switcher: %v", err)
	}
	s.SetTask(CurrentTask{ID: "task-3", Category: cat, Protocol: target})
	res, err := s.Switch(CurrentTask{ID: "task-3", Category: cat, Protocol: target}, target, true, newSwitchSigner(t, "adult-1", false))
	if err != nil {
		t.Fatalf("switch: %v", err)
	}
	if !res.Pending || res.DefaultChanged {
		t.Fatalf("result = %+v", res)
	}
	task, _ := s.Task()
	if task.Protocol != target {
		t.Fatalf("the current task did not switch: %+v", task)
	}
	if got, _ := s.Map().Protocol(cat); got != assign[cat] {
		t.Fatalf("assignment changed without an admin: %q", got)
	}
	pend := s.Pending()
	if len(pend) != 1 || pend[0].TaskID != "task-3" || pend[0].ProtocolID != target || pend[0].Requester != "adult-1" {
		t.Fatalf("pending = %v", pend)
	}
}

func TestG8ProtocolSwitch_HaltedStaysHalted(t *testing.T) {
	assign, cat, cur, target := switchAssign(t)
	for _, haltedBy := range []string{HaltedByPolicy, HaltedByGuard} {
		s, err := NewSwitcher(assign)
		if err != nil {
			t.Fatalf("switcher: %v", err)
		}
		task := CurrentTask{ID: "task-4", Category: cat, Protocol: cur, Halted: true, HaltedBy: haltedBy}
		s.SetTask(task)
		res, err := s.Switch(task, target, false, newSwitchSigner(t, "owner-1", true))
		if err != nil {
			t.Fatalf("switch: %v", err)
		}
		if !res.Halted || res.HaltedBy != haltedBy {
			t.Fatalf("result = %+v", res)
		}
		now, _ := s.Task()
		if !now.Halted || now.HaltedBy != haltedBy || now.Protocol != target {
			t.Fatalf("a switch resumed a halted task: %+v", now)
		}
	}
}

func TestG8ProtocolSwitch_UnknownProtocolRefused(t *testing.T) {
	assign, cat, cur, _ := switchAssign(t)
	s, err := NewSwitcher(assign)
	if err != nil {
		t.Fatalf("switcher: %v", err)
	}
	s.SetTask(CurrentTask{ID: "task-5", Category: cat, Protocol: cur})
	task := CurrentTask{ID: "task-5", Category: cat, Protocol: cur}
	_, err = s.Switch(task, "no-such-protocol", false, newSwitchSigner(t, "owner-1", true))
	if !errors.Is(err, ErrUnknownProtocol) {
		t.Fatalf("err = %v, want ErrUnknownProtocol", err)
	}
	now, _ := s.Task()
	if now.Protocol != cur {
		t.Fatalf("a refused switch changed the task: %+v", now)
	}
}

func TestG8ProtocolSwitch_InvalidProtocolRefused(t *testing.T) {
	assign, cat, cur, _ := switchAssign(t)
	s, err := NewSwitcher(assign)
	if err != nil {
		t.Fatalf("switcher: %v", err)
	}
	s.SetTask(CurrentTask{ID: "task-6", Category: cat, Protocol: cur})
	_, err = s.Switch(CurrentTask{ID: "task-6", Category: cat, Protocol: cur}, "", false, newSwitchSigner(t, "owner-1", true))
	if !errors.Is(err, ErrSwitchInvalidProtocol) {
		t.Fatalf("err = %v, want ErrSwitchInvalidProtocol", err)
	}
}

func TestG8ProtocolSwitch_NoSignerRefused(t *testing.T) {
	assign, cat, cur, target := switchAssign(t)
	s, err := NewSwitcher(assign)
	if err != nil {
		t.Fatalf("switcher: %v", err)
	}
	s.SetTask(CurrentTask{ID: "task-7", Category: cat, Protocol: cur})
	_, err = s.Switch(CurrentTask{ID: "task-7", Category: cat, Protocol: cur}, target, false, nil)
	if !errors.Is(err, ErrSwitchNoSigner) {
		t.Fatalf("err = %v, want ErrSwitchNoSigner", err)
	}
}

func TestG8ProtocolSwitch_BadSignatureRefused(t *testing.T) {
	assign, cat, cur, target := switchAssign(t)
	s, err := NewSwitcher(assign)
	if err != nil {
		t.Fatalf("switcher: %v", err)
	}
	s.SetTask(CurrentTask{ID: "task-8", Category: cat, Protocol: cur})
	signer := newSwitchSigner(t, "owner-1", true)
	signer.broken = true
	_, err = s.Switch(CurrentTask{ID: "task-8", Category: cat, Protocol: cur}, target, true, signer)
	if !errors.Is(err, ErrBadSignature) {
		t.Fatalf("err = %v, want ErrBadSignature", err)
	}
	now, _ := s.Task()
	if now.Protocol != cur {
		t.Fatalf("an unsigned switch changed the task: %+v", now)
	}
	if len(s.Pending()) != 0 {
		t.Fatalf("pending = %v", s.Pending())
	}
}

func TestG8ProtocolSwitch_SignErrorRefused(t *testing.T) {
	assign, cat, cur, target := switchAssign(t)
	s, err := NewSwitcher(assign)
	if err != nil {
		t.Fatalf("switcher: %v", err)
	}
	s.SetTask(CurrentTask{ID: "task-8b", Category: cat, Protocol: cur})
	signer := newSwitchSigner(t, "owner-1", true)
	signer.broken = true
	_, err = s.Switch(CurrentTask{ID: "task-8b", Category: cat, Protocol: cur}, target, false, signer)
	if !errors.Is(err, ErrBadSignature) {
		t.Fatalf("err = %v, want ErrBadSignature", err)
	}
	now, _ := s.Task()
	if now.Protocol != cur {
		t.Fatalf("a switch with no signature changed the task: %+v", now)
	}
}

func TestG8ProtocolSwitch_UnknownCategoryRefused(t *testing.T) {
	assign, _, cur, target := switchAssign(t)
	s, err := NewSwitcher(assign)
	if err != nil {
		t.Fatalf("switcher: %v", err)
	}
	s.SetTask(CurrentTask{ID: "task-9", Category: "no-such-category", Protocol: cur})
	_, err = s.Switch(CurrentTask{ID: "task-9", Category: "no-such-category", Protocol: cur}, target, false, newSwitchSigner(t, "owner-1", true))
	if !errors.Is(err, ErrSwitchUnknownCategory) {
		t.Fatalf("err = %v, want ErrSwitchUnknownCategory", err)
	}
}

func TestG8ProtocolSwitch_PreimageBindsMakeDefault(t *testing.T) {
	a := SwitchPreimage("task-10", "p1", false)
	b := SwitchPreimage("task-10", "p1", true)
	if string(a) == string(b) {
		t.Fatal("the preimage does not bind makeDefault")
	}
	c := SwitchPreimage("task-11", "p1", false)
	if string(a) == string(c) {
		t.Fatal("the preimage does not bind the task id")
	}
}
