package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"
)

func TestG8Share_ExportImportRoundTrip(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	original := Protocol{
		ID:      "test-protocol-1",
		Name:    "Test Protocol",
		Version: 1,
		Steps:   []string{"step one", "step two"},
	}
	exporter := Actor{ID: "exporter-1", Trust: TrustAdmin}

	raw, err := Export(original, exporter, priv)
	if err != nil {
		t.Fatalf("Export failed: %v", err)
	}

	keys := func(id string) (ed25519.PublicKey, bool) {
		if id == "exporter-1" {
			return pub, true
		}
		return nil, false
	}
	svc := NewService(keys)
	admin := Actor{ID: "admin-1", Trust: TrustAdmin}

	result, err := svc.Import(raw, admin)
	if err != nil {
		t.Fatalf("Import failed: %v", err)
	}
	if result.State != ImportAccepted {
		t.Fatalf("expected ImportAccepted, got %v", result.State)
	}
}

func TestG8Share_UnsignedDraftDisabled(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	unsigned := struct {
		Version  int      `json:"version"`
		Protocol Protocol `json:"protocol"`
		Exporter string   `json:"exporter"`
	}{
		Version: ShareVersion,
		Protocol: Protocol{
			ID:      "unsigned-protocol",
			Name:    "Unsigned Protocol",
			Version: 1,
			Steps:   []string{"step one"},
		},
		Exporter: "exporter-1",
	}

	raw, err := json.Marshal(unsigned)
	if err != nil {
		t.Fatal(err)
	}

	keys := func(id string) (ed25519.PublicKey, bool) {
		if id == "exporter-1" {
			return pub, true
		}
		return nil, false
	}
	svc := NewService(keys)
	admin := Actor{ID: "admin-1", Trust: TrustAdmin}

	result, err := svc.Import(raw, admin)
	if err != nil {
		t.Fatalf("Import failed: %v", err)
	}
	if result.State != ImportDraft {
		t.Fatalf("expected ImportDraft, got %v", result.State)
	}
	if result.Draft == nil {
		t.Fatal("expected draft to be set")
	}
	if result.Draft.Enabled {
		t.Fatal("expected draft to be disabled")
	}
	if result.Draft.Signed {
		t.Fatal("expected draft to be unsigned")
	}
}

func TestG8Share_BadSignatureDraft(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	proto := Protocol{
		ID:      "bad-sig-protocol",
		Name:    "Bad Signature Protocol",
		Version: 1,
		Steps:   []string{"step one"},
	}
	exporter := Actor{ID: "exporter-1", Trust: TrustAdmin}

	raw, err := Export(proto, exporter, otherPriv)
	if err != nil {
		t.Fatal(err)
	}

	keys := func(id string) (ed25519.PublicKey, bool) {
		if id == "exporter-1" {
			return pub, true
		}
		return nil, false
	}
	svc := NewService(keys)
	admin := Actor{ID: "admin-1", Trust: TrustAdmin}

	result, err := svc.Import(raw, admin)
	if err != nil {
		t.Fatalf("Import failed: %v", err)
	}
	if result.State != ImportDraft {
		t.Fatalf("expected ImportDraft, got %v", result.State)
	}
	if result.Draft == nil {
		t.Fatal("expected draft to be set")
	}
	if result.Draft.Enabled {
		t.Fatal("expected draft to be disabled")
	}
	if result.Draft.Signed {
		t.Fatal("expected badly signed draft to stay unsigned")
	}
}

func TestG8Share_NonAdminPending(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	proto := Protocol{
		ID:      "pending-protocol",
		Name:    "Pending Protocol",
		Version: 1,
		Steps:   []string{"step one"},
	}
	exporter := Actor{ID: "exporter-1", Trust: TrustAdmin}

	raw, err := Export(proto, exporter, priv)
	if err != nil {
		t.Fatal(err)
	}

	keys := func(id string) (ed25519.PublicKey, bool) {
		if id == "exporter-1" {
			return pub, true
		}
		return nil, false
	}
	svc := NewService(keys)
	member := Actor{ID: "member-1", Trust: TrustMember}

	result, err := svc.Import(raw, member)
	if err != nil {
		t.Fatalf("Import failed: %v", err)
	}
	if result.State != ImportPending {
		t.Fatalf("expected ImportPending, got %v", result.State)
	}
	if result.Pending == nil {
		t.Fatal("expected pending proposal to be set")
	}
	if result.Pending.Signed {
		t.Fatal("expected pending proposal to be unsigned")
	}
}

func TestG8Share_AdminApprovesPending(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	proto := Protocol{
		ID:      "approve-pending-protocol",
		Name:    "Approve Pending Protocol",
		Version: 1,
		Steps:   []string{"step one"},
	}
	exporter := Actor{ID: "exporter-1", Trust: TrustAdmin}

	raw, err := Export(proto, exporter, priv)
	if err != nil {
		t.Fatal(err)
	}

	keys := func(id string) (ed25519.PublicKey, bool) {
		if id == "exporter-1" {
			return pub, true
		}
		return nil, false
	}
	svc := NewService(keys)
	member := Actor{ID: "member-1", Trust: TrustMember}
	admin := Actor{ID: "admin-1", Trust: TrustAdmin}

	result, err := svc.Import(raw, member)
	if err != nil {
		t.Fatal(err)
	}
	if result.State != ImportPending {
		t.Fatalf("expected ImportPending, got %v", result.State)
	}

	err = svc.Approve(result.Pending.ID, admin)
	if err != nil {
		t.Fatalf("Approve failed: %v", err)
	}

	if _, ok := svc.Pending(result.Pending.ID); ok {
		t.Fatal("expected pending proposal to be removed after approval")
	}
}

func TestG8Share_NonAdminCannotApprove(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	proto := Protocol{
		ID:      "member-approve-protocol",
		Name:    "Member Approve Protocol",
		Version: 1,
		Steps:   []string{"step one"},
	}
	exporter := Actor{ID: "exporter-1", Trust: TrustAdmin}

	raw, err := Export(proto, exporter, priv)
	if err != nil {
		t.Fatal(err)
	}

	keys := func(id string) (ed25519.PublicKey, bool) {
		if id == "exporter-1" {
			return pub, true
		}
		return nil, false
	}
	svc := NewService(keys)
	member := Actor{ID: "member-1", Trust: TrustMember}

	result, err := svc.Import(raw, member)
	if err != nil {
		t.Fatal(err)
	}
	if result.State != ImportPending {
		t.Fatalf("expected ImportPending, got %v", result.State)
	}

	if err := svc.Approve(result.Pending.ID, member); err == nil {
		t.Fatal("expected a non-admin approval to be refused")
	}
	if _, ok := svc.Pending(result.Pending.ID); !ok {
		t.Fatal("expected the pending proposal to stay pending after a refused approval")
	}
}

func TestG8Share_DowngradeRefused(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	v2 := Protocol{
		ID:      "downgrade-protocol",
		Name:    "Downgrade Protocol",
		Version: 2,
		Steps:   []string{"step one"},
	}
	exporter := Actor{ID: "exporter-1", Trust: TrustAdmin}

	raw2, err := Export(v2, exporter, priv)
	if err != nil {
		t.Fatal(err)
	}

	v1 := Protocol{
		ID:      "downgrade-protocol",
		Name:    "Downgrade Protocol",
		Version: 1,
		Steps:   []string{"step one"},
	}
	raw1, err := Export(v1, exporter, priv)
	if err != nil {
		t.Fatal(err)
	}

	keys := func(id string) (ed25519.PublicKey, bool) {
		if id == "exporter-1" {
			return pub, true
		}
		return nil, false
	}
	svc := NewService(keys)
	admin := Actor{ID: "admin-1", Trust: TrustAdmin}

	result, err := svc.Import(raw2, admin)
	if err != nil {
		t.Fatal(err)
	}
	if result.State != ImportAccepted {
		t.Fatalf("expected ImportAccepted for v2, got %v", result.State)
	}

	result, err = svc.Import(raw1, admin)
	if err != nil {
		t.Fatal(err)
	}
	if result.State != ImportRefused {
		t.Fatalf("expected ImportRefused for downgrade, got %v", result.State)
	}
}

func TestG8Share_ImportedTextMarkedUntrusted(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	proto := Protocol{
		ID:      "untrusted-protocol",
		Name:    "Untrusted Protocol",
		Version: 1,
		Steps:   []string{"step one"},
	}
	exporter := Actor{ID: "exporter-1", Trust: TrustAdmin}

	raw, err := Export(proto, exporter, priv)
	if err != nil {
		t.Fatal(err)
	}

	var wire map[string]any
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	delete(wire, "signature")
	unsigned, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}

	keys := func(id string) (ed25519.PublicKey, bool) {
		if id == "exporter-1" {
			return pub, true
		}
		return nil, false
	}
	svc := NewService(keys)
	member := Actor{ID: "member-1", Trust: TrustMember}
	admin := Actor{ID: "admin-1", Trust: TrustAdmin}

	pendingResult, err := svc.Import(raw, member)
	if err != nil {
		t.Fatalf("Import failed: %v", err)
	}
	if pendingResult.State != ImportPending {
		t.Fatalf("expected ImportPending, got %v", pendingResult.State)
	}
	if pendingResult.Pending == nil {
		t.Fatal("expected pending proposal to be set")
	}
	if !pendingResult.Pending.Protocol.Untrusted() {
		t.Fatal("expected imported protocol text to be marked untrusted")
	}

	draftResult, err := svc.Import(unsigned, admin)
	if err != nil {
		t.Fatalf("Import failed: %v", err)
	}
	if draftResult.State != ImportDraft {
		t.Fatalf("expected ImportDraft, got %v", draftResult.State)
	}
	if draftResult.Draft == nil {
		t.Fatal("expected draft to be set")
	}
	if !draftResult.Draft.Protocol.Untrusted() {
		t.Fatal("expected unsigned draft protocol text to be marked untrusted")
	}
}

func TestG8Share_ImportedFileWithOverrideRefused(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	proto := Protocol{
		ID:      "override-protocol",
		Name:    "Override Protocol",
		Version: 1,
		Steps:   []string{"step one"},
	}
	exporter := Actor{ID: "exporter-1", Trust: TrustAdmin}

	raw, err := Export(proto, exporter, priv)
	if err != nil {
		t.Fatal(err)
	}

	var wire map[string]any
	err = json.Unmarshal(raw, &wire)
	if err != nil {
		t.Fatal(err)
	}

	protoMap := wire["protocol"].(map[string]any)
	protoMap["guard_override"] = true

	rawWithOverride, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}

	keys := func(id string) (ed25519.PublicKey, bool) {
		if id == "exporter-1" {
			return pub, true
		}
		return nil, false
	}
	svc := NewService(keys)
	admin := Actor{ID: "admin-1", Trust: TrustAdmin}

	result, err := svc.Import(rawWithOverride, admin)
	if err != nil {
		t.Fatal(err)
	}
	if result.State != ImportRefused {
		t.Fatalf("expected ImportRefused for override field, got %v", result.State)
	}
}

func TestG8Share_ImportedFileWithGuardOffRefused(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	proto := Protocol{
		ID:      "guard-off-protocol",
		Name:    "Guard Off Protocol",
		Version: 1,
		Steps:   []string{"step one"},
	}
	exporter := Actor{ID: "exporter-1", Trust: TrustAdmin}

	raw, err := Export(proto, exporter, priv)
	if err != nil {
		t.Fatal(err)
	}

	var wire map[string]any
	err = json.Unmarshal(raw, &wire)
	if err != nil {
		t.Fatal(err)
	}

	protoMap := wire["protocol"].(map[string]any)
	protoMap["guard_off"] = true

	rawWithGuardOff, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}

	keys := func(id string) (ed25519.PublicKey, bool) {
		if id == "exporter-1" {
			return pub, true
		}
		return nil, false
	}
	svc := NewService(keys)
	admin := Actor{ID: "admin-1", Trust: TrustAdmin}

	result, err := svc.Import(rawWithGuardOff, admin)
	if err != nil {
		t.Fatal(err)
	}
	if result.State != ImportRefused {
		t.Fatalf("expected ImportRefused for guard_off field, got %v", result.State)
	}
}
