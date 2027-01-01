package modeldl

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
)

func mdlreqFixture(t *testing.T) ModelRequest {
	t.Helper()
	r, err := NewRequest(ModelRequest{
		Name:      "model-a",
		SizeBytes: 1024,
		SourceURL: "https://node-a.example/models/model-a.bin",
		Licence:   "mit",
		SHA256:    strings.Repeat("a", 64),
		Requester: "owner-1",
	})
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	return r
}

func mdlreqOther(t *testing.T) ModelRequest {
	t.Helper()
	r, err := NewRequest(ModelRequest{
		Name:      "model-b",
		SizeBytes: 2048,
		SourceURL: "https://node-b.example/models/model-b.bin",
		Licence:   "apache-2.0",
		SHA256:    strings.Repeat("b", 64),
		Requester: "coowner-1",
	})
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	return r
}

func TestG3ModelRequest_EmptyNameRefused(t *testing.T) {
	_, err := NewRequest(ModelRequest{SizeBytes: 1, SourceURL: "https://node-a.example/x", Licence: "mit", SHA256: strings.Repeat("a", 64)})
	if !errors.Is(err, ErrModelEmptyName) {
		t.Fatalf("want ErrModelEmptyName, got %v", err)
	}
}

func TestG3ModelRequest_WhitespaceNameRefused(t *testing.T) {
	_, err := NewRequest(ModelRequest{Name: "\x00\x1b", SizeBytes: 1, SourceURL: "https://node-a.example/x", Licence: "mit", SHA256: strings.Repeat("a", 64)})
	if !errors.Is(err, ErrModelEmptyName) {
		t.Fatalf("want ErrModelEmptyName, got %v", err)
	}
}

func TestG3ModelRequest_SizeRefused(t *testing.T) {
	for _, size := range []int64{0, -1} {
		_, err := NewRequest(ModelRequest{Name: "model-a", SizeBytes: size, SourceURL: "https://node-a.example/x", Licence: "mit", SHA256: strings.Repeat("a", 64)})
		if !errors.Is(err, ErrModelSize) {
			t.Fatalf("size %d: want ErrModelSize, got %v", size, err)
		}
	}
}

func TestG3ModelRequest_SourceRefused(t *testing.T) {
	for _, src := range []string{"", "http://node-a.example/x", "ftp://node-a.example/x", "magnet", "file:///tmp/x"} {
		_, err := NewRequest(ModelRequest{Name: "model-a", SizeBytes: 1, SourceURL: src, Licence: "mit", SHA256: strings.Repeat("a", 64)})
		if !errors.Is(err, ErrModelSource) {
			t.Fatalf("source %q: want ErrModelSource, got %v", src, err)
		}
	}
}

func TestG3ModelRequest_SourceAllowed(t *testing.T) {
	for _, src := range []string{"https://node-a.example/x", "magnet:?xt=urn:abc"} {
		if _, err := NewRequest(ModelRequest{Name: "model-a", SizeBytes: 1, SourceURL: src, Licence: "mit", SHA256: strings.Repeat("a", 64)}); err != nil {
			t.Fatalf("source %q: unexpected %v", src, err)
		}
	}
}

func TestG3ModelRequest_HashRefused(t *testing.T) {
	for _, h := range []string{"zz", strings.Repeat("a", 63), strings.Repeat("a", 65), strings.Repeat("g", 64)} {
		_, err := NewRequest(ModelRequest{Name: "model-a", SizeBytes: 1, SourceURL: "https://node-a.example/x", Licence: "mit", SHA256: h})
		if !errors.Is(err, ErrModelHash) {
			t.Fatalf("hash %q: want ErrModelHash, got %v", h, err)
		}
	}
}

func TestG3ModelRequest_EmptyHashNeedsUnverified(t *testing.T) {
	_, err := NewRequest(ModelRequest{Name: "model-a", SizeBytes: 1, SourceURL: "https://node-a.example/x", Licence: "mit"})
	if !errors.Is(err, ErrModelHash) {
		t.Fatalf("want ErrModelHash, got %v", err)
	}
	r, err := NewRequest(ModelRequest{Name: "model-a", SizeBytes: 1, SourceURL: "https://node-a.example/x", Licence: "mit", Unverified: true})
	if err != nil {
		t.Fatalf("unexpected %v", err)
	}
	if !r.Unverified {
		t.Fatal("Unverified not set")
	}
}

func TestG3ModelRequest_ControlCharsStripped(t *testing.T) {
	r, err := NewRequest(ModelRequest{
		Name:      "mod\x00el\x1b-a",
		SizeBytes: 1,
		SourceURL: "https://node-a.example/\x00x",
		Licence:   "mi\x07t",
		SHA256:    strings.Repeat("a", 64),
		Requester: "own\x00er-1",
	})
	if err != nil {
		t.Fatalf("unexpected %v", err)
	}
	if r.Name != "model-a" || r.SourceURL != "https://node-a.example/x" || r.Licence != "mit" || r.Requester != "owner-1" {
		t.Fatalf("control chars not stripped: %+v", r)
	}
}

func TestG3ModelRequest_LicenceEmptyRefused(t *testing.T) {
	_, err := NewRequest(ModelRequest{Name: "model-a", SizeBytes: 1, SourceURL: "https://node-a.example/x", SHA256: strings.Repeat("a", 64)})
	if !errors.Is(err, ErrModelLicence) {
		t.Fatalf("want ErrModelLicence, got %v", err)
	}
}

func TestG3ModelRequest_ApprovalNilRefused(t *testing.T) {
	if err := Approve(mdlreqFixture(t), nil); !errors.Is(err, ErrModelNoApproval) {
		t.Fatalf("want ErrModelNoApproval, got %v", err)
	}
}

func TestG3ModelRequest_ApprovalHashMismatchRefused(t *testing.T) {
	req := mdlreqFixture(t)
	hash, err := ModelRequestHash(mdlreqOther(t))
	if err != nil {
		t.Fatalf("ModelRequestHash: %v", err)
	}
	approval := &ModelApproval{RequestHash: hash, Admin: "owner-1", Passkey: true, Signature: make([]byte, ed25519.SignatureSize)}
	if err := Approve(req, approval); !errors.Is(err, ErrModelHashMismatch) {
		t.Fatalf("want ErrModelHashMismatch, got %v", err)
	}
}

func TestG3ModelRequest_ApprovalUnsignedRefused(t *testing.T) {
	req := mdlreqFixture(t)
	hash, err := ModelRequestHash(req)
	if err != nil {
		t.Fatalf("ModelRequestHash: %v", err)
	}
	approval := &ModelApproval{RequestHash: hash, Admin: "owner-1", Passkey: true}
	if err := Approve(req, approval); !errors.Is(err, ErrModelUnsigned) {
		t.Fatalf("want ErrModelUnsigned, got %v", err)
	}
}

func TestG3ModelRequest_ApprovalNotPasskeyRefused(t *testing.T) {
	req := mdlreqFixture(t)
	hash, err := ModelRequestHash(req)
	if err != nil {
		t.Fatalf("ModelRequestHash: %v", err)
	}
	approval := &ModelApproval{RequestHash: hash, Admin: "owner-1", Passkey: false, Signature: make([]byte, ed25519.SignatureSize)}
	if err := Approve(req, approval); !errors.Is(err, ErrModelNotPasskey) {
		t.Fatalf("want ErrModelNotPasskey, got %v", err)
	}
}

func TestG3ModelRequest_ApprovalNoAdminRefused(t *testing.T) {
	req := mdlreqFixture(t)
	hash, err := ModelRequestHash(req)
	if err != nil {
		t.Fatalf("ModelRequestHash: %v", err)
	}
	approval := &ModelApproval{RequestHash: hash, Admin: "   ", Passkey: true, Signature: make([]byte, ed25519.SignatureSize)}
	if err := Approve(req, approval); !errors.Is(err, ErrModelNoAdmin) {
		t.Fatalf("want ErrModelNoAdmin, got %v", err)
	}
}

func TestG3ModelRequest_ApprovalBadSignatureRefused(t *testing.T) {
	req := mdlreqFixture(t)
	hash, err := ModelRequestHash(req)
	if err != nil {
		t.Fatalf("ModelRequestHash: %v", err)
	}
	_, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	approval := &ModelApproval{RequestHash: hash, Admin: "owner-1", Passkey: true}
	approval.Signature = ed25519.Sign(signer, ModelApprovalPreimage(*approval))
	if err := ApproveWith(req, approval, otherPub); !errors.Is(err, ErrModelBadSignature) {
		t.Fatalf("want ErrModelBadSignature, got %v", err)
	}
}

func TestG3ModelRequest_ApprovalAccepted(t *testing.T) {
	req := mdlreqFixture(t)
	hash, err := ModelRequestHash(req)
	if err != nil {
		t.Fatalf("ModelRequestHash: %v", err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	approval := &ModelApproval{RequestHash: hash, Admin: "owner-1", Passkey: true}
	approval.Signature = ed25519.Sign(priv, ModelApprovalPreimage(*approval))
	if err := ApproveWith(req, approval, pub); err != nil {
		t.Fatalf("unexpected %v", err)
	}
}

func TestG3ModelRequest_LicenceWarnings(t *testing.T) {
	for _, lic := range []string{"apache-2.0", "mit", "bsd-3-clause", "bsd-2-clause", "mpl-2.0", "cc-by-4.0"} {
		if w := LicenceWarning(lic); w != "" {
			t.Fatalf("open licence %q drew warning %q", lic, w)
		}
	}
	for _, lic := range []string{"unknown", "proprietary", ""} {
		if w := LicenceWarning(lic); w == "" {
			t.Fatalf("licence %q drew no warning", lic)
		}
	}
}

func TestG3ModelRequest_RenderPlainText(t *testing.T) {
	req := mdlreqFixture(t)
	out := Render(req)
	if !strings.Contains(out, "model-a") {
		t.Fatalf("render missing name: %q", out)
	}
	if strings.ContainsAny(out, "<>&") {
		t.Fatalf("render contains markup: %q", out)
	}
	for _, r := range out {
		if r < 0x20 && r != '\n' {
			t.Fatalf("render contains control char: %q", out)
		}
	}
}

func TestG3ModelRequest_RenderStripsControlChars(t *testing.T) {
	out := Render(ModelRequest{
		Name:      "mod\x00el-a",
		SizeBytes: 1,
		SourceURL: "https://node-a.example/\x1bx",
		Licence:   "mi\x07t",
		SHA256:    strings.Repeat("a", 64),
		Requester: "own\x00er-1",
	})
	for _, r := range out {
		if r < 0x20 && r != '\n' {
			t.Fatalf("render contains control char: %q", out)
		}
	}
}
