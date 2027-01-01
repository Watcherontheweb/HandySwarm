package modeldl

import (
	"errors"
	"strings"
	"sync"
	"testing"
)

func goodRequest() Request {
	return Request{
		Model:     "model-a",
		SourceURL: "https://models.example/model-a.bin",
		SHA256:    strings.Repeat("ab", 32),
		Licence:   "apache-2.0",
		SizeBytes: 4096,
		Requester: RequesterUser,
	}
}

func approvalFor(t *testing.T, req Request) *Approval {
	t.Helper()
	hash, err := RequestHash(req)
	if err != nil {
		t.Fatalf("RequestHash: %v", err)
	}
	return &Approval{RequestHash: hash, Approver: "owner-1", AssertionOK: true}
}

func TestG3Modeldl_Allowed(t *testing.T) {
	req := goodRequest()
	if err := Allowed(req, approvalFor(t, req), true); err != nil {
		t.Fatalf("a direct admin approval of the exact request must be allowed: %v", err)
	}
}

func TestG3Modeldl_RefuseEmptyModel(t *testing.T) {
	req := goodRequest()
	req.Model = "   "
	if err := Allowed(req, approvalFor(t, goodRequest()), true); !errors.Is(err, ErrEmptyModel) {
		t.Fatalf("empty model: got %v, want %v", err, ErrEmptyModel)
	}
}

func TestG3Modeldl_RefuseBadSHA256(t *testing.T) {
	for _, bad := range []string{"", "not-a-hash", strings.Repeat("ab", 31), strings.Repeat("ab", 33), strings.ToUpper(strings.Repeat("ab", 32)), strings.Repeat("zz", 32)} {
		req := goodRequest()
		req.SHA256 = bad
		if err := Allowed(req, approvalFor(t, goodRequest()), true); !errors.Is(err, ErrBadSHA256) {
			t.Fatalf("sha-256 %q: got %v, want %v", bad, err, ErrBadSHA256)
		}
	}
}

func TestG3Modeldl_RefuseNonPositiveSize(t *testing.T) {
	for _, size := range []int64{0, -1} {
		req := goodRequest()
		req.SizeBytes = size
		if err := Allowed(req, approvalFor(t, goodRequest()), true); !errors.Is(err, ErrNonPositiveSize) {
			t.Fatalf("size %d: got %v, want %v", size, err, ErrNonPositiveSize)
		}
	}
}

func TestG3Modeldl_RefuseNonHTTPS(t *testing.T) {
	for _, raw := range []string{"", "http://models.example/model-a.bin", "ftp://models.example/model-a.bin", "models.example/model-a.bin", "https://", "https://user:pw" + "@models.example/model-a.bin"} {
		req := goodRequest()
		req.SourceURL = raw
		if err := Allowed(req, approvalFor(t, goodRequest()), true); !errors.Is(err, ErrBadSourceURL) {
			t.Fatalf("source %q: got %v, want %v", raw, err, ErrBadSourceURL)
		}
	}
}

func TestG3Modeldl_RefuseUnknownRequester(t *testing.T) {
	for _, kind := range []string{"", "agent-1", "app:", "app:a:b", "app:a b", "User", "user ", "core", "scout_agent"} {
		req := goodRequest()
		req.Requester = kind
		if err := Allowed(req, approvalFor(t, goodRequest()), true); !errors.Is(err, ErrUnknownRequester) {
			t.Fatalf("requester %q: got %v, want %v", kind, err, ErrUnknownRequester)
		}
	}
}

func TestG3Modeldl_RequesterKinds(t *testing.T) {
	known := []string{RequesterCore, RequesterCommunity, RequesterScout, RequesterUser, "app:app-1", "app:app-2"}
	for _, kind := range known {
		req := goodRequest()
		req.Requester = kind
		if err := Validate(req); err != nil {
			t.Fatalf("requester %q must be known: %v", kind, err)
		}
		if !ValidRequester(kind) {
			t.Fatalf("ValidRequester(%q) = false", kind)
		}
	}
	if !goodRequest().IsUser() {
		t.Fatal("a user request must report IsUser")
	}
	other := goodRequest()
	other.Requester = RequesterCore
	if other.IsUser() {
		t.Fatal("a core recommendation is not a user request")
	}
}

func TestG3Modeldl_RefuseApprovalForOtherRequest(t *testing.T) {
	req := goodRequest()
	other := goodRequest()
	other.SizeBytes = 8192
	if err := Allowed(req, approvalFor(t, other), true); !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("approval for a different request: got %v, want %v", err, ErrHashMismatch)
	}
	tampered := goodRequest()
	tampered.Model = "model-b"
	if err := Allowed(tampered, approvalFor(t, req), true); !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("approval for the original request: got %v, want %v", err, ErrHashMismatch)
	}
}

func TestG3Modeldl_RefuseNonAdmin(t *testing.T) {
	req := goodRequest()
	if err := Allowed(req, approvalFor(t, req), false); !errors.Is(err, ErrNotAdmin) {
		t.Fatalf("non-admin approver: got %v, want %v", err, ErrNotAdmin)
	}
}

func TestG3Modeldl_RefuseUnverifiedAssertion(t *testing.T) {
	req := goodRequest()
	ap := approvalFor(t, req)
	ap.AssertionOK = false
	if err := Allowed(req, ap, true); !errors.Is(err, ErrNoAssertion) {
		t.Fatalf("unverified assertion: got %v, want %v", err, ErrNoAssertion)
	}
}

func TestG3Modeldl_RefuseNoApproval(t *testing.T) {
	for _, kind := range []string{RequesterUser, RequesterCore, RequesterCommunity, RequesterScout, "app:app-1"} {
		req := goodRequest()
		req.Requester = kind
		if err := Allowed(req, nil, true); !errors.Is(err, ErrNoApproval) {
			t.Fatalf("requester %q with no approval: got %v, want %v", kind, err, ErrNoApproval)
		}
	}
}

func TestG3Modeldl_RefuseApprovalWithNoApprover(t *testing.T) {
	req := goodRequest()
	ap := approvalFor(t, req)
	ap.Approver = "  "
	if err := Allowed(req, ap, true); !errors.Is(err, ErrNoApprover) {
		t.Fatalf("approval with no approver: got %v, want %v", err, ErrNoApprover)
	}
}

func TestG3Modeldl_RefuseMalformedApprovalHash(t *testing.T) {
	req := goodRequest()
	ap := approvalFor(t, req)
	ap.RequestHash = strings.ToUpper(ap.RequestHash)
	if err := Allowed(req, ap, true); !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("uppercase approval hash: got %v, want %v", err, ErrHashMismatch)
	}
	ap.RequestHash = ""
	if err := Allowed(req, ap, true); !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("empty approval hash: got %v, want %v", err, ErrHashMismatch)
	}
}

func TestG3Modeldl_RequestHashCoversEveryField(t *testing.T) {
	base := goodRequest()
	first, err := RequestHash(base)
	if err != nil {
		t.Fatalf("RequestHash: %v", err)
	}
	if len(first) != 64 {
		t.Fatalf("request hash %q is not 64 hex characters", first)
	}
	again, err := RequestHash(goodRequest())
	if err != nil {
		t.Fatalf("RequestHash: %v", err)
	}
	if first != again {
		t.Fatalf("the same request hashed twice: %q then %q", first, again)
	}
	changes := []struct {
		field  string
		change func(*Request)
	}{
		{"model", func(r *Request) { r.Model = "model-z" }},
		{"source", func(r *Request) { r.SourceURL = "https://models.example/model-z.bin" }},
		{"sha256", func(r *Request) { r.SHA256 = strings.Repeat("cd", 32) }},
		{"licence", func(r *Request) { r.Licence = "mit" }},
		{"size", func(r *Request) { r.SizeBytes = 4097 }},
		{"requester", func(r *Request) { r.Requester = RequesterScout }},
	}
	for _, c := range changes {
		other := goodRequest()
		c.change(&other)
		if other == base {
			t.Fatalf("changing %s left the request unchanged", c.field)
		}
		hash, err := RequestHash(other)
		if err != nil {
			t.Fatalf("RequestHash: %v", err)
		}
		if hash == first {
			t.Fatalf("changing %s did not change the request hash", c.field)
		}
		if err := Allowed(other, approvalFor(t, base), true); !errors.Is(err, ErrHashMismatch) {
			t.Fatalf("changing %s must void the old approval: got %v, want %v", c.field, err, ErrHashMismatch)
		}
	}
}

func TestG3Modeldl_RequestHashRefusesInvalidRequest(t *testing.T) {
	req := goodRequest()
	req.Model = ""
	if _, err := RequestHash(req); !errors.Is(err, ErrEmptyModel) {
		t.Fatalf("got %v, want %v", err, ErrEmptyModel)
	}
}

func TestG3Modeldl_SingleUse(t *testing.T) {
	set := NewUsedSet()
	hash, err := RequestHash(goodRequest())
	if err != nil {
		t.Fatalf("RequestHash: %v", err)
	}
	if err := set.Consume(hash); err != nil {
		t.Fatalf("first use: %v", err)
	}
	if !set.Used(hash) {
		t.Fatal("the hash must be recorded as used")
	}
	if err := set.Consume(hash); !errors.Is(err, ErrApprovalUsed) {
		t.Fatalf("second use: got %v, want %v", err, ErrApprovalUsed)
	}
}

func TestG3Modeldl_ConsumeRefusesEmptyHash(t *testing.T) {
	set := NewUsedSet()
	if err := set.Consume("  "); !errors.Is(err, ErrEmptyHash) {
		t.Fatalf("got %v, want %v", err, ErrEmptyHash)
	}
	if set.Used("") {
		t.Fatal("an empty hash must not be recorded")
	}
}

func TestG3Modeldl_GateSingleUse(t *testing.T) {
	g := NewGate()
	req := goodRequest()
	ap := approvalFor(t, req)
	if err := g.Start(req, ap, true); err != nil {
		t.Fatalf("first start: %v", err)
	}
	if err := g.Start(req, ap, true); !errors.Is(err, ErrApprovalUsed) {
		t.Fatalf("second start: got %v, want %v", err, ErrApprovalUsed)
	}
	if !g.Used(ap.RequestHash) {
		t.Fatal("the gate must record the spent approval")
	}
}

func TestG3Modeldl_GateRefusesWithoutSpending(t *testing.T) {
	g := NewGate()
	req := goodRequest()
	ap := approvalFor(t, req)
	ap.AssertionOK = false
	if err := g.Start(req, ap, true); !errors.Is(err, ErrNoAssertion) {
		t.Fatalf("got %v, want %v", err, ErrNoAssertion)
	}
	if g.Used(ap.RequestHash) {
		t.Fatal("a refused start must not spend the approval")
	}
	if err := g.Start(req, approvalFor(t, req), true); err != nil {
		t.Fatalf("the approval must still be usable: %v", err)
	}
}

func TestG3Modeldl_GateConcurrentSingleUse(t *testing.T) {
	g := NewGate()
	req := goodRequest()
	ap := approvalFor(t, req)
	var mu sync.Mutex
	var started, spent int
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := g.Start(req, ap, true)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				started++
			case errors.Is(err, ErrApprovalUsed):
				spent++
			default:
				t.Errorf("unexpected refusal: %v", err)
			}
		}()
	}
	wg.Wait()
	if started != 1 {
		t.Fatalf("%d starts allowed, want 1", started)
	}
	if spent != 7 {
		t.Fatalf("%d refusals, want 7", spent)
	}
}

func TestG3Modeldl_NonUserRequesterStillNeedsApproval(t *testing.T) {
	for _, kind := range []string{RequesterCore, RequesterCommunity, RequesterScout, "app:app-1"} {
		req := goodRequest()
		req.Requester = kind
		if err := Allowed(req, nil, true); !errors.Is(err, ErrNoApproval) {
			t.Fatalf("requester %q with no approval: got %v, want %v", kind, err, ErrNoApproval)
		}
		g := NewGate()
		ap := approvalFor(t, req)
		if err := g.Start(req, ap, true); err != nil {
			t.Fatalf("requester %q with the user's approval: %v", kind, err)
		}
	}
}
