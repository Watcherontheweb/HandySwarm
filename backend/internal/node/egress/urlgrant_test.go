package egress

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

type fakeDoer struct {
	status int
	err    error
}

func (f fakeDoer) Do(_ *http.Request) (*http.Response, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &http.Response{
		StatusCode: f.status,
		Body:       io.NopCloser(strings.NewReader("")),
	}, nil
}

func TestG5Egress_GrantFetchOK(t *testing.T) {
	g := &ExactURL{URL: "https://node-a.example/feed"}
	resp, err := Fetch(g, http.MethodGet, "https://node-a.example/feed", fakeDoer{status: 200})
	if err != nil {
		t.Fatalf("Fetch = %v, want nil", err)
	}
	resp.Body.Close()
	if !g.Used {
		t.Error("grant not marked used after fetch")
	}
}

func TestG5Egress_GrantSecondFetchRefused(t *testing.T) {
	g := &ExactURL{URL: "https://node-a.example/feed"}
	if _, err := Fetch(g, http.MethodGet, "https://node-a.example/feed", fakeDoer{status: 200}); err != nil {
		t.Fatalf("first Fetch = %v, want nil", err)
	}
	if _, err := Fetch(g, http.MethodGet, "https://node-a.example/feed", fakeDoer{status: 200}); !errors.Is(err, ErrGrantUsed) {
		t.Errorf("second Fetch = %v, want ErrGrantUsed", err)
	}
}

func TestG5Egress_GrantPOSTRefused(t *testing.T) {
	g := &ExactURL{URL: "https://node-a.example/feed"}
	if _, err := Fetch(g, http.MethodPost, "https://node-a.example/feed", fakeDoer{status: 200}); !errors.Is(err, ErrMethodNotAllowed) {
		t.Errorf("Fetch(POST) = %v, want ErrMethodNotAllowed", err)
	}
}

func TestG5Egress_GrantHTTPRefused(t *testing.T) {
	g := &ExactURL{URL: "http://node-a.example/feed"}
	if _, err := Fetch(g, http.MethodGet, "http://node-a.example/feed", fakeDoer{status: 200}); !errors.Is(err, ErrSchemeNotAllowed) {
		t.Errorf("Fetch(http) = %v, want ErrSchemeNotAllowed", err)
	}
}

func TestG5Egress_GrantUserinfoRefused(t *testing.T) {
	g := &ExactURL{URL: "https://" + "user" + "@node-a.example/feed"}
	if _, err := Fetch(g, http.MethodGet, "https://"+"user"+"@node-a.example/feed", fakeDoer{status: 200}); !errors.Is(err, ErrUserinfoNotAllowed) {
		t.Errorf("Fetch(userinfo) = %v, want ErrUserinfoNotAllowed", err)
	}
}

func TestG5Egress_GrantRedirectRefused(t *testing.T) {
	g := &ExactURL{URL: "https://node-a.example/feed"}
	if _, err := Fetch(g, http.MethodGet, "https://node-a.example/feed", fakeDoer{status: 302}); !errors.Is(err, ErrRedirect) {
		t.Errorf("Fetch(302) = %v, want ErrRedirect", err)
	}
}

func TestG5Egress_GrantHostMismatchRefused(t *testing.T) {
	g := &ExactURL{URL: "https://node-a.example/feed"}
	if _, err := Fetch(g, http.MethodGet, "https://node-b.example/feed", fakeDoer{status: 200}); !errors.Is(err, ErrHostMismatch) {
		t.Errorf("Fetch(mismatch) = %v, want ErrHostMismatch", err)
	}
}

func TestG5Egress_GrantIDNALowercasing(t *testing.T) {
	// The host is compared after IDNA lowercasing, so a grant with an upper-case
	// host matches a lower-case fetch of the same host.
	g := &ExactURL{URL: "https://NODE-A.example/feed"}
	if _, err := Fetch(g, http.MethodGet, "https://node-a.example/feed", fakeDoer{status: 200}); err != nil {
		t.Errorf("Fetch(IDNA case) = %v, want nil", err)
	}
}

func TestG5Egress_GrantMissingRefused(t *testing.T) {
	if _, err := Fetch(nil, http.MethodGet, "https://node-a.example/feed", fakeDoer{status: 200}); !errors.Is(err, ErrGrantMissing) {
		t.Errorf("Fetch(nil grant) = %v, want ErrGrantMissing", err)
	}
}
