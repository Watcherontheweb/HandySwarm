package server

import "testing"

func TestPlainJobFailure_DroppedModelConnection(t *testing.T) {
	for _, in := range []string{"unexpected EOF", "dial tcp 127.0.0.1:43971: connect: connection refused"} {
		got := plainJobFailure(in)
		if got == in || got == "" {
			t.Fatalf("failure %q was left as a raw transport error", in)
		}
	}
	if got := plainJobFailure("model returned an empty answer"); got != "model returned an empty answer" {
		t.Fatalf("unrelated error changed: %q", got)
	}
}
