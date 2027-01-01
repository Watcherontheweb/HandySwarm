package gateway

import "testing"

// A gate built without a file-system view must refuse, not panic: the node builds one from flags, and a missing
// view is a wiring mistake that has to stop the node, not crash it.
func TestG4Gate_NoFileSystemFailsClosed(t *testing.T) {
	g := &Gate{Spec: Spec{SocketPath: "/run/skein-model/model.sock"}}
	if err := g.Start(); err == nil {
		t.Fatal("a gate with no file-system view started")
	}
	if g.Ready() {
		t.Fatal("a gate with no file-system view is ready")
	}
}
