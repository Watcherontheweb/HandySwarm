package initcmd

import (
	"os/exec"
	"testing"
)

// G2-53: the setup page's script passes its own tests (node --test assets/init.test.mjs) when node is installed.
func TestG2Init53_PageScriptTests(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	out, err := exec.Command(node, "--test", "assets/init.test.mjs").CombinedOutput()
	if err != nil {
		t.Fatalf("init.test.mjs: %v\n%s", err, out)
	}
}
