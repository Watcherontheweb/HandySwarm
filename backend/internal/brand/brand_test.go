package brand

import (
	"os"
	"strconv"
	"strings"
	"testing"
)

func TestG730_ScriptUsesProductName(t *testing.T) {
	in := []byte(`rp: { id: s.rp_id, name: "SkeinWorks" },`)
	got := string(Script(in))
	want := `rp: { id: s.rp_id, name: ` + strconv.Quote(ProductName) + ` },`
	if got != want {
		t.Fatalf("Script() = %s, want %s", got, want)
	}
}

func TestG730_ScriptLeavesOtherTextAlone(t *testing.T) {
	in := []byte(`var title = "SkeinWorks"; var n = 1;`)
	if got := string(Script(in)); got != string(in) {
		t.Fatalf("Script() changed text that is not a relying-party name: %s", got)
	}
	if ProductName == "" || strings.ContainsAny(ProductName, "\"<>") {
		t.Fatalf("ProductName %q is empty or carries characters that would break HTML or scripts", ProductName)
	}
}

func TestG730_EmbeddedScriptsSpellTheLiteral(t *testing.T) {
	for _, f := range []string{"../node/signing/page_recover.js", "../node/signing/page_recover_sheet.js", "../node/signing/page_peer_recover.js"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), rpNameLiteral) {
			t.Fatalf("%s no longer spells the relying-party name as %s, so a rename would miss it", f, rpNameLiteral)
		}
	}
}
