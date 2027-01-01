// G5-23 tests for the open-proposal table and the two routes the approval card
// page reads.
//
// Every refusal rule has its own negative test: no proof of possession, a proof
// taken for another route or under another method, a body that is not valid, a
// GET, an empty proposal id and a second deny. The list shape is a golden JSON
// test, so the page's contract cannot drift without a failure here.
//
// No test sleeps and no test reads the wall clock (CONTRACT R5); the no-timer
// test reads the node file's syntax tree rather than its text, so this file adds
// no clock or timer token of its own. Synthetic ids only (CONTRACT 6, 11).
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/toolpolicy"
)

// fakeToolPoP stands in for the node's session registry. It records the method
// and the target it was asked about so a test can show the proof is bound to
// them, and it refuses when it is told to.
type fakeToolPoP struct {
	ok         bool
	gotMethod  string
	gotTarget  string
	gotSession string
}

func (f *fakeToolPoP) VerifyPoP(sessionID, nonce, method, target string, sig []byte) error {
	f.gotSession = sessionID
	f.gotMethod = method
	f.gotTarget = target
	if !f.ok {
		return errors.New("fake: proof of possession refused")
	}
	return nil
}

// cardOutcome is the outcome a card answer carries: a fixed class and fixed
// reason codes, nothing else.
func cardOutcome() toolpolicy.Outcome {
	return toolpolicy.Outcome{Verdict: toolpolicy.VerdictCard, Class: "high", Reasons: []string{"high_risk"}}
}

// cardRequest is one proposed call as the check route would hand it over.
func cardRequest() toolpolicy.Request {
	return toolpolicy.Request{
		Raw:   []string{"--file", "notes.txt"},
		Tool:  "write",
		Agent: "agent-1",
		Root:  "ws",
		Fresh: true,
	}
}

// postToolProposal sends one request to the handler.
func postToolProposal(t *testing.T, h http.Handler, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, path, bytes.NewBufferString(body))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// proofBody builds a body whose proof names the path it is sent to and the
// proposals method.
func proofBody(path, session, proposalID string) string {
	var buf bytes.Buffer
	_ = json.NewEncoder(&buf).Encode(toolProposalRequest{
		Session:    session,
		Nonce:      "nonce-1",
		Method:     toolProposalsPoPMethod,
		Target:     path,
		Sig:        "sig-1",
		ProposalID: proposalID,
	})
	return buf.String()
}

// checkBody is one proposed call as the check route takes it: the proof is bound
// to the method and the target it was taken for.
func checkBody() string {
	return `{"session":"session-1","nonce":"nonce-1","method":"POST","target":"/v1/tool/check","sig":"sig-1","tool":"write","argv":["--file","notes.txt"],"agent":"agent-1","root":"ws"}`
}

// TestG5ToolProposalCardCarriesID: the check answer for a card carries the
// proposal id, and the node's table holds the record that id names.
func TestG5ToolProposalCardCarriesID(t *testing.T) {
	tbl := NewProposalTable(4)
	cfg := toolCheckConfig{
		PoP:   &fakeToolPoP{ok: true},
		Fresh: func(string) bool { return true },
		Sets:  func() toolpolicy.ToolSet { return toolpolicy.ToolSet{} },
		Decide: func(toolpolicy.Request, toolpolicy.ToolSet, []toolpolicy.Grant) toolpolicy.Outcome {
			return cardOutcome()
		},
		Store: func(sessionID string, out toolpolicy.Outcome, req toolpolicy.Request) string {
			return tbl.Add(sessionID, "", req, out, "", nil)
		},
	}
	h := NewToolCheckHandler(cfg)
	w := postToolProposal(t, h, "/v1/tool/check", checkBody())
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	var ans toolCheckAnswer
	if err := json.Unmarshal(w.Body.Bytes(), &ans); err != nil {
		t.Fatalf("answer is not valid: %v", err)
	}
	if ans.Verdict != toolpolicy.VerdictCard {
		t.Fatalf("verdict = %q, want card", ans.Verdict)
	}
	if ans.ProposalID == "" {
		t.Fatal("a card answer carries no proposal id")
	}
	if tbl.Len() != 1 {
		t.Fatalf("open proposals = %d, want 1", tbl.Len())
	}
	got, ok := tbl.Lookup(ans.ProposalID)
	if !ok {
		t.Fatal("the table holds no record for the id the answer carried")
	}
	if got.Tool != "write" || got.Agent != "agent-1" {
		t.Fatalf("the stored record is not the call that was asked about")
	}
}

// TestG5ToolProposalNoIDOnAllow: an allow and a refuse carry no proposal id and
// store nothing: only a card is a question for the human.
func TestG5ToolProposalNoIDOnAllow(t *testing.T) {
	tbl := NewProposalTable(4)
	stored := 0
	cfg := toolCheckConfig{
		PoP:   &fakeToolPoP{ok: true},
		Fresh: func(string) bool { return true },
		Sets:  func() toolpolicy.ToolSet { return toolpolicy.ToolSet{} },
		Decide: func(toolpolicy.Request, toolpolicy.ToolSet, []toolpolicy.Grant) toolpolicy.Outcome {
			return toolpolicy.Outcome{Verdict: toolpolicy.VerdictAllow, Class: "low", Reasons: []string{"low_risk"}}
		},
		Store: func(sessionID string, out toolpolicy.Outcome, req toolpolicy.Request) string {
			stored++
			return tbl.Add(sessionID, "", req, out, "", nil)
		},
	}
	w := postToolProposal(t, NewToolCheckHandler(cfg), "/v1/tool/check", checkBody())
	var ans toolCheckAnswer
	if err := json.Unmarshal(w.Body.Bytes(), &ans); err != nil {
		t.Fatalf("answer is not valid: %v", err)
	}
	if ans.ProposalID != "" {
		t.Fatal("an allow answer carries a proposal id")
	}
	if stored != 0 || tbl.Len() != 0 {
		t.Fatal("an allow stored a proposal")
	}
}

// TestG5ToolProposalListShape: the list answer is exactly the shape the page
// reads, down to the empty lists that are never null.
func TestG5ToolProposalListShape(t *testing.T) {
	tbl := NewProposalTable(4)
	req := cardRequest()
	id := tbl.Add("session-1", "", req, cardOutcome(), "", nil)
	if id == "" {
		t.Fatal("the table stored no proposal")
	}
	h := NewToolProposalHandler(toolProposalConfig{PoP: &fakeToolPoP{ok: true}, Table: tbl})
	w := postToolProposal(t, h, toolProposalsPath, proofBody(toolProposalsPath, "session-1", ""))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	want := `{"proposals":[{"proposal_id":"` + id + `","agent":"agent-1","tool":"write",` +
		`"argv":["--file","notes.txt"],"class":"high","reasons":["high_risk"],` +
		`"diff":[],"marks":[0,1],"options":["once","deny"]}]}` + "\n"
	if got := w.Body.String(); got != want {
		t.Fatalf("list answer is not the page's shape:\n got %s\nwant %s", got, want)
	}
}

// TestG5ToolProposalDenyDrops: deny drops the proposal and a second deny is a
// 404. Denying needs no passkey, so the answer carries no signature.
func TestG5ToolProposalDenyDrops(t *testing.T) {
	tbl := NewProposalTable(4)
	id := tbl.Add("session-1", "", cardRequest(), cardOutcome(), "", nil)
	h := NewToolProposalHandler(toolProposalConfig{PoP: &fakeToolPoP{ok: true}, Table: tbl})
	w := postToolProposal(t, h, toolProposalsDenyPath, proofBody(toolProposalsDenyPath, "session-1", id))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	var ans toolProposalDenyAnswer
	if err := json.Unmarshal(w.Body.Bytes(), &ans); err != nil {
		t.Fatalf("deny answer is not valid: %v", err)
	}
	if !ans.Dropped {
		t.Fatal("the deny answer does not say the proposal was dropped")
	}
	if _, ok := tbl.Lookup(id); ok {
		t.Fatal("the proposal is still open after a deny")
	}
	again := postToolProposal(t, h, toolProposalsDenyPath, proofBody(toolProposalsDenyPath, "session-1", id))
	if again.Code != http.StatusNotFound {
		t.Fatalf("second deny status = %d, want 404", again.Code)
	}
}

func TestToolProposalDenyFollowsListOwnership(t *testing.T) {
	tbl := NewProposalTable(4)
	id := tbl.Add("session-1", "", cardRequest(), cardOutcome(), "", nil)
	h := NewToolProposalHandler(toolProposalConfig{PoP: &fakeToolPoP{ok: true}, Table: tbl})
	w := postToolProposal(t, h, toolProposalsDenyPath, proofBody(toolProposalsDenyPath, "session-2", id))
	if w.Code != http.StatusNotFound {
		t.Fatalf("other session deny status = %d, want 404", w.Code)
	}
	if _, ok := tbl.Lookup(id); !ok {
		t.Fatal("a session that cannot see the proposal denied it")
	}
	solo := NewToolProposalHandler(toolProposalConfig{PoP: &fakeToolPoP{ok: true}, Table: tbl, Solo: func(string) bool { return true }})
	w = postToolProposal(t, solo, toolProposalsDenyPath, proofBody(toolProposalsDenyPath, "session-owner", id))
	if w.Code != http.StatusOK {
		t.Fatalf("solo owner deny status = %d, want 200", w.Code)
	}
	if _, ok := tbl.Lookup(id); ok {
		t.Fatal("the solo owner deny left the proposal open")
	}
}

// TestG5ToolProposalAgentsDistinct: two agents' proposals stay distinct, and a
// caller that is not the solo owner sees only its own session's.
func TestG5ToolProposalAgentsDistinct(t *testing.T) {
	tbl := NewProposalTable(4)
	one := cardRequest()
	other := cardRequest()
	other.Agent = "agent-2"
	idOne := tbl.Add("session-1", "", one, cardOutcome(), "", nil)
	idTwo := tbl.Add("session-2", "", other, cardOutcome(), "", nil)
	if idOne == "" || idTwo == "" || idOne == idTwo {
		t.Fatal("two agents' proposals did not get distinct ids")
	}
	h := NewToolProposalHandler(toolProposalConfig{PoP: &fakeToolPoP{ok: true}, Table: tbl})
	w := postToolProposal(t, h, toolProposalsPath, proofBody(toolProposalsPath, "session-2", ""))
	var ans toolProposalListAnswer
	if err := json.Unmarshal(w.Body.Bytes(), &ans); err != nil {
		t.Fatalf("list answer is not valid: %v", err)
	}
	if len(ans.Proposals) != 1 {
		t.Fatalf("listed %d proposals, want 1", len(ans.Proposals))
	}
	if ans.Proposals[0].ProposalID != idTwo || ans.Proposals[0].Agent != "agent-2" {
		t.Fatal("a caller was shown another agent's proposal")
	}
	// The solo owner sees both.
	solo := NewToolProposalHandler(toolProposalConfig{
		PoP:   &fakeToolPoP{ok: true},
		Table: tbl,
		Solo:  func(string) bool { return true },
	})
	sw := postToolProposal(t, solo, toolProposalsPath, proofBody(toolProposalsPath, "session-1", ""))
	var all toolProposalListAnswer
	if err := json.Unmarshal(sw.Body.Bytes(), &all); err != nil {
		t.Fatalf("list answer is not valid: %v", err)
	}
	if len(all.Proposals) != 2 {
		t.Fatalf("the solo owner was listed %d proposals, want 2", len(all.Proposals))
	}
}

// TestG5ToolProposalListNoProof: a list without a proof of possession is a 401,
// a proof taken for another route is a 401, a proof taken under the HTTP verb
// instead of the proposals method is a 401 and a refused proof is a 401.
func TestG5ToolProposalListNoProof(t *testing.T) {
	tbl := NewProposalTable(4)
	tbl.Add("session-1", "", cardRequest(), cardOutcome(), "", nil)
	h := NewToolProposalHandler(toolProposalConfig{PoP: &fakeToolPoP{ok: true}, Table: tbl})
	none := postToolProposal(t, h, toolProposalsPath, `{"session":"","nonce":"","method":"proposals","target":"/v1/tool/proposals","sig":""}`)
	if none.Code != http.StatusUnauthorized {
		t.Fatalf("list without proof status = %d, want 401", none.Code)
	}
	other := postToolProposal(t, h, toolProposalsPath, `{"session":"session-1","nonce":"nonce-1","method":"check","target":"/v1/tool/check","sig":"sig-1"}`)
	if other.Code != http.StatusUnauthorized {
		t.Fatalf("list with another route's proof status = %d, want 401", other.Code)
	}
	verb := postToolProposal(t, h, toolProposalsPath, `{"session":"session-1","nonce":"nonce-1","method":"POST","target":"/v1/tool/proposals","sig":"sig-1"}`)
	if verb.Code != http.StatusUnauthorized {
		t.Fatalf("list with the HTTP verb as the method status = %d, want 401", verb.Code)
	}
	refused := NewToolProposalHandler(toolProposalConfig{PoP: &fakeToolPoP{ok: false}, Table: tbl})
	rw := postToolProposal(t, refused, toolProposalsPath, proofBody(toolProposalsPath, "session-1", ""))
	if rw.Code != http.StatusUnauthorized {
		t.Fatalf("list with a refused proof status = %d, want 401", rw.Code)
	}
}

// TestG5ToolProposalDenyNoProof: deny needs no passkey but it is not open to
// anyone: without a session proof of possession it is a 401 and drops nothing.
func TestG5ToolProposalDenyNoProof(t *testing.T) {
	tbl := NewProposalTable(4)
	id := tbl.Add("session-1", "", cardRequest(), cardOutcome(), "", nil)
	h := NewToolProposalHandler(toolProposalConfig{PoP: &fakeToolPoP{ok: true}, Table: tbl})
	w := postToolProposal(t, h, toolProposalsDenyPath, `{"session":"","nonce":"","method":"proposals","target":"/v1/tool/proposals/deny","sig":"","proposal_id":"`+id+`"}`)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("deny without proof status = %d, want 401", w.Code)
	}
	if _, ok := tbl.Lookup(id); !ok {
		t.Fatal("a refused deny dropped the proposal")
	}
}

// TestG5ToolProposalMethodAndBody: a GET is refused, a body that is not valid is
// a 400 and a deny with no proposal id is a 400 that drops nothing.
func TestG5ToolProposalMethodAndBody(t *testing.T) {
	tbl := NewProposalTable(4)
	id := tbl.Add("session-1", "", cardRequest(), cardOutcome(), "", nil)
	h := NewToolProposalHandler(toolProposalConfig{PoP: &fakeToolPoP{ok: true}, Table: tbl})
	g := httptest.NewRequest(http.MethodGet, toolProposalsPath, nil)
	gw := httptest.NewRecorder()
	h.ServeHTTP(gw, g)
	if gw.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET status = %d, want 405", gw.Code)
	}
	bad := postToolProposal(t, h, toolProposalsPath, `not json`)
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("bad body status = %d, want 400", bad.Code)
	}
	empty := postToolProposal(t, h, toolProposalsDenyPath, proofBody(toolProposalsDenyPath, "session-1", ""))
	if empty.Code != http.StatusBadRequest {
		t.Fatalf("deny with no id status = %d, want 400", empty.Code)
	}
	if _, ok := tbl.Lookup(id); !ok {
		t.Fatal("a deny with no id dropped a proposal")
	}
}

// TestG5ToolProposalNoTable: with no table installed the routes refuse rather
// than answer an empty list that could be read as "nothing is waiting".
func TestG5ToolProposalNoTable(t *testing.T) {
	h := NewToolProposalHandler(toolProposalConfig{PoP: &fakeToolPoP{ok: true}})
	w := postToolProposal(t, h, toolProposalsPath, proofBody(toolProposalsPath, "session-1", ""))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("list with no table status = %d, want 503", w.Code)
	}
	d := postToolProposal(t, h, toolProposalsDenyPath, proofBody(toolProposalsDenyPath, "session-1", "id-1"))
	if d.Code != http.StatusServiceUnavailable {
		t.Fatalf("deny with no table status = %d, want 503", d.Code)
	}
}

// TestG5ToolProposalSingleUse: a record leaves the table when its session ends
// or its task ends, and the table is capped by count per session with no timer.
func TestG5ToolProposalSingleUse(t *testing.T) {
	tbl := NewProposalTable(2)
	for i := 0; i < 3; i++ {
		req := cardRequest()
		req.Raw = []string{"--file", "notes.txt", strings.Repeat("x", i)}
		if id := tbl.Add("session-1", "task-1", req, cardOutcome(), "", nil); id == "" {
			t.Fatal("the table stored no proposal")
		}
	}
	if tbl.OpenFor("session-1") != 2 {
		t.Fatalf("open for the session = %d, want the cap of 2", tbl.OpenFor("session-1"))
	}
	if n := tbl.DropTask("task-1"); n != 2 {
		t.Fatalf("dropped %d on task end, want 2", n)
	}
	if tbl.Len() != 0 {
		t.Fatalf("open after a task end = %d, want 0", tbl.Len())
	}
	tbl.Add("session-2", "", cardRequest(), cardOutcome(), "", nil)
	if n := tbl.DropSession("session-2"); n != 1 {
		t.Fatalf("dropped %d on session end, want 1", n)
	}
	if tbl.Len() != 0 {
		t.Fatalf("open after a session end = %d, want 0", tbl.Len())
	}
	if _, ok := tbl.Lookup("no-such-id"); ok {
		t.Fatal("a lookup found a proposal that is not open")
	}
}

// TestG5ToolProposalNoTimer: the file that runs in the node neither imports nor
// reaches through the clock or the cancellation packages, so nothing in it can
// expire a proposal by itself (CONTRACT R5). The check reads the syntax tree, so
// this test file adds no clock or timer token of its own.
func TestG5ToolProposalNoTimer(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "toolproposals.go", nil, 0)
	if err != nil {
		t.Fatalf("the node file could not be parsed: %v", err)
	}
	for _, imp := range f.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		if path == "time" || path == "context" {
			t.Fatalf("the node file imports the %s package", path)
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		id, ok := sel.X.(*ast.Ident)
		if !ok {
			return true
		}
		if id.Name == "time" || id.Name == "context" {
			t.Fatalf("the node file reaches through the %s package", id.Name)
		}
		return true
	})
}

// D130: the list answer carries the node's configured signing hostname.
func TestG527_ListCarriesSigningHost(t *testing.T) {
	h := NewToolProposalHandler(toolProposalConfig{PoP: &fakeToolPoP{ok: true}, Table: NewProposalTable(4), SigningHost: "sign.example"})
	w := postToolProposal(t, h, toolProposalsPath, `{"session":"s","nonce":"n","method":"proposals","target":"/v1/tool/proposals","sig":"x"}`)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"signing_host":"sign.example"`) {
		t.Fatalf("list answer = %d %s", w.Code, w.Body.String())
	}
}
