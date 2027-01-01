// G7-33: coverage tests for internal/node/convlog. These tests only exercise exported behaviour that is already
// documented; no production file is touched. All data is synthetic (node-a, node-b, conv-a, adult-1).
package convlog_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/convlog"
)

// g733Key returns a fresh synthetic Ed25519 private key. It is never written to a file, a log or an error string.
func g733Key(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate a test key: %v", err)
	}
	return priv
}

func g733NodeSigner(node string) convlog.Signer {
	return convlog.Signer{Kind: convlog.SignerNode, ID: node}
}

// g733Entry builds a fully populated synthetic entry. Fields are assigned one at a time so the literal stays simple.
func g733Entry(kind, conversation string) convlog.Entry {
	e := convlog.Entry{}
	e.V = convlog.Version
	e.Kind = kind
	e.Conversation = conversation
	e.Epoch = "epoch-1"
	e.Signer = g733NodeSigner("node-a")
	e.SignerSeq = 1
	e.Parents = []string{"parent-a"}
	e.AuthorityHead = "auth-head-a"
	e.Body = json.RawMessage(`{"sealed":"example-a"}`)
	return e
}

func g733Hash(t *testing.T, e convlog.Entry) string {
	t.Helper()
	h, err := convlog.Hash(e)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	return h
}

// g733TurnBody builds a synthetic turn request body by filling every exported field of convlog.TurnRequestBody with a
// non-zero example value, using the JSON name the package itself declares. Conversation and epoch fields are filled
// with the values the test entry uses, so the body stays consistent with the entry that carries it.
func g733TurnBody(t *testing.T, conversation string) convlog.TurnRequestBody {
	t.Helper()
	typ := reflect.TypeOf(convlog.TurnRequestBody{})
	fields := map[string]any{}
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		if f.PkgPath != "" {
			continue
		}
		name := strings.Split(f.Tag.Get("json"), ",")[0]
		if name == "" || name == "-" {
			name = strings.ToLower(f.Name)
		}
		switch f.Type.Kind() {
		case reflect.String:
			switch {
			case strings.Contains(name, "conversation"):
				fields[name] = conversation
			case strings.Contains(name, "epoch"):
				fields[name] = "epoch-1"
			default:
				fields[name] = "example-a"
			}
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
			reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
			fields[name] = 1
		case reflect.Float32, reflect.Float64:
			fields[name] = 1
		case reflect.Bool:
			fields[name] = true
		default:
			// Slices, maps, pointers and nested structs keep their zero value.
		}
	}
	raw, err := json.Marshal(fields)
	if err != nil {
		t.Fatalf("marshal a synthetic turn request body: %v", err)
	}
	var body convlog.TurnRequestBody
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatalf("unmarshal a synthetic turn request body: %v", err)
	}
	return body
}

func TestG3Convlog_VersionAndAlgorithmConstants(t *testing.T) {
	if convlog.Version != 1 {
		t.Errorf("Version = %d, want 1", convlog.Version)
	}
	if convlog.AlgEd25519 != "ed25519" {
		t.Errorf("AlgEd25519 = %q, want %q", convlog.AlgEd25519, "ed25519")
	}
}

func TestG3Convlog_HashIsStableAndHexEncoded(t *testing.T) {
	a := g733Entry(convlog.KindContent, "conv-a")
	b := g733Entry(convlog.KindContent, "conv-a")
	ha := g733Hash(t, a)
	hb := g733Hash(t, b)
	if ha != hb {
		t.Errorf("the same entry hashed twice: %q then %q", ha, hb)
	}
	if len(ha) != 64 {
		t.Errorf("hash length = %d characters, want 64 (32 bytes hex)", len(ha))
	}
	if ha != strings.ToLower(ha) {
		t.Errorf("hash %q is not lower case hex", ha)
	}
}

func TestG3Convlog_HashTreatsNilParentsLikeEmpty(t *testing.T) {
	nilParents := g733Entry(convlog.KindContent, "conv-a")
	nilParents.Parents = nil
	emptyParents := g733Entry(convlog.KindContent, "conv-a")
	emptyParents.Parents = []string{}
	if g733Hash(t, nilParents) != g733Hash(t, emptyParents) {
		t.Error("a nil parents list and an empty one hash differently")
	}
}

func TestG3Convlog_HashSeparatesEveryField(t *testing.T) {
	base := g733Entry(convlog.KindContent, "conv-a")
	baseHash := g733Hash(t, base)

	cases := []struct {
		name string
		mut  func(e *convlog.Entry)
	}{
		{"kind", func(e *convlog.Entry) { e.Kind = convlog.KindRewrap }},
		{"conversation", func(e *convlog.Entry) { e.Conversation = "conv-b" }},
		{"epoch", func(e *convlog.Entry) { e.Epoch = "epoch-2" }},
		{"signer kind", func(e *convlog.Entry) { e.Signer.Kind = convlog.SignerSession }},
		{"signer id", func(e *convlog.Entry) { e.Signer.ID = "node-b" }},
		{"signer seq", func(e *convlog.Entry) { e.SignerSeq = 2 }},
		{"prev signer hash", func(e *convlog.Entry) { e.PrevSignerHash = "prev-a" }},
		{"authority head", func(e *convlog.Entry) { e.AuthorityHead = "auth-head-b" }},
		{"body", func(e *convlog.Entry) { e.Body = json.RawMessage(`{"sealed":"example-b"}`) }},
		{"version", func(e *convlog.Entry) { e.V = 2 }},
	}
	for _, c := range cases {
		e := base
		c.mut(&e)
		if got := g733Hash(t, e); got == baseHash {
			t.Errorf("changing %s did not change the hash", c.name)
		}
	}
}

func TestG3Convlog_MessageIDIsTheEntryHash(t *testing.T) {
	e := g733Entry(convlog.KindContent, "conv-a")
	id, err := convlog.MessageID(e)
	if err != nil {
		t.Fatalf("MessageID: %v", err)
	}
	if id != g733Hash(t, e) {
		t.Errorf("MessageID = %q, want the entry hash %q", id, g733Hash(t, e))
	}
}

func TestG3Convlog_SignEd25519NilEntry(t *testing.T) {
	var e *convlog.Entry
	err := convlog.SignEd25519(e, g733NodeSigner("node-a"), g733Key(t))
	if err == nil {
		t.Fatal("signing a nil entry succeeded, want an error")
	}
	if got, want := err.Error(), "convlog: nil entry"; got != want {
		t.Errorf("error = %q, want %q", got, want)
	}
}

func TestG3Convlog_SignEd25519RejectsAShortPrivateKey(t *testing.T) {
	e := g733Entry(convlog.KindContent, "conv-a")
	err := convlog.SignEd25519(&e, g733NodeSigner("node-a"), ed25519.PrivateKey(make([]byte, 32)))
	if err == nil {
		t.Fatal("signing with a short private key succeeded, want an error")
	}
	if got, want := err.Error(), "convlog: bad ed25519 private key"; got != want {
		t.Errorf("error = %q, want %q", got, want)
	}
	if len(e.Signatures) != 0 {
		t.Errorf("a refused sign left %d signatures on the entry, want 0", len(e.Signatures))
	}
}

func TestG3Convlog_SignEd25519RecordsTheSignerAndVerifies(t *testing.T) {
	e := g733Entry(convlog.KindContent, "conv-a")
	priv := g733Key(t)
	signer := g733NodeSigner("node-a")
	if err := convlog.SignEd25519(&e, signer, priv); err != nil {
		t.Fatalf("SignEd25519: %v", err)
	}
	if len(e.Signatures) != 1 {
		t.Fatalf("signatures = %d, want 1", len(e.Signatures))
	}
	sig := e.Signatures[0]
	if sig.Signer != signer {
		t.Errorf("signature signer = %+v, want %+v", sig.Signer, signer)
	}
	if sig.Alg != convlog.AlgEd25519 {
		t.Errorf("signature alg = %q, want %q", sig.Alg, convlog.AlgEd25519)
	}
	if len(sig.Sig) != ed25519.SignatureSize {
		t.Errorf("signature length = %d, want %d", len(sig.Sig), ed25519.SignatureSize)
	}
	pub := priv.Public().(ed25519.PublicKey)
	if err := convlog.VerifyEd25519(e, sig, pub); err != nil {
		t.Errorf("VerifyEd25519 on a fresh signature: %v", err)
	}
}

func TestG3Convlog_SignaturesAreNotCoveredByTheHash(t *testing.T) {
	e := g733Entry(convlog.KindContent, "conv-a")
	before := g733Hash(t, e)
	if err := convlog.SignEd25519(&e, g733NodeSigner("node-a"), g733Key(t)); err != nil {
		t.Fatalf("SignEd25519: %v", err)
	}
	if after := g733Hash(t, e); after != before {
		t.Errorf("hash changed after signing: %q then %q", before, after)
	}
}

func TestG3Convlog_VerifyEd25519RejectsAForeignAlgorithm(t *testing.T) {
	e := g733Entry(convlog.KindContent, "conv-a")
	priv := g733Key(t)
	if err := convlog.SignEd25519(&e, g733NodeSigner("node-a"), priv); err != nil {
		t.Fatalf("SignEd25519: %v", err)
	}
	sig := e.Signatures[0]
	sig.Alg = "rsa-pss"
	err := convlog.VerifyEd25519(e, sig, priv.Public().(ed25519.PublicKey))
	if !errors.Is(err, convlog.ErrBadSignature) {
		t.Errorf("error = %v, want ErrBadSignature", err)
	}
}

func TestG3Convlog_VerifyEd25519RejectsAShortPublicKey(t *testing.T) {
	e := g733Entry(convlog.KindContent, "conv-a")
	priv := g733Key(t)
	if err := convlog.SignEd25519(&e, g733NodeSigner("node-a"), priv); err != nil {
		t.Fatalf("SignEd25519: %v", err)
	}
	err := convlog.VerifyEd25519(e, e.Signatures[0], ed25519.PublicKey(make([]byte, 16)))
	if !errors.Is(err, convlog.ErrBadSignature) {
		t.Errorf("error = %v, want ErrBadSignature", err)
	}
}

func TestG3Convlog_VerifyEd25519RejectsATruncatedSignature(t *testing.T) {
	e := g733Entry(convlog.KindContent, "conv-a")
	priv := g733Key(t)
	if err := convlog.SignEd25519(&e, g733NodeSigner("node-a"), priv); err != nil {
		t.Fatalf("SignEd25519: %v", err)
	}
	sig := e.Signatures[0]
	sig.Sig = sig.Sig[:32]
	err := convlog.VerifyEd25519(e, sig, priv.Public().(ed25519.PublicKey))
	if !errors.Is(err, convlog.ErrBadSignature) {
		t.Errorf("error = %v, want ErrBadSignature", err)
	}
}

func TestG3Convlog_VerifyEd25519RejectsATamperedBody(t *testing.T) {
	e := g733Entry(convlog.KindContent, "conv-a")
	priv := g733Key(t)
	if err := convlog.SignEd25519(&e, g733NodeSigner("node-a"), priv); err != nil {
		t.Fatalf("SignEd25519: %v", err)
	}
	e.Body = json.RawMessage(`{"sealed":"example-b"}`)
	err := convlog.VerifyEd25519(e, e.Signatures[0], priv.Public().(ed25519.PublicKey))
	if !errors.Is(err, convlog.ErrBadSignature) {
		t.Errorf("error = %v, want ErrBadSignature", err)
	}
}

func TestG3Convlog_VerifyEd25519RejectsAnotherKey(t *testing.T) {
	e := g733Entry(convlog.KindContent, "conv-a")
	if err := convlog.SignEd25519(&e, g733NodeSigner("node-a"), g733Key(t)); err != nil {
		t.Fatalf("SignEd25519: %v", err)
	}
	other := g733Key(t).Public().(ed25519.PublicKey)
	err := convlog.VerifyEd25519(e, e.Signatures[0], other)
	if !errors.Is(err, convlog.ErrBadSignature) {
		t.Errorf("error = %v, want ErrBadSignature", err)
	}
}

func TestG3Convlog_CutVectorCloneIsIndependent(t *testing.T) {
	v := convlog.CutVector{"node-a": 3, "node-b": 5}
	c := v.Clone()
	if len(c) != len(v) {
		t.Fatalf("clone length = %d, want %d", len(c), len(v))
	}
	for node, seq := range v {
		if c[node] != seq {
			t.Errorf("clone[%q] = %d, want %d", node, c[node], seq)
		}
	}
	c["node-a"] = 9
	delete(c, "node-b")
	if v["node-a"] != 3 {
		t.Errorf("writing to the clone changed the original: node-a = %d, want 3", v["node-a"])
	}
	if v["node-b"] != 5 {
		t.Errorf("deleting from the clone changed the original: node-b = %d, want 5", v["node-b"])
	}
}

func TestG3Convlog_CutVectorCloneOfNothing(t *testing.T) {
	var empty convlog.CutVector
	got := empty.Clone()
	if got != nil && len(got) != 0 {
		t.Errorf("clone of an empty cut vector holds %d entries, want 0", len(got))
	}
}

func TestG3Convlog_CutRegistryStartsEmpty(t *testing.T) {
	r := convlog.NewCutRegistry()
	if nodes := r.Nodes(); len(nodes) != 0 {
		t.Errorf("Nodes() = %v, want none", nodes)
	}
	if rots := r.Rotations("rev-a", "conv-a"); len(rots) != 0 {
		t.Errorf("Rotations() = %d, want 0", len(rots))
	}
	if union := r.Union("rev-a", "conv-a"); len(union) != 0 {
		t.Errorf("Union() = %d, want 0", len(union))
	}
	if _, ok := r.ActiveRotation("rev-a", "conv-a"); ok {
		t.Error("ActiveRotation() reported a rotation on an empty registry")
	}
	first, err := r.StateHash()
	if err != nil {
		t.Fatalf("StateHash: %v", err)
	}
	second, err := r.StateHash()
	if err != nil {
		t.Fatalf("StateHash: %v", err)
	}
	if first != second {
		t.Errorf("StateHash is not stable: %q then %q", first, second)
	}
}

func TestG3Convlog_CutRegistryRegistersANode(t *testing.T) {
	r := convlog.NewCutRegistry()
	cs := r.Set("node-a")
	if cs == nil {
		t.Fatal("Set returned no cut set")
	}
	if cs.Node() != "node-a" {
		t.Errorf("Node() = %q, want %q", cs.Node(), "node-a")
	}
	found := false
	for _, node := range r.Nodes() {
		if node == "node-a" {
			found = true
		}
	}
	if !found {
		t.Errorf("Nodes() = %v, want it to contain node-a", r.Nodes())
	}
	if _, err := r.StateHash(); err != nil {
		t.Errorf("StateHash after Set: %v", err)
	}
}

func TestG3Convlog_CutSetStartsEmpty(t *testing.T) {
	cs := convlog.NewCutSet("node-a")
	if cs.Node() != "node-a" {
		t.Errorf("Node() = %q, want %q", cs.Node(), "node-a")
	}
	if rots := cs.Rotations("conv-a"); len(rots) != 0 {
		t.Errorf("Rotations() = %d, want 0", len(rots))
	}
	if _, ok := cs.RotationFor("rev-a", "conv-a"); ok {
		t.Error("RotationFor() found a rotation on a fresh cut set")
	}
	if cs.Applied("rev-a", "conv-a") {
		t.Error("Applied() is true on a fresh cut set")
	}
	if _, ok := cs.Refused("session-a"); ok {
		t.Error("Refused() is true on a fresh cut set")
	}
	if _, ok := cs.CitesVoidHead("head-a"); ok {
		t.Error("CitesVoidHead() is true on a fresh cut set")
	}
}

func TestG3Convlog_CutSetRefuseIsRecorded(t *testing.T) {
	cs := convlog.NewCutSet("node-a")
	cs.Refuse("session-a")
	reason, ok := cs.Refused("session-a")
	if !ok {
		t.Fatal("Refused() is false after Refuse()")
	}
	// The refusal is recorded without a reason string; every call returns the same answer.
	again, okAgain := cs.Refused("session-a")
	if !okAgain || again != reason {
		t.Errorf("Refused() is not stable: (%q, %v) then (%q, %v)", reason, ok, again, okAgain)
	}
	if _, ok := cs.Refused("session-b"); ok {
		t.Error("Refused() is true for a session that was never refused")
	}
}

func TestG3Convlog_CutSetSignOutAndExpiryChangeNothing(t *testing.T) {
	cs := convlog.NewCutSet("node-a")
	cs.SetEntitled([]string{"conv-a"})
	cs.OnSignOut("session-a")
	cs.OnExpiry("epoch-1")
	if _, ok := cs.Refused("session-a"); ok {
		t.Error("a sign-out or an expiry marked the session refused")
	}
	if cs.Node() != "node-a" {
		t.Errorf("Node() = %q, want %q", cs.Node(), "node-a")
	}
	if rots := cs.Rotations("conv-a"); len(rots) != 0 {
		t.Errorf("Rotations() = %d, want 0", len(rots))
	}
}

func TestG3Convlog_ProjectionStartsEmpty(t *testing.T) {
	p := convlog.NewProjection()
	if entries := p.Entries(); len(entries) != 0 {
		t.Errorf("Entries() = %d, want 0", len(entries))
	}
	if dropped := p.Dropped(); len(dropped) != 0 {
		t.Errorf("Dropped() = %d, want 0", len(dropped))
	}
	if quarantines := p.Quarantines(); len(quarantines) != 0 {
		t.Errorf("Quarantines() = %d, want 0", len(quarantines))
	}
	if faults := p.FalseFaults(); len(faults) != 0 {
		t.Errorf("FalseFaults() = %d, want 0", len(faults))
	}
	if _, ok := p.Entry("head-a"); ok {
		t.Error("Entry() found an entry in an empty projection")
	}
	if _, ok := p.Quarantined("epoch-key-a"); ok {
		t.Error("Quarantined() is true in an empty projection")
	}
	first, err := p.StateHash()
	if err != nil {
		t.Fatalf("StateHash: %v", err)
	}
	second, err := p.StateHash()
	if err != nil {
		t.Fatalf("StateHash: %v", err)
	}
	if first != second {
		t.Errorf("StateHash is not stable: %q then %q", first, second)
	}
}

func TestG3Convlog_RewrapStoreStartsEmpty(t *testing.T) {
	s := convlog.NewRewrapStore()
	if entries := s.Entries("conv-a"); len(entries) != 0 {
		t.Errorf("Entries() = %d, want 0", len(entries))
	}
	if s.CanRead("conv-a", "adult-1", 0) {
		t.Error("CanRead() is true for a conversation the store has never seen")
	}
	first, err := s.StateHash()
	if err != nil {
		t.Fatalf("StateHash: %v", err)
	}
	second, err := s.StateHash()
	if err != nil {
		t.Fatalf("StateHash: %v", err)
	}
	if first != second {
		t.Errorf("StateHash is not stable: %q then %q", first, second)
	}
}

func TestG3Convlog_BookKeepsItsConversation(t *testing.T) {
	b := convlog.NewBook("conv-a")
	if b.Conversation() != "conv-a" {
		t.Errorf("Conversation() = %q, want %q", b.Conversation(), "conv-a")
	}
}

func TestG3Convlog_TriggersOfNoEventsIsEmpty(t *testing.T) {
	if triggers := convlog.Triggers(nil); len(triggers) != 0 {
		t.Errorf("Triggers(nil) = %d, want 0", len(triggers))
	}
}

func TestG3Convlog_TurnRequestIDIsStableAndScoped(t *testing.T) {
	first, err := convlog.TurnRequestID("conv-a", "idem-a")
	if err != nil {
		t.Fatalf("TurnRequestID: %v", err)
	}
	again, err := convlog.TurnRequestID("conv-a", "idem-a")
	if err != nil {
		t.Fatalf("TurnRequestID: %v", err)
	}
	if first != again {
		t.Errorf("TurnRequestID is not stable: %q then %q", first, again)
	}
	if first == "" {
		t.Error("TurnRequestID returned an empty id")
	}
	otherConv, err := convlog.TurnRequestID("conv-b", "idem-a")
	if err != nil {
		t.Fatalf("TurnRequestID: %v", err)
	}
	otherKey, err := convlog.TurnRequestID("conv-a", "idem-b")
	if err != nil {
		t.Fatalf("TurnRequestID: %v", err)
	}
	if otherConv == first || otherKey == first {
		t.Error("the turn request id does not separate conversations and idempotency keys")
	}
}

func TestG3Convlog_TurnEntryBodyReturnsTheBody(t *testing.T) {
	body := g733TurnBody(t, "conv-a")
	e, err := convlog.TurnRequestEntry("conv-a", "epoch-1", g733NodeSigner("node-a"), 1,
		[]string{"parent-a"}, "auth-head-a", body)
	if err != nil {
		t.Fatalf("TurnRequestEntry: %v", err)
	}
	raw, err := convlog.TurnEntryBody(e)
	if err != nil {
		t.Fatalf("TurnEntryBody: %v", err)
	}
	back, err := convlog.DecodeTurnRequest(raw)
	if err != nil {
		t.Fatalf("DecodeTurnRequest: %v", err)
	}
	if !reflect.DeepEqual(back, body) {
		t.Errorf("TurnEntryBody returned %+v, want %+v", back, body)
	}
}

func TestG3Convlog_TurnEntryBodyRefusesAnEmptyIdempotencyKey(t *testing.T) {
	e := g733Entry(convlog.KindTurnRequest, "conv-a")
	e.Body = json.RawMessage(`{}`)
	_, err := convlog.TurnEntryBody(e)
	if err == nil {
		t.Fatal("TurnEntryBody accepted a body with no idempotency key, want an error")
	}
	if got, want := err.Error(), "convlog: turn request idempotency key is empty"; got != want {
		t.Errorf("error = %q, want %q", got, want)
	}
}

func TestG3Convlog_TurnEntryBodyRefusesAnUnknownField(t *testing.T) {
	e := g733Entry(convlog.KindTurnRequest, "conv-a")
	e.Body = json.RawMessage(`{"sealed":"example-a"}`)
	_, err := convlog.TurnEntryBody(e)
	if err == nil {
		t.Fatal("TurnEntryBody accepted a body with an unknown field, want an error")
	}
	if !strings.Contains(err.Error(), "convlog: malformed turn request body") {
		t.Errorf("error = %q, want it to mention convlog: malformed turn request body", err.Error())
	}
}
