package auth

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/argon2"
)

// cheapParams keeps argon2id work small so the suite stays fast; production code uses Default.
var cheapParams = Params{Memory: 8, Time: 1, Threads: 1, KeyLen: 16}

// fakeClock is an injected clock: no test sleeps or reads the wall clock.
type fakeClock struct{ t time.Time }

func newFakeClock() *fakeClock {
	return &fakeClock{t: time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time          { return c.t }
func (c *fakeClock) Advance(d time.Duration) { c.t = c.t.Add(d) }

func TestG712Auth_HashAndVerify(t *testing.T) {
	enc, err := Hash("correct horse battery staple", cheapParams)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	if !strings.HasPrefix(enc, "$argon2id$") {
		t.Fatal("hash is not a PHC argon2id string")
	}
	ok, err := Verify("correct horse battery staple", enc)
	if !ok || err != nil {
		t.Fatalf("Verify(correct) = %v, %v; want true, nil", ok, err)
	}
	ok, err = Verify("wrong password", enc)
	if ok || err != nil {
		t.Fatalf("Verify(wrong) = %v, %v; want false, nil", ok, err)
	}
	other, err := Hash("correct horse battery staple", cheapParams)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	if other == enc {
		t.Fatal("two hashes of the same password are identical; salts must differ")
	}
	ok, err = Verify("correct horse battery staple", other)
	if !ok || err != nil {
		t.Fatalf("Verify against second hash = %v, %v; want true, nil", ok, err)
	}
}

func TestG712Auth_VerifyRejectsMalformed(t *testing.T) {
	badVersion := fmt.Sprintf("$argon2id$v=%d$m=8,t=1,p=1$c2FsdHNhbHQ$0000000000000000", argon2.Version+1)
	cases := []struct {
		name string
		in   string
	}{
		{"empty", ""},
		{"not a hash", "not-a-hash"},
		{"too few parts", "$argon2id$v=19$m=8,t=1,p=1$c2FsdHNhbHQ"},
		{"wrong algorithm", "$argon2i$v=19$m=8,t=1,p=1$c2FsdHNhbHQ$0000000000000000"},
		{"bad version", badVersion},
		{"zero memory", "$argon2id$v=19$m=0,t=1,p=1$c2FsdHNhbHQ$0000000000000000"},
		{"unparsable params", "$argon2id$v=19$m=8,t=1$c2FsdHNhbHQ$0000000000000000"},
		{"bad salt encoding", "$argon2id$v=19$m=8,t=1,p=1$!!!!$0000000000000000"},
		{"empty key", "$argon2id$v=19$m=8,t=1,p=1$c2FsdHNhbHQ$"},
	}
	const want = "unrecognised password hash"
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ok, err := Verify("whatever", c.in)
			if ok {
				t.Fatal("Verify accepted a malformed hash")
			}
			if err == nil || err.Error() != want {
				t.Fatalf("Verify error = %v; want %q", err, want)
			}
		})
	}
}

func TestG712Auth_Dummy(t *testing.T) {
	d := Dummy(cheapParams)
	if d == "" {
		t.Fatal("Dummy returned an empty string")
	}
	if d2 := Dummy(cheapParams); d2 != d {
		t.Fatal("Dummy is not stable across calls")
	}
	ok, err := Verify("some-guess", d)
	if ok || err != nil {
		t.Fatalf("Verify against Dummy = %v, %v; want false, nil", ok, err)
	}
}

func TestG712Auth_Token(t *testing.T) {
	tok := Token()
	if len(tok) != 43 {
		t.Fatalf("Token length = %d; want 43 (32 bytes, base64url, no padding)", len(tok))
	}
	if Token() == tok {
		t.Fatal("two Token calls returned the same value")
	}
}

func TestG712Auth_HashToken(t *testing.T) {
	const emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if got := HashToken(""); got != emptySHA256 {
		t.Fatalf("HashToken(\"\") = %q; want %q", got, emptySHA256)
	}
	if HashToken("tok") != HashToken("tok") {
		t.Fatal("HashToken is not deterministic")
	}
	if HashToken("tok-a") == HashToken("tok-b") {
		t.Fatal("different tokens hash to the same value")
	}
	if len(HashToken("tok")) != 64 {
		t.Fatal("HashToken is not 64 hex characters")
	}
}

func TestG712Auth_CheckUsername(t *testing.T) {
	for _, u := range []string{"abc", "owner-1", "a_b-c", strings.Repeat("a", 32)} {
		if err := CheckUsername(u); err != nil {
			t.Errorf("CheckUsername(%q) = %v; want nil", u, err)
		}
	}
	const want = "Username must be 3–32 characters: lowercase letters, digits, hyphens or underscores"
	for _, u := range []string{"", "ab", strings.Repeat("a", 33), "Owner-1", "-owner", "owner.1", "owner 1", "owner1!"} {
		err := CheckUsername(u)
		if err == nil || err.Error() != want {
			t.Errorf("CheckUsername(%q) = %v; want %q", u, err, want)
		}
	}
}

func TestG712Auth_CheckDisplayName(t *testing.T) {
	got, err := CheckDisplayName("  owner  ")
	if err != nil || got != "owner" {
		t.Fatalf("CheckDisplayName trims: %q, %v; want \"owner\", nil", got, err)
	}
	long := strings.Repeat("a", 40)
	got, err = CheckDisplayName(long)
	if err != nil || got != long {
		t.Fatalf("CheckDisplayName(40 runes) = %q, %v; want it unchanged and nil", got, err)
	}
	for _, d := range []string{"", "   ", strings.Repeat("a", 41)} {
		if _, err := CheckDisplayName(d); err == nil || err.Error() != "Display name must be 1–40 characters" {
			t.Errorf("CheckDisplayName(%q) = %v; want the length error", d, err)
		}
	}
	for _, d := range []string{"bad\x01name", "bad\x7fname"} {
		if _, err := CheckDisplayName(d); err == nil || err.Error() != "Display name contains control characters" {
			t.Errorf("CheckDisplayName(control) = %v; want the control-character error", err)
		}
	}
}

func TestG712Auth_CheckPassword(t *testing.T) {
	if err := CheckPassword("correct horse battery", "owner-1"); err != nil {
		t.Fatalf("CheckPassword(valid) = %v; want nil", err)
	}
	err := CheckPassword("short", "owner-1")
	if err == nil || err.Error() != "Password must be at least 12 characters" {
		t.Fatalf("CheckPassword(short) = %v; want the minimum-length error", err)
	}
	err = CheckPassword(strings.Repeat("é", 400), "owner-1")
	if err == nil || err.Error() != "Password is too long" {
		t.Fatalf("CheckPassword(400 runes) = %v; want the too-long error", err)
	}
	err = CheckPassword(strings.Repeat("é", 600), "owner-1")
	if err == nil || err.Error() != "Password is too long" {
		t.Fatalf("CheckPassword(>1024 bytes) = %v; want the too-long error", err)
	}
	err = CheckPassword("owner-1-owner-1", "owner-1-owner-1")
	if err == nil || err.Error() != "Password must not be the username" {
		t.Fatalf("CheckPassword(username) = %v; want the username error", err)
	}
	err = CheckPassword("OWNER-1-OWNER-1", "owner-1-owner-1")
	if err == nil || err.Error() != "Password must not be the username" {
		t.Fatalf("CheckPassword(username, folded) = %v; want the username error", err)
	}
}

func TestG712Auth_Limiter(t *testing.T) {
	clk := newFakeClock()
	l := NewLimiter(2, time.Minute, clk.Now)
	if ok, wait := l.Allow("node:node-a"); !ok || wait != 0 {
		t.Fatalf("first Allow = %v, %v; want true, 0", ok, wait)
	}
	if ok, _ := l.Allow("node:node-a"); !ok {
		t.Fatal("second Allow refused inside the window")
	}
	ok, wait := l.Allow("node:node-a")
	if ok || wait != time.Minute {
		t.Fatalf("third Allow = %v, %v; want false, the full window", ok, wait)
	}
	blocked, bw := l.Blocked("node:node-a")
	if !blocked || bw != time.Minute {
		t.Fatalf("Blocked = %v, %v; want true, the full window", blocked, bw)
	}
	if ok, _ := l.Allow("node:node-b"); !ok {
		t.Fatal("a different key was blocked by another key's budget")
	}
	l.Reset("node:node-a")
	if ok, _ := l.Allow("node:node-a"); !ok {
		t.Fatal("Allow refused after Reset")
	}
	clk.Advance(time.Minute)
	if ok, _ := l.Allow("node:node-b"); !ok {
		t.Fatal("Allow refused after the window expired")
	}
}

func TestG712Auth_LimiterMemoryBound(t *testing.T) {
	clk := newFakeClock()
	l := NewLimiter(1, time.Minute, clk.Now)
	for i := 0; i < 10001; i++ {
		l.Allow(fmt.Sprintf("k-%d", i))
	}
	clk.Advance(time.Minute)
	if ok, _ := l.Allow("k-new"); !ok {
		t.Fatal("Allow refused after the expired-bucket sweep")
	}
	if blocked, _ := l.Blocked("k-0"); blocked {
		t.Fatal("an expired bucket was not swept")
	}
}

func TestG712Auth_AccountDelay(t *testing.T) {
	clk := newFakeClock()
	d := NewAccountDelay(100*time.Millisecond, 300*time.Millisecond, clk.Now)
	const key = "account:owner-1"
	if got := d.Delay(key); got != 0 {
		t.Fatalf("Delay before any failure = %v; want 0", got)
	}
	d.Fail(key)
	if got := d.Delay(key); got != 100*time.Millisecond {
		t.Fatalf("Delay after one failure = %v; want 100ms", got)
	}
	clk.Advance(100 * time.Millisecond)
	if got := d.Delay(key); got != 0 {
		t.Fatalf("Delay after the wait passed = %v; want 0", got)
	}
	d.Fail(key)
	if got := d.Delay(key); got != 200*time.Millisecond {
		t.Fatalf("Delay after two failures = %v; want 200ms", got)
	}
	clk.Advance(200 * time.Millisecond)
	d.Fail(key)
	if got := d.Delay(key); got != 300*time.Millisecond {
		t.Fatalf("Delay after three failures = %v; want the 300ms cap", got)
	}
	for i := 0; i < 20; i++ {
		d.Fail(key)
	}
	if got := d.Delay(key); got != 300*time.Millisecond {
		t.Fatalf("Delay after many failures = %v; want the cap, never a hard block", got)
	}
	d.Reset(key)
	if got := d.Delay(key); got != 0 {
		t.Fatalf("Delay after Reset = %v; want 0", got)
	}
}

func TestG712Auth_AccountDelayDefaults(t *testing.T) {
	d := NewAccountDelay(0, 0, nil)
	const key = "account:coowner-1"
	if got := d.Delay(key); got != 0 {
		t.Fatalf("Delay before any failure = %v; want 0", got)
	}
	d.Fail(key)
	if got := d.Delay(key); got <= 0 {
		t.Fatalf("Delay after one failure = %v; want a positive default delay", got)
	}
	d.Reset(key)
	if got := d.Delay(key); got != 0 {
		t.Fatalf("Delay after Reset = %v; want 0", got)
	}
}

func TestG712Auth_Gate(t *testing.T) {
	g := NewGate(0)
	boom := errors.New("boom")
	if err := g.Do(func() error { return boom }); err != boom {
		t.Fatalf("Do error = %v; want the wrapped error", err)
	}
	if err := g.Do(func() error { return nil }); err != nil {
		t.Fatalf("Do(nil) = %v; want nil", err)
	}
	enc, err := Hash("correct horse battery", cheapParams)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	ok, err := g.Verify("correct horse battery", enc)
	if !ok || err != nil {
		t.Fatalf("Gate.Verify(correct) = %v, %v; want true, nil", ok, err)
	}
	ok, err = g.Verify("wrong", enc)
	if ok || err != nil {
		t.Fatalf("Gate.Verify(wrong) = %v, %v; want false, nil", ok, err)
	}
	ok, err = g.Verify("x", "junk")
	if ok || err == nil || err.Error() != "unrecognised password hash" {
		t.Fatalf("Gate.Verify(malformed) = %v, %v; want false and the format error", ok, err)
	}
}

func TestG712Auth_GateSerialises(t *testing.T) {
	g := NewGate(2)
	var wg sync.WaitGroup
	var mu sync.Mutex
	n := 0
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = g.Do(func() error {
				mu.Lock()
				n++
				mu.Unlock()
				return nil
			})
		}()
	}
	wg.Wait()
	if n != 8 {
		t.Fatalf("completed calls = %d; want 8", n)
	}
}
