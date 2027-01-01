package auth

import (
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestHashVerify_DefaultParams(t *testing.T) {
	h, err := Hash("a long enough passphrase", Default)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Fatalf("unexpected PHC string %q", h)
	}
	if ok, err := Verify("a long enough passphrase", h); !ok || err != nil {
		t.Fatalf("right password refused: %v %v", ok, err)
	}
	if ok, _ := Verify("a long enough passphrasE", h); ok {
		t.Fatal("wrong password accepted")
	}
	h2, _ := Hash("a long enough passphrase", Default)
	if h == h2 {
		t.Fatal("salt is not random")
	}
	for _, bad := range []string{"", "$argon2i$v=19$m=1,t=1,p=1$AAAA$AAAA", "$argon2id$v=19$m=1,t=1,p=1$!!$!!", "plaintext"} {
		if ok, _ := Verify("x", bad); ok {
			t.Fatalf("malformed hash %q verified", bad)
		}
	}
}

func TestTokensAndChecks(t *testing.T) {
	a, b := Token(), Token()
	if a == b || len(a) < 40 {
		t.Fatalf("weak tokens %q %q", a, b)
	}
	if len(HashToken(a)) != 64 || HashToken(a) == HashToken(b) {
		t.Fatal("token hash")
	}
	for _, ok := range []string{"owner", "young-master", "abc"} {
		if CheckUsername(ok) != nil {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{"ab", "Owner", "-lead", "has space", "a.b.c", strings.Repeat("a", 33)} {
		if CheckUsername(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if CheckPassword("short", "x") == nil || CheckPassword("ownerowner", "ownerowner") == nil || CheckPassword(strings.Repeat("x", 257), "a") == nil {
		t.Error("weak password accepted")
	}
	if CheckPassword("twelve chars ok", "owner") != nil {
		t.Error("good password refused")
	}
	if _, err := CheckDisplayName("   "); err == nil {
		t.Error("blank display name accepted")
	}
}

func TestLimiter(t *testing.T) {
	now := time.Unix(1000, 0)
	l := NewLimiter(3, time.Minute, func() time.Time { return now })
	for i := 0; i < 3; i++ {
		if ok, _ := l.Allow("k"); !ok {
			t.Fatalf("attempt %d refused", i+1)
		}
	}
	if ok, wait := l.Allow("k"); ok || wait <= 0 {
		t.Fatal("4th attempt allowed")
	}
	if b, _ := l.Blocked("k"); !b {
		t.Fatal("not blocked")
	}
	if ok, _ := l.Allow("other"); !ok {
		t.Fatal("keys are not independent")
	}
	now = now.Add(61 * time.Second)
	if ok, _ := l.Allow("k"); !ok {
		t.Fatal("window did not reset")
	}
	l.Reset("k")
	if b, _ := l.Blocked("k"); b {
		t.Fatal("reset failed")
	}
}

// The per-account delay is exponential, capped, and never a hard block: it always expires.
func TestAccountDelay(t *testing.T) {
	now := time.Unix(1000, 0)
	d := NewAccountDelay(250*time.Millisecond, 4*time.Second, func() time.Time { return now })
	if d.Delay("k") != 0 {
		t.Fatal("delay before any failure")
	}
	d.Fail("k")
	if w := d.Delay("k"); w != 250*time.Millisecond {
		t.Fatalf("first failure delay = %s", w)
	}
	now = now.Add(250 * time.Millisecond)
	if d.Delay("k") != 0 {
		t.Fatal("delay did not expire")
	}
	d.Fail("k")
	if w := d.Delay("k"); w != 500*time.Millisecond {
		t.Fatalf("second failure delay = %s, want exponential", w)
	}
	for i := 0; i < 20; i++ {
		d.Fail("k")
	}
	if w := d.Delay("k"); w != 4*time.Second {
		t.Fatalf("delay = %s, want the cap", w)
	}
	now = now.Add(4 * time.Second)
	if d.Delay("k") != 0 {
		t.Fatal("capped delay never expires: hard block")
	}
	d.Fail("other")
	if d.Delay("k") != 0 {
		t.Fatal("keys are not independent")
	}
	d.Reset("k")
	if d.Delay("k") != 0 {
		t.Fatal("reset failed")
	}
}

// The gate caps concurrent work: at most n fn bodies run at once.
func TestGateCapsConcurrency(t *testing.T) {
	const n = 4
	g := NewGate(n)
	var live, max int32
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = g.Do(func() error {
				cur := atomic.AddInt32(&live, 1)
				for {
					m := atomic.LoadInt32(&max)
					if cur <= m || atomic.CompareAndSwapInt32(&max, m, cur) {
						break
					}
				}
				time.Sleep(5 * time.Millisecond)
				atomic.AddInt32(&live, -1)
				return nil
			})
		}()
	}
	wg.Wait()
	if max > n {
		t.Fatalf("gate allowed %d concurrent verifications, want %d", max, n)
	}
	if max == 0 {
		t.Fatal("gate never ran anything")
	}
}
