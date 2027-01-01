// Package auth holds password hashing (argon2id), random tokens, input policy, a small rate limiter, a bounded
// per-account delay and a verification gate. Passwords and hashes are never logged or returned by any function that
// formats errors.
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// Params are argon2id cost parameters.
type Params struct {
	Memory  uint32 // KiB
	Time    uint32
	Threads uint8
	KeyLen  uint32
}

// Default: 64 MiB, 3 passes, 2 lanes, 32-byte key (above OWASP's argon2id minimums).
var Default = Params{Memory: 64 * 1024, Time: 3, Threads: 2, KeyLen: 32}

// Hash returns a PHC-format argon2id string with a random 16-byte salt.
func Hash(password string, p Params) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt, p.Time, p.Memory, p.Threads, p.KeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, p.Memory, p.Time, p.Threads,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

var errFormat = errors.New("unrecognised password hash")

// Verify checks password against a PHC argon2id string in constant time (parameters come from the stored hash).
func Verify(password, encoded string) (bool, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, errFormat
	}
	var v int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &v); err != nil || v != argon2.Version {
		return false, errFormat
	}
	var p Params
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &p.Memory, &p.Time, &p.Threads); err != nil || p.Memory == 0 || p.Time == 0 || p.Threads == 0 {
		return false, errFormat
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[4])
	want, err2 := base64.RawStdEncoding.DecodeString(parts[5])
	if err1 != nil || err2 != nil || len(want) == 0 {
		return false, errFormat
	}
	got := argon2.IDKey([]byte(password), salt, p.Time, p.Memory, p.Threads, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}

// dummy is verified against when the username is unknown, so response time doesn't reveal which accounts exist.
var dummyOnce sync.Once
var dummy string

func Dummy(p Params) string {
	dummyOnce.Do(func() { dummy, _ = Hash("not-a-real-password-"+Token(), p) })
	return dummy
}

// Token returns 32 random bytes, base64url (256 bits).
func Token() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// HashToken is how session and invite tokens are stored: SHA-256, hex.
func HashToken(tok string) string { s := sha256.Sum256([]byte(tok)); return hex.EncodeToString(s[:]) }

var usernameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{2,31}$`)

// CheckUsername: 3–32 chars, lowercase letters, digits, - and _.
func CheckUsername(u string) error {
	if !usernameRE.MatchString(u) {
		return errors.New("Username must be 3–32 characters: lowercase letters, digits, hyphens or underscores")
	}
	return nil
}

// CheckDisplayName: 1–40 characters after trimming, no control characters.
func CheckDisplayName(d string) (string, error) {
	d = strings.TrimSpace(d)
	n := utf8.RuneCountInString(d)
	if n == 0 || n > 40 {
		return "", errors.New("Display name must be 1–40 characters")
	}
	for _, r := range d {
		if r < 0x20 || r == 0x7f {
			return "", errors.New("Display name contains control characters")
		}
	}
	return d, nil
}

// CheckPassword: 12–256 characters and not the username.
func CheckPassword(pw, username string) error {
	n := utf8.RuneCountInString(pw)
	if n < 12 {
		return errors.New("Password must be at least 12 characters")
	}
	if len(pw) > 1024 || n > 256 {
		return errors.New("Password is too long")
	}
	if strings.EqualFold(pw, username) {
		return errors.New("Password must not be the username")
	}
	return nil
}

// ---------------------------------------------------------------- rate limiting

// Limiter is a fixed-window counter per key ("node:abc", "node:abc,account:owner").
type Limiter struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	now    func() time.Time
	m      map[string]*bucket
}

type bucket struct {
	n     int
	reset time.Time
}

func NewLimiter(limit int, window time.Duration, now func() time.Time) *Limiter {
	if now == nil {
		now = time.Now
	}
	return &Limiter{limit: limit, window: window, now: now, m: map[string]*bucket{}}
}

// Allow records one attempt for key; false (with the wait) once the window's budget is spent.
func (l *Limiter) Allow(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b := l.m[key]
	if b == nil || !now.Before(b.reset) {
		if len(l.m) > 10000 { // bound memory: drop expired buckets
			for k, x := range l.m {
				if !now.Before(x.reset) {
					delete(l.m, k)
				}
			}
		}
		b = &bucket{reset: now.Add(l.window)}
		l.m[key] = b
	}
	if b.n >= l.limit {
		return false, b.reset.Sub(now)
	}
	b.n++
	return true, 0
}

// Blocked reports whether key is over budget without counting an attempt.
func (l *Limiter) Blocked(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.m[key]
	if b == nil || !l.now().Before(b.reset) || b.n < l.limit {
		return false, 0
	}
	return true, b.reset.Sub(l.now())
}

// Reset clears key (a successful login resets that username's failure count).
func (l *Limiter) Reset(key string) { l.mu.Lock(); delete(l.m, key); l.mu.Unlock() }

// ---------------------------------------------------------------- bounded per-account delay

// AccountDelay turns repeated failures against one key into a bounded, exponential delay: base doubled per failure,
// capped at max, and never a hard block. It replaces the old per-username hard block, which let one user lock
// another's username.
type AccountDelay struct {
	mu   sync.Mutex
	base time.Duration
	max  time.Duration
	now  func() time.Time
	m    map[string]*delayBucket
}

type delayBucket struct {
	fails int
	until time.Time
}

func NewAccountDelay(base, max time.Duration, now func() time.Time) *AccountDelay {
	if now == nil {
		now = time.Now
	}
	if base <= 0 {
		base = 250 * time.Millisecond
	}
	if max < base {
		max = base
	}
	return &AccountDelay{base: base, max: max, now: now, m: map[string]*delayBucket{}}
}

func (d *AccountDelay) wait(b *delayBucket) time.Duration {
	if b.fails <= 0 {
		return 0
	}
	if b.fails > 16 { // no overflow: the cap is reached long before
		return d.max
	}
	w := d.base << (b.fails - 1)
	if w > d.max {
		return d.max
	}
	return w
}

// Delay reports how long key must still wait after its recent failures (0 when it may proceed).
func (d *AccountDelay) Delay(key string) time.Duration {
	d.mu.Lock()
	defer d.mu.Unlock()
	b := d.m[key]
	if b == nil {
		return 0
	}
	if rem := b.until.Sub(d.now()); rem > 0 {
		return rem
	}
	return 0
}

// Fail records one failure for key and extends its delay.
func (d *AccountDelay) Fail(key string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	b := d.m[key]
	if b == nil {
		b = &delayBucket{}
		d.m[key] = b
	}
	if len(d.m) > 10000 { // bound memory: drop keys whose delay has passed
		now := d.now()
		for k, x := range d.m {
			if !now.Before(x.until) {
				delete(d.m, k)
			}
		}
	}
	b.fails++
	b.until = d.now().Add(d.wait(b))
}

// Reset clears key (a successful login clears that account's delay).
func (d *AccountDelay) Reset(key string) { d.mu.Lock(); delete(d.m, key); d.mu.Unlock() }

// ---------------------------------------------------------------- verification gate

// Gate caps how many argon2id verifications run at once, so a burst of logins cannot exhaust memory.
type Gate struct {
	sem chan struct{}
}

// NewGate returns a gate with n slots.
func NewGate(n int) *Gate {
	if n < 1 {
		n = 1
	}
	return &Gate{sem: make(chan struct{}, n)}
}

// Do runs fn while holding one of the gate's slots.
func (g *Gate) Do(fn func() error) error {
	g.sem <- struct{}{}
	defer func() { <-g.sem }()
	return fn()
}

// Verify runs an argon2id verification under the gate.
func (g *Gate) Verify(password, encoded string) (bool, error) {
	var ok bool
	var err error
	_ = g.Do(func() error { ok, err = Verify(password, encoded); return nil })
	return ok, err
}
