package accounts

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"strings"
	"sync"
	"time"
)

// Verification work is bounded, because a request pays for it and the console is
// several requests.
//
// PBKDF2 at DefaultIterations is deliberately expensive, and every request that
// carries operator credentials would otherwise hash again: a browser re-sends its
// Basic credentials on every navigation, and a fleet view is not one read. Two
// limits keep that from being a lever on the server's CPU.
//
//   - Only one verification hashes at a time. A request that cannot start within
//     VerifyWait is refused with ErrBusy instead of queueing behind an unbounded
//     backlog, so a burst costs one core for a bounded time rather than every
//     core for as long as the client keeps sending.
//   - A successful verification is remembered for VerifyTTL, keyed by an
//     HMAC-SHA256 of the user name and password under a per-process random key.
//     The password itself is not kept, and the digest cannot be turned back into
//     one without that key.
//
// Neither is an authentication bypass. The cache is process-local, expires, is
// size-bounded and never records a failure; it is lost on restart, which is also
// when a change to the account file takes effect. Limiting repeated failures per
// account or source is still open (DEVELOPMENT.md §10 item 3); these bounds cap
// the work one request can cause, they do not stop a client from trying again.
const (
	// VerifyTTL is how long a successful verification is reused.
	VerifyTTL = 60 * time.Second
	// VerifyCacheSize bounds how many verifications are remembered.
	VerifyCacheSize = 128
	// VerifyWait bounds how long a request waits for the hashing slot.
	VerifyWait = 2 * time.Second
)

// ErrBusy reports that a verification was already running and the request did
// not get to start one. No password was hashed for it, so it is a refusal to do
// the work, never a decision about the credentials.
var ErrBusy = errors.New("another operator password is being verified")

// Verifier verifies operator credentials against a Set under those bounds. It is
// safe for concurrent use, and every server that holds operator accounts uses
// exactly one, so the bound is process-wide.
type Verifier struct {
	set  *Set
	slot chan struct{}

	mu    sync.Mutex
	cache map[[32]byte]time.Time
	key   [32]byte

	ttl  time.Duration
	size int
	wait time.Duration
	now  func() time.Time
}

// NewVerifier returns a verifier for set. The cache key is generated per process
// and never leaves memory, so a digest in the cache is not one an attacker could
// precompute against other servers.
func NewVerifier(set *Set) *Verifier {
	v := &Verifier{
		set:   set,
		slot:  make(chan struct{}, 1),
		cache: make(map[[32]byte]time.Time),
		ttl:   VerifyTTL,
		size:  VerifyCacheSize,
		wait:  VerifyWait,
		now:   time.Now,
	}
	if _, err := rand.Read(v.key[:]); err != nil {
		panic("accounts: generating the verification cache key: " + err.Error())
	}
	return v
}

// Authenticate returns the account these credentials name.
//
// A wrong password and an unknown user name both return false and cost the same
// hashing work (Set.Verify). ErrBusy means the work was not done at all because
// another verification held the slot for longer than the wait limit, and the
// caller must not treat it as a credential decision.
func (v *Verifier) Authenticate(username, password string) (Account, bool, error) {
	username = strings.TrimSpace(username)
	key := v.cacheKey(username, password)
	if v.cached(key) {
		// The account is looked up again rather than cached, so what a caller acts
		// on is always what the loaded account set says.
		acct, ok := v.set.Lookup(username)
		if ok {
			return acct, true, nil
		}
		v.forget(key)
	}

	timer := time.NewTimer(v.wait)
	defer timer.Stop()
	select {
	case v.slot <- struct{}{}:
		acct, ok := v.set.Verify(username, password)
		<-v.slot
		if !ok {
			return Account{}, false, nil
		}
		v.remember(key)
		return acct, true, nil
	case <-timer.C:
		return Account{}, false, ErrBusy
	}
}

// cacheKey digests the credentials the cache is keyed on. HMAC rather than a
// bare hash so the stored digest is not a password verifier by itself, and the
// separator keeps two different pairs from colliding by concatenation.
func (v *Verifier) cacheKey(username, password string) [32]byte {
	mac := hmac.New(sha256.New, v.key[:])
	mac.Write([]byte(username))
	mac.Write([]byte{0})
	mac.Write([]byte(password))
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

func (v *Verifier) cached(key [32]byte) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	expires, ok := v.cache[key]
	if !ok {
		return false
	}
	if !v.now().Before(expires) {
		delete(v.cache, key)
		return false
	}
	return true
}

// remember records a successful verification, dropping expired entries first and
// starting over if the table is still full: the cache only saves work, so losing
// an entry is always safe.
func (v *Verifier) remember(key [32]byte) {
	v.mu.Lock()
	defer v.mu.Unlock()
	now := v.now()
	if len(v.cache) >= v.size {
		for k, expires := range v.cache {
			if !now.Before(expires) {
				delete(v.cache, k)
			}
		}
		if len(v.cache) >= v.size {
			clear(v.cache)
		}
	}
	v.cache[key] = now.Add(v.ttl)
}

func (v *Verifier) forget(key [32]byte) {
	v.mu.Lock()
	defer v.mu.Unlock()
	delete(v.cache, key)
}
