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
// several requests. The bounds are also what makes guessing slow.
//
// PBKDF2 at DefaultIterations is deliberately expensive, and every request that
// carries operator credentials would otherwise hash again: a browser re-sends its
// Basic credentials on every navigation, and a fleet view is not one read. Three
// limits keep that from being either a lever on the server's CPU or a free
// password oracle.
//
//   - Only one verification hashes at a time. A request that cannot start within
//     VerifyWait is refused with ErrBusy instead of queueing behind an unbounded
//     backlog, so a burst costs one core for a bounded time rather than every
//     core for as long as the client keeps sending.
//   - A successful verification is remembered for VerifyTTL, keyed by an
//     HMAC-SHA256 of the user name and password under a per-process random key.
//     The password itself is not kept, and the digest cannot be turned back into
//     one without that key.
//   - Failures are counted against both the attempted account and the source the
//     request came from. At FailureLimit consecutive failures the key is locked
//     out: further attempts are refused with a LockoutError before any password
//     is hashed, for a cooldown that starts at LockoutBase, doubles with each
//     further failure and is capped at LockoutMax. A success clears both counts,
//     and an attempt made during a cooldown does not extend it, so the limit
//     cannot be turned into a permanent denial of an account. The lock state is
//     re-checked under the counter's lock before a failure is counted, so that
//     holds for a request that was already being verified when the cooldown
//     began as well as for one refused at the door.
//
// None of these is an authentication bypass. The cache is process-local, expires,
// is size-bounded and never records a failure; the counters are process-local,
// size-bounded, evicted least-recently-used and lost on restart, which is also
// when a change to the account file takes effect.
const (
	// VerifyTTL is how long a successful verification is reused.
	VerifyTTL = 60 * time.Second
	// VerifyCacheSize bounds how many verifications are remembered.
	VerifyCacheSize = 128
	// VerifyWait bounds how long a request waits for the hashing slot.
	VerifyWait = 2 * time.Second

	// FailureLimit is how many consecutive failed verifications a key may
	// accumulate before it is locked out.
	FailureLimit = 5
	// LockoutBase is the cooldown after the FailureLimit-th consecutive failure.
	LockoutBase = 30 * time.Second
	// LockoutMax caps the cooldown, so a lockout always ends on its own.
	LockoutMax = 5 * time.Minute
	// FailureIdle is how long an unchanged failure count is kept. Past it the
	// count starts again, so a forgotten typo does not add up over a week.
	FailureIdle = 15 * time.Minute
	// FailureKeys bounds how many accounts and sources are counted at once.
	FailureKeys = 1024
)

// ErrBusy reports that a verification was already running and the request did
// not get to start one. No password was hashed for it, so it is a refusal to do
// the work, never a decision about the credentials.
var ErrBusy = errors.New("another operator password is being verified")

// LockoutError reports that an attempt was refused without hashing a password,
// because the attempted account or the source had failed to sign in too often.
type LockoutError struct {
	// Retry is how long the refusal lasts.
	Retry time.Duration
	// Started is true when this attempt is the one that reached the failure
	// limit, for the attempted account or for the source. A caller records that
	// transition once instead of recording every probe made during the cooldown,
	// and it is false for a failure that only finished hashing after another
	// request had already started the cooldown.
	Started bool
	// BySource is true when the source's failures caused the refusal, and false
	// when the account's did.
	BySource bool
}

func (e *LockoutError) Error() string {
	return "too many failed sign-ins; retry in " + e.Retry.Round(time.Second).String()
}

// attempts is one key's consecutive-failure state.
type attempts struct {
	fails int
	last  time.Time
	until time.Time
}

// Table key kinds. They are mixed into the HMAC so a user name cannot collide
// with a source address or with a cached credential.
const (
	keyCredentials byte = 'c'
	keyAccount     byte = 'u'
	keySource      byte = 's'
)

// Verifier verifies operator credentials against a Set under those bounds. It is
// safe for concurrent use, and every server that holds operator accounts uses
// exactly one, so the bounds are process-wide.
type Verifier struct {
	set  *Set
	slot chan struct{}

	mu    sync.Mutex
	cache map[[32]byte]time.Time
	lock  map[[32]byte]*attempts
	key   [32]byte

	ttl   time.Duration
	size  int
	wait  time.Duration
	limit int
	base  time.Duration
	max   time.Duration
	idle  time.Duration
	keys  int
	now   func() time.Time
}

// NewVerifier returns a verifier for set. The cache and counter keys are
// generated per process and never leave memory, so a digest in either table is
// not one an attacker could precompute against other servers.
func NewVerifier(set *Set) *Verifier {
	v := &Verifier{
		set:   set,
		slot:  make(chan struct{}, 1),
		cache: make(map[[32]byte]time.Time),
		lock:  make(map[[32]byte]*attempts),
		ttl:   VerifyTTL,
		size:  VerifyCacheSize,
		wait:  VerifyWait,
		limit: FailureLimit,
		base:  LockoutBase,
		max:   LockoutMax,
		idle:  FailureIdle,
		keys:  FailureKeys,
		now:   time.Now,
	}
	if _, err := rand.Read(v.key[:]); err != nil {
		panic("accounts: generating the verification key: " + err.Error())
	}
	return v
}

// Authenticate returns the account these credentials name.
//
// A wrong password and an unknown user name both return false and cost the same
// hashing work (Set.Verify). source is the peer address the request came from;
// an empty one is counted against the account only.
//
// ErrBusy means the work was not done at all because another verification held
// the slot for longer than the wait limit. A *LockoutError means the attempt was
// refused because too many sign-ins from this account or source had already
// failed. Neither is a credential decision: only a false with a nil error says
// the password was checked and did not match.
func (v *Verifier) Authenticate(source, username, password string) (Account, bool, error) {
	username = strings.TrimSpace(username)
	source = strings.TrimSpace(source)
	ckey := v.cacheKey(username, password)
	akey := v.failureKey(keyAccount, username)
	haveSource := source != ""
	var skey [32]byte
	if haveSource {
		skey = v.failureKey(keySource, source)
	}

	// A key in cooldown is answered before any hashing and before the cache:
	// while an account or a source is locked out nothing is accepted, so the
	// limit cannot be walked around with a credential used a moment earlier.
	if retry, bySource := v.lockedOut(akey, skey, haveSource); retry > 0 {
		return Account{}, false, &LockoutError{Retry: retry, BySource: bySource}
	}

	if v.cached(ckey) {
		// The account is looked up again rather than cached, so what a caller acts
		// on is always what the loaded account set says.
		acct, ok := v.set.Lookup(username)
		if ok {
			v.clearFailures(akey, skey, haveSource)
			return acct, true, nil
		}
		v.forget(ckey)
	}

	timer := time.NewTimer(v.wait)
	defer timer.Stop()
	select {
	case v.slot <- struct{}{}:
	case <-timer.C:
		return Account{}, false, ErrBusy
	}
	// The slot is given back on every path out of this function, including a
	// panic while hashing: one leaked slot would leave the server unable to
	// verify anyone.
	defer func() { <-v.slot }()

	acct, ok := v.set.Verify(username, password)
	if !ok {
		retry, started, bySource := v.recordFailure(akey, skey, haveSource)
		if retry <= 0 {
			return Account{}, false, nil
		}
		// started is false when another request had already started the cooldown
		// while this one was hashing, so the caller records the transition once.
		return Account{}, false, &LockoutError{Retry: retry, Started: started, BySource: bySource}
	}
	v.remember(ckey)
	v.clearFailures(akey, skey, haveSource)
	return acct, true, nil
}

// lockedOut reports how long either key is locked out for, and which one.
func (v *Verifier) lockedOut(akey, skey [32]byte, haveSource bool) (time.Duration, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	now := v.now()
	var retry time.Duration
	var bySource bool
	if a, ok := v.lock[akey]; ok && now.Before(a.until) {
		retry = a.until.Sub(now)
	}
	if haveSource {
		if s, ok := v.lock[skey]; ok && now.Before(s.until) {
			if d := s.until.Sub(now); d > retry {
				retry, bySource = d, true
			}
		}
	}
	return retry, bySource
}

// recordFailure counts a refusal against both keys and reports the cooldown this
// failure is answered with, if either key is or becomes locked, whether this
// failure is the one that started it, and which key is responsible. Zero means
// the attempt is answered as refused credentials and nothing is locked yet.
func (v *Verifier) recordFailure(akey, skey [32]byte, haveSource bool) (time.Duration, bool, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	now := v.now()
	var retry time.Duration
	var bySource, started bool
	if until, began := v.bump(akey, now); now.Before(until) {
		retry, started = until.Sub(now), began
	}
	if haveSource {
		until, began := v.bump(skey, now)
		started = started || began
		if now.Before(until) {
			if d := until.Sub(now); d > retry {
				retry, bySource = d, true
			}
		}
	}
	return retry, started, bySource
}

// bump records one failure for key and returns the end of its cooldown and
// whether this failure started it, or the zero time while it is still under the
// limit.
//
// A key that is already in cooldown is left as it is. Two requests can pass the
// lockout check before either has hashed, and the one that finishes second must
// not lengthen a cooldown the first one started: the promise that an attempt made
// during a cooldown does not extend it has to hold for the attempts that were
// already in flight when it began.
func (v *Verifier) bump(key [32]byte, now time.Time) (time.Time, bool) {
	a, ok := v.lock[key]
	if !ok {
		v.evict(now)
		a = &attempts{}
		v.lock[key] = a
	}
	if now.Before(a.until) {
		// Another request reached the limit for this key after this one passed the
		// check. Its cooldown stands and this failure is neither counted nor
		// extended, because it was refused for a reason that already applied. Only
		// the entry's age moves, so a live cooldown is not the first candidate for
		// eviction.
		a.last = now
		return a.until, false
	}
	if now.Sub(a.last) > v.idle {
		// The count is stale: a failure a quarter of an hour ago is not part of
		// this run of guesses.
		a.fails, a.until = 0, time.Time{}
	}
	a.fails++
	a.last = now
	if a.fails < v.limit {
		return time.Time{}, false
	}
	cool := v.base
	for i := v.limit; i < a.fails && cool < v.max; i++ {
		cool *= 2
	}
	if cool > v.max {
		cool = v.max
	}
	a.until = now.Add(cool)
	return a.until, true
}

// clearFailures forgets the counts for a key that just signed in correctly.
func (v *Verifier) clearFailures(akey, skey [32]byte, haveSource bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	delete(v.lock, akey)
	if haveSource {
		delete(v.lock, skey)
	}
}

// evict keeps the failure table bounded: entries whose count has gone stale go
// first, and if it is still full the least recently failed key is dropped. Losing
// an entry only loses its count or its cooldown, so the cost of the bound is at
// worst an older lockout — which takes the serialised hashing slot to reach.
func (v *Verifier) evict(now time.Time) {
	if len(v.lock) < v.keys {
		return
	}
	for k, a := range v.lock {
		if !now.Before(a.until) && now.Sub(a.last) > v.idle {
			delete(v.lock, k)
		}
	}
	if len(v.lock) < v.keys {
		return
	}
	var oldest [32]byte
	var oldestAt time.Time
	first := true
	for k, a := range v.lock {
		if first || a.last.Before(oldestAt) {
			oldest, oldestAt, first = k, a.last, false
		}
	}
	delete(v.lock, oldest)
}

// cacheKey digests the credentials the cache is keyed on. HMAC rather than a
// bare hash so the stored digest is not a password verifier by itself, and the
// separator keeps two different pairs from colliding by concatenation.
func (v *Verifier) cacheKey(username, password string) [32]byte {
	return v.digest(keyCredentials, username, password)
}

// failureKey digests one counted key, so the table holds no user name or address
// and every entry is one fixed-size value.
func (v *Verifier) failureKey(kind byte, name string) [32]byte {
	return v.digest(kind, name)
}

func (v *Verifier) digest(kind byte, parts ...string) [32]byte {
	mac := hmac.New(sha256.New, v.key[:])
	mac.Write([]byte{kind})
	for i, p := range parts {
		if i > 0 {
			mac.Write([]byte{0})
		}
		mac.Write([]byte(p))
	}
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
