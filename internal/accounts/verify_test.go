package accounts

import (
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

// testVerifierSet builds a set with a cheap hash: these tests are about the
// bounds on verification, not the work factor.
func testVerifierSet(t *testing.T) *Set {
	t.Helper()
	hash, err := hashPassword("operator-password-0001", 1000)
	if err != nil {
		t.Fatalf("hashPassword: %v", err)
	}
	set := New()
	if err := set.Add(Account{Username: "alice", Role: RoleAdmin, PasswordHash: hash}); err != nil {
		t.Fatalf("Add: %v", err)
	}
	return set
}

// lockoutVerifier is a verifier with the shipped failure limit and a cooldown
// short enough to observe without waiting: one second, doubling to four.
func lockoutVerifier(t *testing.T) *Verifier {
	t.Helper()
	v := NewVerifier(testVerifierSet(t))
	v.wait = 20 * time.Millisecond
	v.base = time.Second
	v.max = 4 * time.Second
	return v
}

// asLockout reports the lockout error in err, failing the test when there is one
// of another kind.
func asLockout(t *testing.T, err error) *LockoutError {
	t.Helper()
	var lock *LockoutError
	if !errors.As(err, &lock) {
		t.Fatalf("error = %v, want a *LockoutError", err)
	}
	return lock
}

// A success is reused for its TTL, so a browser's repeated reads do not re-hash.
// Replacing the stored hash proves the cache is what answered: an uncached
// verification would have refused the password.
func TestVerifierReusesASuccessfulVerification(t *testing.T) {
	set := testVerifierSet(t)
	v := NewVerifier(set)
	if acct, ok, err := v.Authenticate("192.0.2.10", "alice", "operator-password-0001"); err != nil || !ok || acct.Role != RoleAdmin {
		t.Fatalf("first Authenticate = %+v, ok %v, err %v", acct, ok, err)
	}

	other, err := hashPassword("another-operator-password", 1000)
	if err != nil {
		t.Fatalf("hashPassword: %v", err)
	}
	set.byName["alice"] = Account{Username: "alice", Role: RoleAdmin, PasswordHash: other}

	if _, ok, err := v.Authenticate("192.0.2.10", "alice", "operator-password-0001"); err != nil || !ok {
		t.Fatalf("second Authenticate = ok %v, err %v, want the reuse of the first", ok, err)
	}
	// The cache is keyed on the credentials, not on the user name: another
	// password for the same account is still refused.
	if _, ok, err := v.Authenticate("192.0.2.10", "alice", "operator-password-0002"); ok || err != nil {
		t.Errorf("a reused success authorised a different password: ok %v, err %v", ok, err)
	}
}

// A cached success is not permanent: past its TTL the password is hashed again,
// which is how a changed account file takes effect on the next request.
func TestVerifierForgetsASuccessAfterItsTTL(t *testing.T) {
	set := testVerifierSet(t)
	v := NewVerifier(set)
	if _, ok, err := v.Authenticate("192.0.2.10", "alice", "operator-password-0001"); err != nil || !ok {
		t.Fatalf("first Authenticate = ok %v, err %v", ok, err)
	}

	other, err := hashPassword("another-operator-password", 1000)
	if err != nil {
		t.Fatalf("hashPassword: %v", err)
	}
	set.byName["alice"] = Account{Username: "alice", Role: RoleAdmin, PasswordHash: other}

	base := time.Now()
	v.now = func() time.Time { return base.Add(VerifyTTL + time.Second) }
	if _, ok, err := v.Authenticate("192.0.2.10", "alice", "operator-password-0001"); ok || err != nil {
		t.Errorf("a verification was reused past its TTL: ok %v, err %v", ok, err)
	}
}

// A failure is never remembered: the next attempt hashes again, so a failure
// count sees every attempt and the cache cannot hide one.
func TestVerifierDoesNotRememberAFailure(t *testing.T) {
	set := testVerifierSet(t)
	v := NewVerifier(set)
	for i := 0; i < 2; i++ {
		if _, ok, err := v.Authenticate("192.0.2.10", "alice", "wrong-operator-password"); ok || err != nil {
			t.Fatalf("attempt %d = ok %v, err %v", i, ok, err)
		}
	}
	v.mu.Lock()
	entries := len(v.cache)
	v.mu.Unlock()
	if entries != 0 {
		t.Errorf("refused credentials left %d cache entries", entries)
	}
}

// When another verification holds the only hashing slot, a request that cannot
// start within the wait is told so instead of hashing anyway. Nothing about the
// credentials is decided by that answer.
func TestVerifierRefusesToQueueBehindTheHashingSlot(t *testing.T) {
	set := testVerifierSet(t)
	v := NewVerifier(set)
	v.wait = 20 * time.Millisecond

	v.slot <- struct{}{} // an in-flight verification
	acct, ok, err := v.Authenticate("192.0.2.10", "alice", "operator-password-0001")
	if !errors.Is(err, ErrBusy) {
		t.Fatalf("Authenticate error = %v, want ErrBusy", err)
	}
	if ok || acct.Username != "" {
		t.Errorf("a busy verifier returned %+v, ok %v", acct, ok)
	}

	// With the slot free the same credentials are answered normally, which shows
	// the refusal was about capacity and not about the password.
	<-v.slot
	if _, ok, err := v.Authenticate("192.0.2.10", "alice", "operator-password-0001"); err != nil || !ok {
		t.Fatalf("Authenticate after the slot was freed = ok %v, err %v", ok, err)
	}
}

// A busy verifier checked nothing, so it counts nothing: a client that keeps the
// hashing slot busy can delay the console, but it cannot lock an account out by
// doing it.
func TestVerifierDoesNotCountABusyAnswerAsAFailure(t *testing.T) {
	v := lockoutVerifier(t)
	v.slot <- struct{}{} // an in-flight verification for the whole loop
	for i := 0; i < 2*FailureLimit; i++ {
		if _, _, err := v.Authenticate("192.0.2.10", "alice", "operator-password-0001"); !errors.Is(err, ErrBusy) {
			<-v.slot
			t.Fatalf("attempt %d = %v, want ErrBusy", i, err)
		}
	}
	<-v.slot
	if _, ok, err := v.Authenticate("192.0.2.10", "alice", "operator-password-0001"); err != nil || !ok {
		t.Fatalf("the correct password after %d busy answers = ok %v, err %v", 2*FailureLimit, ok, err)
	}
}

// After FailureLimit consecutive failures the account is locked out, and the
// refusal covers even the correct password: that is what stops guessing. The
// attempt that reaches the limit reports Started, so the caller can record the
// transition once.
func TestVerifierLocksAnAccountOut(t *testing.T) {
	v := lockoutVerifier(t)
	const source = "192.0.2.10"

	// A pinned clock, because Retry is what is left of a cooldown that is already
	// running: on a real clock a few microseconds pass between starting it and
	// reading it back, so the comparison with LockoutBase would depend on the
	// host's clock resolution rather than on the lockout.
	clock := time.Now()
	v.now = func() time.Time { return clock }

	var trip *LockoutError
	for i := 0; i < FailureLimit; i++ {
		_, ok, err := v.Authenticate(source, "alice", "wrong-operator-password")
		if ok {
			t.Fatalf("attempt %d accepted a wrong password", i)
		}
		if i < FailureLimit-1 {
			if err != nil {
				t.Fatalf("attempt %d = %v, want plain refused credentials", i, err)
			}
			continue
		}
		trip = asLockout(t, err)
	}
	if !trip.Started {
		t.Error("the failure that reached the limit did not report that it started the lockout")
	}
	if trip.Retry != v.base {
		t.Errorf("first cooldown = %v, want %v", trip.Retry, v.base)
	}

	// Even the right password is refused while the account is locked, and the
	// refusal happens before the hashing slot is taken: with the slot already
	// held, a locked key still gets the lockout answer rather than the busy one.
	v.slot <- struct{}{}
	_, ok, err := v.Authenticate(source, "alice", "operator-password-0001")
	<-v.slot
	locked := asLockout(t, err)
	if ok {
		t.Fatal("a locked account accepted its correct password")
	}
	if locked.Started {
		t.Error("an attempt during the cooldown claimed to have started it")
	}
	if locked.Retry != v.base {
		t.Errorf("the cooldown was extended by an attempt taken during it: %v, want %v", locked.Retry, v.base)
	}

	// Past the cooldown the account works again, and the success clears the count.
	clock = clock.Add(v.base + time.Second)
	if _, ok, err := v.Authenticate(source, "alice", "operator-password-0001"); err != nil || !ok {
		t.Fatalf("after the cooldown = ok %v, err %v", ok, err)
	}
}

// Failures are counted per source as well, and a source's failures do not lock
// out the account for everyone else: the address is what is guessing.
func TestVerifierLocksOutASourceWithoutLockingTheAccount(t *testing.T) {
	v := lockoutVerifier(t)
	const noisy, quiet = "192.0.2.10", "192.0.2.20"

	var trip *LockoutError
	for i := 0; i < FailureLimit; i++ {
		// Unknown user names, so only the source accumulates failures.
		_, ok, err := v.Authenticate(noisy, fmt.Sprintf("nobody-%d", i), "wrong-operator-password")
		if ok {
			t.Fatalf("attempt %d accepted a wrong password", i)
		}
		if i == FailureLimit-1 {
			trip = asLockout(t, err)
		}
	}
	if !trip.Started || !trip.BySource {
		t.Errorf("the lockout = %+v, want one started by the source", trip)
	}

	// Alice with the right password is refused from the noisy address...
	if _, ok, err := v.Authenticate(noisy, "alice", "operator-password-0001"); ok {
		t.Fatal("a locked source accepted a valid account")
	} else if lock := asLockout(t, err); !lock.BySource {
		t.Errorf("the refusal named the account, not the source: %+v", lock)
	}
	// ...and accepted from another one.
	if _, ok, err := v.Authenticate(quiet, "alice", "operator-password-0001"); err != nil || !ok {
		t.Fatalf("another source = ok %v, err %v, want the credentials accepted", ok, err)
	}
}

// A success in the middle of a run of failures clears both counts, so an operator
// who mistypes a few times and then gets it right starts from zero.
func TestVerifierClearsFailuresOnSuccess(t *testing.T) {
	v := lockoutVerifier(t)
	const source = "192.0.2.10"

	for i := 0; i < FailureLimit-1; i++ {
		if _, ok, err := v.Authenticate(source, "alice", "wrong-operator-password"); ok || err != nil {
			t.Fatalf("attempt %d = ok %v, err %v", i, ok, err)
		}
	}
	if _, ok, err := v.Authenticate(source, "alice", "operator-password-0001"); err != nil || !ok {
		t.Fatalf("the correct password = ok %v, err %v", ok, err)
	}
	for i := 0; i < FailureLimit-1; i++ {
		if _, ok, err := v.Authenticate(source, "alice", "wrong-operator-password"); ok || err != nil {
			t.Fatalf("attempt %d after a success = ok %v, err %v, want the count to start again", i, ok, err)
		}
	}
}

// Each further failure doubles the cooldown, and the cap ends it: a locked account
// always recovers on its own.
func TestVerifierBacksOffAndCapsTheCooldown(t *testing.T) {
	v := lockoutVerifier(t)
	const source = "192.0.2.10"
	clock := time.Now()
	v.now = func() time.Time { return clock }

	var first time.Duration
	for i := 0; i < FailureLimit; i++ {
		_, ok, err := v.Authenticate(source, "alice", "wrong-operator-password")
		if ok {
			t.Fatalf("attempt %d accepted a wrong password", i)
		}
		if i == FailureLimit-1 {
			first = asLockout(t, err).Retry
		}
	}
	if first != v.base {
		t.Fatalf("first cooldown = %v, want %v", first, v.base)
	}

	// Every further failure doubles the cooldown until the cap. The clock has to
	// move past the cooldown first, because a locked key is never hashed.
	want := v.base
	for i := 0; i < 3; i++ {
		clock = clock.Add(want)
		want *= 2
		if want > v.max {
			want = v.max
		}
		_, ok, err := v.Authenticate(source, "alice", "wrong-operator-password")
		if ok {
			t.Fatalf("attempt %d accepted a wrong password", i)
		}
		if got := asLockout(t, err).Retry; got != want {
			t.Errorf("cooldown after failure %d = %v, want %v", FailureLimit+i+1, got, want)
		}
	}
	if want != v.max {
		t.Fatalf("the cooldown never reached the cap: %v, want %v", want, v.max)
	}
}

// Two requests can both pass the lockout check before either failure has been
// counted. The one that finishes hashing after another has started the cooldown
// must not extend it: the lock state is re-checked under the counter's lock, so
// overlapping attempts cannot lengthen their own lockout past LockoutBase.
func TestVerifierAFailureInFlightWhenACooldownStartsDoesNotExtendIt(t *testing.T) {
	// A slower hash than testVerifierSet's keeps the first request working while
	// the others pass the lockout check, which is the overlap this test is about.
	hash, err := hashPassword("operator-password-0001", 60000)
	if err != nil {
		t.Fatalf("hashPassword: %v", err)
	}
	set := New()
	if err := set.Add(Account{Username: "alice", Role: RoleAdmin, PasswordHash: hash}); err != nil {
		t.Fatalf("Add: %v", err)
	}
	v := NewVerifier(set)
	v.wait = 30 * time.Second // the work is bounded here, not the test's patience
	v.base = time.Second
	v.max = 4 * time.Second

	const source = "192.0.2.10"
	start := make(chan struct{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	var retries []time.Duration
	var trips int
	for i := 0; i < 2*FailureLimit; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, ok, err := v.Authenticate(source, "alice", "wrong-operator-password")
			if ok {
				t.Error("a wrong password was accepted")
			}
			mu.Lock()
			defer mu.Unlock()
			var lock *LockoutError
			switch {
			case err == nil:
			case errors.As(err, &lock):
				if lock.Started {
					trips++
				}
				retries = append(retries, lock.Retry)
			default:
				t.Errorf("Authenticate error = %v", err)
			}
		}()
	}
	close(start)
	wg.Wait()

	// Exactly one failure reached the limit, and every refusal reports a cooldown
	// no longer than the one that failure started.
	if trips != 1 {
		t.Errorf("%d failures claimed to start the cooldown, want 1", trips)
	}
	for _, retry := range retries {
		if retry > v.base {
			t.Errorf("a refusal reports %v, past the %v the first failure started", retry, v.base)
		}
	}

	// The stored cooldown agrees: it ends no later than one started just now, and
	// the count stopped at the limit instead of climbing through the overlap.
	v.mu.Lock()
	remaining := v.lock[v.failureKey(keyAccount, "alice")].until.Sub(v.now())
	fails := v.lock[v.failureKey(keyAccount, "alice")].fails
	v.mu.Unlock()
	if fails != FailureLimit {
		t.Errorf("the account's failure count is %d, want %d: an in-flight failure was counted", fails, FailureLimit)
	}
	if remaining > v.base {
		t.Errorf("the account's cooldown still runs %v, past the %v it should have started with", remaining, v.base)
	}
}

// The failure table is size-bounded, so a client sending many distinct user names
// or addresses cannot grow the process's memory.
func TestVerifierFailureTableIsBounded(t *testing.T) {
	v := lockoutVerifier(t)
	v.keys = 4
	clock := time.Now()
	v.now = func() time.Time { return clock }
	for i := 0; i < 20; i++ {
		clock = clock.Add(time.Second)
		v.recordFailure(v.failureKey(keyAccount, fmt.Sprintf("alice-%d", i)), [32]byte{}, false)
	}
	v.mu.Lock()
	entries := len(v.lock)
	v.mu.Unlock()
	if entries > v.keys {
		t.Errorf("failure table holds %d entries, want at most %d", entries, v.keys)
	}
}

// The cache is size-bounded, so a client sending many distinct credentials cannot
// grow the process's memory.
func TestVerifierCacheIsBounded(t *testing.T) {
	set := testVerifierSet(t)
	v := NewVerifier(set)
	v.size = 4
	for i := 0; i < 20; i++ {
		v.remember(v.cacheKey("alice", fmt.Sprintf("attempt-%d", i)))
	}
	v.mu.Lock()
	entries := len(v.cache)
	v.mu.Unlock()
	if entries > v.size {
		t.Errorf("cache holds %d entries, want at most %d", entries, v.size)
	}
}

// Concurrent requests share one slot without deadlocking, and every request is
// either answered, told the verifier was busy, or locked out: no other outcome is
// possible, and a correct password is never simply refused without a reason.
func TestVerifierUnderConcurrentRequests(t *testing.T) {
	set := testVerifierSet(t)
	v := NewVerifier(set)

	var wg sync.WaitGroup
	var mu sync.Mutex
	var allowed, busy, locked int
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, ok, err := v.Authenticate("192.0.2.10", "alice", "operator-password-0001")
			mu.Lock()
			defer mu.Unlock()
			var lock *LockoutError
			switch {
			case err == nil && ok:
				allowed++
			case errors.Is(err, ErrBusy):
				busy++
			case errors.As(err, &lock):
				locked++
			default:
				t.Errorf("Authenticate = ok %v, err %v", ok, err)
			}
		}()
	}
	wg.Wait()
	if allowed == 0 {
		t.Errorf("every concurrent request was refused: %d busy, %d locked", busy, locked)
	}
}
