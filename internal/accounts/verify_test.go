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

// A success is reused for its TTL, so a browser's repeated reads do not re-hash.
// Replacing the stored hash proves the cache is what answered: an uncached
// verification would have refused the password.
func TestVerifierReusesASuccessfulVerification(t *testing.T) {
	set := testVerifierSet(t)
	v := NewVerifier(set)
	if acct, ok, err := v.Authenticate("alice", "operator-password-0001"); err != nil || !ok || acct.Role != RoleAdmin {
		t.Fatalf("first Authenticate = %+v, ok %v, err %v", acct, ok, err)
	}

	other, err := hashPassword("another-operator-password", 1000)
	if err != nil {
		t.Fatalf("hashPassword: %v", err)
	}
	set.byName["alice"] = Account{Username: "alice", Role: RoleAdmin, PasswordHash: other}

	if _, ok, err := v.Authenticate("alice", "operator-password-0001"); err != nil || !ok {
		t.Fatalf("second Authenticate = ok %v, err %v, want the reuse of the first", ok, err)
	}
	// The cache is keyed on the credentials, not on the user name: another
	// password for the same account is still refused.
	if _, ok, err := v.Authenticate("alice", "operator-password-0002"); ok || err != nil {
		t.Errorf("a reused success authorised a different password: ok %v, err %v", ok, err)
	}
}

// A cached success is not permanent: past its TTL the password is hashed again,
// which is how a changed account file takes effect on the next request.
func TestVerifierForgetsASuccessAfterItsTTL(t *testing.T) {
	set := testVerifierSet(t)
	v := NewVerifier(set)
	if _, ok, err := v.Authenticate("alice", "operator-password-0001"); err != nil || !ok {
		t.Fatalf("first Authenticate = ok %v, err %v", ok, err)
	}

	other, err := hashPassword("another-operator-password", 1000)
	if err != nil {
		t.Fatalf("hashPassword: %v", err)
	}
	set.byName["alice"] = Account{Username: "alice", Role: RoleAdmin, PasswordHash: other}

	base := time.Now()
	v.now = func() time.Time { return base.Add(VerifyTTL + time.Second) }
	if _, ok, err := v.Authenticate("alice", "operator-password-0001"); ok || err != nil {
		t.Errorf("a verification was reused past its TTL: ok %v, err %v", ok, err)
	}
}

// A failure is never remembered: the next attempt hashes again, so a lockout or
// a failure count could be added later without the cache hiding attempts.
func TestVerifierDoesNotRememberAFailure(t *testing.T) {
	set := testVerifierSet(t)
	v := NewVerifier(set)
	for i := 0; i < 2; i++ {
		if _, ok, err := v.Authenticate("alice", "wrong-operator-password"); ok || err != nil {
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
	acct, ok, err := v.Authenticate("alice", "operator-password-0001")
	if !errors.Is(err, ErrBusy) {
		t.Fatalf("Authenticate error = %v, want ErrBusy", err)
	}
	if ok || acct.Username != "" {
		t.Errorf("a busy verifier returned %+v, ok %v", acct, ok)
	}

	// With the slot free the same credentials are answered normally, which shows
	// the refusal was about capacity and not about the password.
	<-v.slot
	if _, ok, err := v.Authenticate("alice", "operator-password-0001"); err != nil || !ok {
		t.Fatalf("Authenticate after the slot was freed = ok %v, err %v", ok, err)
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
// either answered or told the verifier was busy.
func TestVerifierUnderConcurrentRequests(t *testing.T) {
	set := testVerifierSet(t)
	v := NewVerifier(set)

	var wg sync.WaitGroup
	var mu sync.Mutex
	var allowed, busy int
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, ok, err := v.Authenticate("alice", "operator-password-0001")
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err != nil && !errors.Is(err, ErrBusy):
				t.Errorf("Authenticate: %v", err)
			case err != nil:
				busy++
			case ok:
				allowed++
			default:
				t.Error("a correct password was refused")
			}
		}()
	}
	wg.Wait()
	if allowed == 0 {
		t.Errorf("every concurrent request was refused: %d busy", busy)
	}
}
