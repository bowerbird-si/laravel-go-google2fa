package laravelgoogle2fa_test

import (
	"errors"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bowerbird-si/laravel-go-google2fa/laravelgoogle2fa"
	"go.laravel.com/session"
)

const (
	secretA    = "ADUMJO5634NPDEKW"
	secretB    = "GEZDGNBVGY3TQOJQ"
	fixtureNow = 786402000
)

func service(t *testing.T, changes ...func(*laravelgoogle2fa.Config)) *laravelgoogle2fa.Service {
	t.Helper()
	cfg := laravelgoogle2fa.DefaultConfig()
	cfg.Clock = func() time.Time { return time.Unix(fixtureNow, 0) }
	for _, change := range changes {
		change(&cfg)
	}
	svc, err := laravelgoogle2fa.NewService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func currentOTP(t *testing.T, svc *laravelgoogle2fa.Service, secret string) string {
	t.Helper()
	code, err := svc.GetCurrentOTP(secret)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

// TestAuthenticatorBindingAndInvalidation verifies the cached approval's subject and secret checks.
func TestAuthenticatorBindingAndInvalidation(t *testing.T) {
	svc := service(t, func(c *laravelgoogle2fa.Config) {
		c.SessionVar = "otp"
		c.ForbidOldPasswords = true
	})
	store := new(laravelgoogle2fa.MemorySessionStore)
	a := laravelgoogle2fa.Boot(svc, store)
	if a.SessionKey("") != "otp" || a.SessionKey(laravelgoogle2fa.SessionAuthTime) != "otp.auth_time" {
		t.Fatal("incorrect namespace")
	}
	binding, err := a.BindingFor("subject-a", secretA)
	if err != nil || len(binding) != 64 {
		t.Fatalf("binding shape: %d, %v", len(binding), err)
	}
	normalized, err := a.BindingFor("subject-a", strings.ToLower(secretA))
	if err != nil || normalized != binding {
		t.Fatal("binding must use the decoded secret")
	}

	code := currentOTP(t, svc, secretA)
	for _, tc := range []struct {
		name, subject, secret string
		bypass, wantErr       bool
	}{
		{"account switch", "subject-b", secretA, false, false},
		{"secret rotation", "subject-a", secretB, false, false},
		{"unenrollment", "subject-a", "", true, false},
		{"malformed secret", "subject-a", "invalid!", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a.Logout()
			if got, err := a.CheckOTP("subject-a", secretA, code, fixtureNow); got != laravelgoogle2fa.OTPStatusValid || err != nil {
				t.Fatalf("approve: %v, %v", got, err)
			}
			if pass, err := a.TwoFactorAuthStillValid("subject-a", secretA, fixtureNow); !pass || err != nil {
				t.Fatalf("cache: %v, %v", pass, err)
			}
			pass, err := a.CanPassWithoutCheckingOTP(tc.subject, tc.secret, fixtureNow)
			if pass != tc.bypass || (err != nil) != tc.wantErr {
				t.Fatalf("bypass: %v, %v", pass, err)
			}
			assertCleared(t, a, store)
		})
	}

	if err := a.Login("subject-a", secretA, fixtureNow); err != nil {
		t.Fatal(err)
	}
	store.PutUint64(a.SessionKey(laravelgoogle2fa.SessionOTPTimestamp), math.MaxUint64)
	if err := a.Login("subject-b", secretB, fixtureNow); err != nil {
		t.Fatal(err)
	}
	if _, ok := store.GetUint64(a.SessionKey(laravelgoogle2fa.SessionOTPTimestamp)); ok {
		t.Fatal("Login retained the old credential's counter")
	}
	store.Forget(a.SessionKey(laravelgoogle2fa.SessionAuthBinding))
	if pass, err := a.TwoFactorAuthStillValid("subject-b", secretB, fixtureNow); pass || err != nil {
		t.Fatalf("unbound approval: %v, %v", pass, err)
	}
	assertCleared(t, a, store)
}

func assertCleared(t *testing.T, a *laravelgoogle2fa.Authenticator, store laravelgoogle2fa.TwoFactorSession) {
	t.Helper()
	_, passed := store.GetBool(a.SessionKey(laravelgoogle2fa.SessionAuthPassed))
	_, when := store.GetUint64(a.SessionKey(laravelgoogle2fa.SessionAuthTime))
	_, replay := store.GetUint64(a.SessionKey(laravelgoogle2fa.SessionOTPTimestamp))
	_, bound := store.GetString(a.SessionKey(laravelgoogle2fa.SessionAuthBinding))
	if passed || when || replay || bound {
		t.Errorf("stale 2FA state remains: passed=%t time=%t counter=%t binding=%t", passed, when, replay, bound)
	}
}

func assertApprovalExpired(t *testing.T, a *laravelgoogle2fa.Authenticator, store laravelgoogle2fa.TwoFactorSession) {
	t.Helper()
	_, passed := store.GetBool(a.SessionKey(laravelgoogle2fa.SessionAuthPassed))
	_, when := store.GetUint64(a.SessionKey(laravelgoogle2fa.SessionAuthTime))
	_, bound := store.GetString(a.SessionKey(laravelgoogle2fa.SessionAuthBinding))
	if passed || when || !bound {
		t.Errorf("unexpected expired state: passed=%t time=%t binding=%t", passed, when, bound)
	}
}

// TestAuthenticatorLifetime checks missing time, the minute boundary, keep-alive and clock rollback.
func TestAuthenticatorLifetime(t *testing.T) {
	for _, tc := range []struct {
		name                        string
		now                         uint64
		missing, keepAlive, expired bool
	}{
		{name: "missing", now: fixtureNow, missing: true, expired: true},
		{name: "last whole minute", now: fixtureNow + 119},
		{name: "elapsed", now: fixtureNow + 120, expired: true},
		{name: "rollback", now: fixtureNow - 120, expired: true},
		{name: "keep alive", now: fixtureNow + 119, keepAlive: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := service(t, func(c *laravelgoogle2fa.Config) { c.Lifetime = 1; c.KeepAlive = tc.keepAlive })
			store := new(laravelgoogle2fa.MemorySessionStore)
			a := laravelgoogle2fa.Boot(svc, store)
			if err := a.Login("subject", secretA, fixtureNow); err != nil {
				t.Fatal(err)
			}
			key := a.SessionKey(laravelgoogle2fa.SessionAuthTime)
			if tc.missing {
				store.Forget(key)
			}
			pass, err := a.TwoFactorAuthStillValid("subject", secretA, tc.now)
			if pass == tc.expired || err != nil {
				t.Fatalf("cached approval: %v, %v", pass, err)
			}
			if tc.expired {
				assertApprovalExpired(t, a, store)
			} else {
				want := uint64(fixtureNow)
				if tc.keepAlive {
					want = tc.now
				}
				if got, ok := store.GetUint64(key); got != want || !ok {
					t.Fatalf("auth_time: %d, %v; want %d", got, ok, want)
				}
			}
		})
	}
}

// TestAuthenticatorRememberAndChallenges checks the opt-in remember hook and OTP outcomes.
func TestAuthenticatorRememberAndChallenges(t *testing.T) {
	svc := service(t)
	store := new(laravelgoogle2fa.MemorySessionStore)
	a := laravelgoogle2fa.Boot(svc, store)
	user := fixtureUser{id: "subject", secret: secretA}
	if a.IsActivated("") || !a.IsActivated(user.secret) {
		t.Fatal("incorrect enrollment result")
	}
	if ok, err := a.LoginViaRememberUser(false, user, fixtureNow); ok || err != nil {
		t.Fatalf("unexpected remember approval: %v, %v", ok, err)
	}
	assertCleared(t, a, store)
	if ok, err := a.LoginViaRememberUser(true, user, fixtureNow); !ok || err != nil {
		t.Fatalf("remember approval: %v, %v", ok, err)
	}
	if pass, err := a.IsAuthenticated(laravelgoogle2fa.UserSubject(user), user.secret, "", fixtureNow); !pass || err != nil {
		t.Fatalf("remember binding was not honored: %v, %v", pass, err)
	}
	if ok, err := a.LoginViaRemember(true, user.id, "invalid!", fixtureNow); ok || err == nil {
		t.Fatalf("malformed remember credential: %v, %v", ok, err)
	}
	assertCleared(t, a, store)
	if _, err := a.RequireOneTimePassword(""); !errors.Is(err, laravelgoogle2fa.ErrEmptyOneTimePassword) {
		t.Fatalf("missing OTP: %v", err)
	}
	if code, err := a.RequireOneTimePassword("0"); code != "0" || err != nil {
		t.Fatalf("nonempty OTP: %q, %v", code, err)
	}
	for _, tc := range []struct {
		get    bool
		otp    laravelgoogle2fa.OTPStatus
		status int
	}{
		{true, laravelgoogle2fa.OTPStatusEmpty, 200}, {false, laravelgoogle2fa.OTPStatusValid, 200},
		{false, laravelgoogle2fa.OTPStatusEmpty, 400}, {false, laravelgoogle2fa.OTPStatusInvalid, 422},
	} {
		if got := a.MakeChallengeStatus(tc.get, tc.otp); got != tc.status || a.ErrorMessageForStatus(got) == "" {
			t.Fatalf("challenge for %+v: %d", tc, got)
		}
	}
	disabled := service(t, func(c *laravelgoogle2fa.Config) { c.Enabled = false; c.ThrowExceptions = false })
	a = laravelgoogle2fa.Boot(disabled, store)
	if code, err := a.RequireOneTimePassword(""); code != "" || err != nil {
		t.Fatalf("disabled exception: %q, %v", code, err)
	}
	if pass, err := a.IsAuthenticated(user.id, user.secret, "", fixtureNow); !pass || err != nil {
		t.Fatalf("disabled enforcement: %v, %v", pass, err)
	}
}

// TestAuthenticatorReplay races independent authenticators using the same store.
func TestAuthenticatorReplay(t *testing.T) {
	svc := service(t, func(c *laravelgoogle2fa.Config) { c.ForbidOldPasswords = true })
	store := new(laravelgoogle2fa.MemorySessionStore)
	code := currentOTP(t, svc, secretA)
	var accepted atomic.Int32
	var workers sync.WaitGroup
	for range 32 {
		workers.Go(func() {
			a := laravelgoogle2fa.Boot(svc, store)
			status, err := a.CheckOTP("subject", secretA, code, fixtureNow)
			if err != nil {
				t.Error(err)
			}
			if status == laravelgoogle2fa.OTPStatusValid {
				accepted.Add(1)
			}
		})
	}
	workers.Wait()
	if got := accepted.Load(); got != 1 {
		t.Fatalf("accepted %d concurrent submissions, want 1", got)
	}
	a := laravelgoogle2fa.BootStateless(svc, store)
	if !a.IsStateless() {
		t.Fatal("expected stateless mode")
	}
	if pass, err := a.IsAuthenticated("subject", secretA, "", fixtureNow); pass || err != nil {
		t.Fatalf("stateless middleware reused approval: %v, %v", pass, err)
	}
	for range 2 {
		if status, err := a.CheckOTP("subject", secretA, code, fixtureNow); status != laravelgoogle2fa.OTPStatusValid || err != nil {
			t.Fatalf("stateless verification: %v, %v", status, err)
		}
	}
	a.SetStateless(false)
	if status, err := a.CheckOTP("subject", secretA, code, fixtureNow); status != laravelgoogle2fa.OTPStatusInvalid || err != nil {
		t.Fatalf("session accepted replay: %v, %v", status, err)
	}
	future := time.Unix(fixtureNow+30, 0)
	next, err := svc.Google2FA().OATHTOTPAt(secretA, future)
	if err != nil {
		t.Fatal(err)
	}
	if status, err := a.CheckOTP("subject", secretA, next, uint64(future.Unix())); status != laravelgoogle2fa.OTPStatusValid || err != nil {
		t.Fatalf("session rejected the next step: %v, %v", status, err)
	}
}

// TestLaravelSessionStoreUint64RoundTrip verifies precision across session serialization.
func TestLaravelSessionStoreUint64RoundTrip(t *testing.T) {
	s := session.New("", nil)
	store := laravelgoogle2fa.NewLaravelSessionStore(s)
	values := map[string]uint64{"otp.time": fixtureNow, "otp.large": 1<<53 + 1, "otp.max": math.MaxUint64}
	for key, value := range values {
		store.PutUint64(key, value)
		if got, ok := store.GetUint64(key); got != value || !ok {
			t.Errorf("before serialization %s = %d, %v; want %d", key, got, ok, value)
		}
	}
	store = laravelgoogle2fa.NewLaravelSessionStore(session.New(s.ID(), s.Encode()))
	for key, want := range values {
		if got, ok := store.GetUint64(key); got != want || !ok {
			t.Errorf("after serialization %s = %d, %v; want %d", key, got, ok, want)
		}
		if store.AdvanceUint64IfGreater(key, want) {
			t.Errorf("accepted equal counter for %s", key)
		}
	}
}

// TestLaravelSessionStoreConcurrentAdvance races wrappers around the same handle.
func TestLaravelSessionStoreConcurrentAdvance(t *testing.T) {
	s := session.New("", nil)
	var workers sync.WaitGroup
	var advanced atomic.Int32
	for range 32 {
		workers.Go(func() {
			if laravelgoogle2fa.NewLaravelSessionStore(s).AdvanceUint64IfGreater("otp.last", 0) {
				advanced.Add(1)
			}
		})
	}
	workers.Wait()
	if got := advanced.Load(); got != 1 {
		t.Fatalf("initial step zero advanced %d times, want 1", got)
	}
	store := laravelgoogle2fa.NewLaravelSessionStore(s)
	if !store.AdvanceUint64IfGreater("otp.last", math.MaxUint64) || store.AdvanceUint64IfGreater("otp.last", 1) {
		t.Fatal("counter advancement did not preserve the maximum uint64")
	}
}

// TestAuthenticatorExpiryPreservesReplayCounter verifies that lifetime expiry and
// missing auth_time expire approval without discarding the consumed step counter.
func TestAuthenticatorExpiryPreservesReplayCounter(t *testing.T) {
	for _, tc := range []struct {
		name    string
		missing bool
		now     uint64
	}{
		{name: "elapsed lifetime within wide window", now: fixtureNow + 120},
		{name: "missing auth_time", missing: true, now: fixtureNow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := service(t, func(c *laravelgoogle2fa.Config) {
				c.Lifetime = 1
				c.Window = 6
				c.ForbidOldPasswords = true
			})
			store := new(laravelgoogle2fa.MemorySessionStore)
			a := laravelgoogle2fa.Boot(svc, store)

			consumedCode := currentOTP(t, svc, secretA)
			if status, err := a.CheckOTP("subject", secretA, consumedCode, fixtureNow); status != laravelgoogle2fa.OTPStatusValid || err != nil {
				t.Fatalf("initial CheckOTP: %v, %v", status, err)
			}
			if tc.missing {
				store.Forget(a.SessionKey(laravelgoogle2fa.SessionAuthTime))
			}

			// Trigger expiry.
			if valid, err := a.TwoFactorAuthStillValid("subject", secretA, tc.now); valid || err != nil {
				t.Fatalf("expected expiry: valid=%v err=%v", valid, err)
			}
			assertApprovalExpired(t, a, store)
			if _, ok := store.GetUint64(a.SessionKey(laravelgoogle2fa.SessionOTPTimestamp)); !ok {
				t.Fatal("approval expiry erased otp_timestamp")
			}

			// Re-submitting the already-consumed step (still inside window=6) must fail.
			if status, err := a.CheckOTP("subject", secretA, consumedCode, tc.now); status != laravelgoogle2fa.OTPStatusInvalid || err != nil {
				t.Fatalf("replayed consumed step after expiry: %v, %v", status, err)
			}

			// Submitting a strictly newer step succeeds and re-approves the session.
			newerCode, err := svc.Google2FA().OATHTOTPAtUnix(secretA, int64(fixtureNow+30))
			if err != nil {
				t.Fatal(err)
			}
			if status, err := a.CheckOTP("subject", secretA, newerCode, tc.now); status != laravelgoogle2fa.OTPStatusValid || err != nil {
				t.Fatalf("newer step after expiry: %v, %v", status, err)
			}
		})
	}
}

// TestSessionStoreRejectsCorruptCounters verifies that malformed, wrong-typed,
// overflowing, or imprecise stored counters fail closed instead of looking absent.
func TestSessionStoreRejectsCorruptCounters(t *testing.T) {
	const key = "google2fa.otp_timestamp"

	// LaravelSessionStore corrupt values fail closed.
	for _, tc := range []struct {
		name  string
		value any
	}{
		{"malformed string", "not-a-number"},
		{"negative string", "-5"},
		{"overflow string", "18446744073709551616"},
		{"fractional float", 12.5},
		{"negative float", -1.0},
		{"imprecise float above 2^53", float64(uint64(1)<<53 + 2)},
		{"boolean", true},
		{"explicit nil", nil},
		{"object", map[string]any{"step": 1}},
	} {
		t.Run("laravel/"+tc.name, func(t *testing.T) {
			s := session.New("", nil)
			s.Put(key, tc.value)
			store := laravelgoogle2fa.NewLaravelSessionStore(s)
			if _, ok := store.GetUint64(key); ok {
				t.Fatalf("GetUint64 accepted corrupt value %#v", tc.value)
			}
			if store.AdvanceUint64IfGreater(key, 999) {
				t.Fatalf("AdvanceUint64IfGreater overwrote corrupt value %#v", tc.value)
			}
			svc := service(t, func(c *laravelgoogle2fa.Config) { c.ForbidOldPasswords = true })
			a := laravelgoogle2fa.Boot(svc, store)
			code := currentOTP(t, svc, secretA)
			if _, ok, err := a.VerifyGoogle2FA(secretA, code, fixtureNow); ok || !errors.Is(err, laravelgoogle2fa.ErrCorruptSessionCounter) {
				t.Fatalf("VerifyGoogle2FA got (%v, %v), want ErrCorruptSessionCounter", ok, err)
			}
			if status, err := a.CheckOTP("subject", secretA, code, fixtureNow); status != laravelgoogle2fa.OTPStatusInvalid || !errors.Is(err, laravelgoogle2fa.ErrCorruptSessionCounter) {
				t.Fatalf("CheckOTP got (%v, %v), want ErrCorruptSessionCounter", status, err)
			}
		})
	}

	// Legacy exact JSON integer (<= 2^53) in LaravelSessionStore migrates cleanly.
	s := session.New("", nil)
	s.Put(key, float64(42))
	lstore := laravelgoogle2fa.NewLaravelSessionStore(s)
	if got, ok := lstore.GetUint64(key); !ok || got != 42 {
		t.Fatalf("legacy exact integer = (%d, %v), want (42, true)", got, ok)
	}
	if lstore.AdvanceUint64IfGreater(key, 42) {
		t.Fatal("legacy counter accepted equal step")
	}
	if !lstore.AdvanceUint64IfGreater(key, 43) {
		t.Fatal("legacy counter rejected strictly greater step")
	}
	if raw, ok := lstore.GetString(key); !ok || raw != "43" {
		t.Fatalf("migrated counter = (%q, %v), want (\"43\", true)", raw, ok)
	}

	// MemorySessionStore wrong-typed entry fails closed.
	mstore := new(laravelgoogle2fa.MemorySessionStore)
	mstore.PutString(key, "100")
	if mstore.AdvanceUint64IfGreater(key, 200) {
		t.Fatal("MemorySessionStore overwrote string entry as absent counter")
	}
	svc := service(t, func(c *laravelgoogle2fa.Config) { c.ForbidOldPasswords = true })
	a := laravelgoogle2fa.Boot(svc, mstore)
	if status, err := a.CheckOTP("subject", secretA, currentOTP(t, svc, secretA), fixtureNow); status != laravelgoogle2fa.OTPStatusInvalid || !errors.Is(err, laravelgoogle2fa.ErrCorruptSessionCounter) {
		t.Fatalf("MemorySessionStore CheckOTP got (%v, %v), want ErrCorruptSessionCounter", status, err)
	}
}

// TestAuthenticatorUninitializedAndNilGuards verifies that zero-value services,
// nil stores, empty subjects, and typed-nil users fail closed.
func TestAuthenticatorUninitializedAndNilGuards(t *testing.T) {
	store := new(laravelgoogle2fa.MemorySessionStore)
	zeroSvc := &laravelgoogle2fa.Service{}
	code := currentOTP(t, service(t), secretA)

	var typedNilMem *laravelgoogle2fa.MemorySessionStore
	var typedNilLaravel *laravelgoogle2fa.LaravelSessionStore
	disabledSvc := service(t, func(c *laravelgoogle2fa.Config) { c.Enabled = false })

	for _, tc := range []struct {
		name string
		auth *laravelgoogle2fa.Authenticator
		want error
	}{
		{"zero Service stateful", laravelgoogle2fa.Boot(zeroSvc, store), laravelgoogle2fa.ErrUninitializedService},
		{"zero Service stateless", laravelgoogle2fa.BootStateless(zeroSvc), laravelgoogle2fa.ErrUninitializedService},
		{"nil Service", laravelgoogle2fa.Boot(nil, store), laravelgoogle2fa.ErrUninitializedService},
		{"nil stateful store", laravelgoogle2fa.Boot(service(t), nil), laravelgoogle2fa.ErrNilSession},
		{"typed-nil MemorySessionStore", laravelgoogle2fa.Boot(service(t), typedNilMem), laravelgoogle2fa.ErrNilSession},
		{"typed-nil LaravelSessionStore", laravelgoogle2fa.Boot(service(t), typedNilLaravel), laravelgoogle2fa.ErrNilSession},
		{"LaravelSessionStore wrapping nil session", laravelgoogle2fa.Boot(service(t), laravelgoogle2fa.NewLaravelSessionStore(nil)), laravelgoogle2fa.ErrNilSession},
		{"typed-nil store with disabled service", laravelgoogle2fa.Boot(disabledSvc, typedNilMem), laravelgoogle2fa.ErrNilSession},
		{"nil-session store with disabled service", laravelgoogle2fa.Boot(disabledSvc, laravelgoogle2fa.NewLaravelSessionStore(nil)), laravelgoogle2fa.ErrNilSession},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.auth.Logout()
			if pass, err := tc.auth.IsAuthenticated("subject", secretA, code, fixtureNow); pass || !errors.Is(err, tc.want) {
				t.Fatalf("IsAuthenticated got (%v, %v), want (false, %v)", pass, err, tc.want)
			}
			if pass, err := tc.auth.CanPassWithoutCheckingOTP("subject", secretA, fixtureNow); pass || !errors.Is(err, tc.want) {
				t.Fatalf("CanPassWithoutCheckingOTP got (%v, %v), want (false, %v)", pass, err, tc.want)
			}
			if status, err := tc.auth.CheckOTP("subject", secretA, code, fixtureNow); status != laravelgoogle2fa.OTPStatusInvalid || !errors.Is(err, tc.want) {
				t.Fatalf("CheckOTP got (%v, %v), want (invalid, %v)", status, err, tc.want)
			}
			if !tc.auth.PasswordExpired(fixtureNow) {
				t.Fatal("PasswordExpired should fail closed")
			}
		})
	}

	// Empty subject fails closed.
	a := laravelgoogle2fa.Boot(service(t), store)
	if err := a.Login("", secretA, fixtureNow); !errors.Is(err, laravelgoogle2fa.ErrEmptySubject) {
		t.Fatalf("Login empty subject = %v, want ErrEmptySubject", err)
	}
	if status, err := a.CheckOTP("", secretA, code, fixtureNow); status != laravelgoogle2fa.OTPStatusInvalid || !errors.Is(err, laravelgoogle2fa.ErrEmptySubject) {
		t.Fatalf("CheckOTP empty subject = (%v, %v), want ErrEmptySubject", status, err)
	}

	// Typed-nil user clears stale approval without panicking.
	if err := a.Login("subject", secretA, fixtureNow); err != nil {
		t.Fatal(err)
	}
	var typedNil *fixtureUser
	if ok, err := a.LoginViaRememberUser(true, typedNil, fixtureNow); ok || err != nil {
		t.Fatalf("LoginViaRememberUser(typedNil) = (%v, %v), want (false, nil)", ok, err)
	}
	assertCleared(t, a, store)
}

func TestSharedSessionLifecycle(t *testing.T) {
	svc := service(t, func(c *laravelgoogle2fa.Config) { c.Lifetime = 1 })
	handle := session.New("", nil)
	boot := func() *laravelgoogle2fa.Authenticator {
		return laravelgoogle2fa.Boot(svc, laravelgoogle2fa.NewLaravelSessionStore(handle))
	}
	if err := boot().Login("first", secretA, fixtureNow); err != nil {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	for i := range 32 {
		workers.Go(func() {
			a := boot()
			switch i % 4 {
			case 0:
				a.Logout()
			case 1:
				if _, err := a.TwoFactorAuthStillValid("first", secretA, fixtureNow+120); err != nil {
					t.Error(err)
				}
			case 2:
				if err := a.Login("first", secretB, fixtureNow); err != nil {
					t.Error(err)
				}
			case 3:
				if valid, err := a.TwoFactorAuthStillValid("second", secretB, fixtureNow); valid || err != nil {
					t.Errorf("unrelated subject: %v %v", valid, err)
				}
			}
		})
	}
	workers.Wait()
	a := boot()
	a.Logout()
	for _, secret := range []string{secretA, secretB} {
		if valid, err := a.TwoFactorAuthStillValid("first", secret, fixtureNow); valid || err != nil {
			t.Fatalf("after logout: %v %v", valid, err)
		}
	}
}
