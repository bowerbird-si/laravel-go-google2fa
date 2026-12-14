# Cookbook

End-to-end recipes for TOTP enrollment with QR codes, database-backed replay prevention, custom middleware challenges, stateless APIs, remember-me binding, and tests.

Every Go recipe below is compile-checked and exercised in [`laravelgoogle2fa/cookbook_test.go`](../laravelgoogle2fa/cookbook_test.go).

## 1. Enroll a user and build a QR provisioning URI

**Goal:** Generate a 160-bit Base32 secret, produce an `otpauth://` URI for [`laravel-go-qrcode`](https://oss.bowerbird.si/go-qrcode/), and verify one live code before activating 2FA on the account.

```go
package enrollment

import (
	"github.com/bowerbird-si/laravel-go-google2fa/laravelgoogle2fa"
)

func StartEnrollment(svc *laravelgoogle2fa.Service, accountLabel string) (secret, uri string, err error) {
	// 32 Base32 chars = 160 bits of crypto/rand entropy.
	secret, err = svc.GenerateDefaultSecretKey()
	if err != nil {
		return "", "", err
	}
	uri, err = svc.GetQRCodeURL("Acme Corp", accountLabel, secret)
	if err != nil {
		return "", "", err
	}
	// Pass uri to laravel-go-qrcode to render an SVG or PNG; never log secret or uri.
	return secret, uri, nil
}

func ConfirmEnrollment(svc *laravelgoogle2fa.Service, pendingSecret, submittedCode string) (uint64, bool, error) {
	// Return the matched time-step counter to persist alongside the encrypted secret
	// so the enrollment code itself cannot be replayed on first login.
	return svc.VerifyKeyNewer(pendingSecret, submittedCode, nil, nil)
}
```

**How it works and pitfalls:**
- Do not replace an existing 2FA secret until `ConfirmEnrollment` returns `ok == true`; otherwise an abandoned setup locks the user out.
- Encrypt `pendingSecret` at rest before writing it to your database, and persist the returned step counter atomically alongside it.

## 2. Database-backed atomic replay prevention across concurrent requests

**Goal:** Ensure each TOTP code is accepted at most once across all browser sessions, workers, and concurrent HTTP requests by persisting the matched step returned by `VerifyKeyNewer`.

```go
package replay

import (
	"github.com/bowerbird-si/laravel-go-google2fa/laravelgoogle2fa"
)

// VerifyOnce verifies code strictly newer than lastUsedCounter and commits the
// matched counter through an atomic conditional store update.
func VerifyOnce(
	svc *laravelgoogle2fa.Service,
	secret string,
	code string,
	lastUsedCounter *uint64,
	atomicAdvance func(newCounter uint64) (bool, error),
) (bool, error) {
	matched, ok, err := svc.VerifyKeyNewer(secret, code, lastUsedCounter, nil)
	if err != nil || !ok {
		return false, err
	}

	// Execute an atomic conditional SQL update, for example:
	//   UPDATE users SET totp_last_counter = $1
	//   WHERE id = $2
	//     AND totp_secret_version = $3
	//     AND (totp_last_counter IS NULL OR totp_last_counter < $1)
	// Return true only when RowsAffected() == 1.
	return atomicAdvance(matched)
}
```

**How it works and pitfalls:**
- Session-level `ForbidOldPasswords` serializes counter updates on one shared session handle, while standard HTTP session drivers load and save independent snapshots per request. An atomic database `UPDATE` conditioned on the user ID, credential version, and `totp_last_counter < $1` enforces single use per matched time step across parallel requests and separate sessions, and invalidates in-flight claims if the secret rotates.

## 3. Custom `OnChallenge` responder for browser and JSON routes

**Goal:** Render an HTML challenge response for browser `GET` requests while returning structured JSON payloads (`400` empty, `422` invalid) with `Cache-Control: no-store` for API clients.

```go
package routes

import (
	"html"

	"go.laravel.com/auth"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-google2fa/laravelgoogle2fa"
)

func MountProtected[U laravelgoogle2fa.TwoFactorUser](route *routing.Router, show web.Handler) {
	guard := laravelgoogle2fa.Middleware[U]{
		OnChallenge: func(r *web.Request, ctx laravelgoogle2fa.ChallengeContext) *web.Response {
			if ctx.WantsJSON {
				return web.JSON(map[string]any{
					"status":  ctx.OTPStatus,
					"message": ctx.Message,
				}).WithStatus(ctx.Status).WithHeader("Cache-Control", "no-store")
			}

			body := `<form method="post"><input type="hidden" name="_token" value="` +
				html.EscapeString(r.Session().Token()) + `"><p>` +
				html.EscapeString(ctx.Message) +
				`</p><input name="one_time_password" inputmode="numeric" autocomplete="one-time-code"></form>`
			return web.HTML(body).
				WithStatus(ctx.Status).
				WithHeader("Cache-Control", "no-store")
		},
	}

	route.Middleware(auth.Authenticate{}, guard).Any("/settings/security", show)
}
```

**Status codes passed in `ChallengeContext`:**
- `GET` request (whether OTP is empty or invalid) -> `200 OK`, so browser challenge forms render cleanly.
- Non-`GET` request with an empty or missing OTP -> `400 Bad Request` (`OTPStatusEmpty`, `CannotBeEmpty` message).
- Non-`GET` request with a wrong OTP -> `422 Unprocessable Entity` (`OTPStatusInvalid`, `WrongOTP` message).

Always include `Cache-Control: no-store` on custom challenge responses so proxies and browsers do not cache 2FA prompts or error states.

## 4. Stateless per-request OTP protection for high-risk API endpoints

**Goal:** Require a fresh TOTP code in the JSON or form POST body on every sensitive API call (such as key revocation or payouts), even if a browser session already passed 2FA.

```go
package api

import (
	"go.laravel.com/auth"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-google2fa/laravelgoogle2fa"
)

func MountStateless[U laravelgoogle2fa.TwoFactorUser](
	route *routing.Router,
	guard func(r *web.Request) (*U, error),
	handler web.Handler,
) {
	route.Middleware(
		auth.Via(guard),
		laravelgoogle2fa.StatelessMiddleware[U]{},
	).Post("/api/keys/revoke-all", handler)
}
```

Callers pass the OTP in the request body as a string (never in the query string):

```shellscript
curl -X POST https://app.example.com/api/keys/revoke-all \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json' \
  -d '{"one_time_password":"123456"}'
```

**How it works and pitfalls:**
- `StatelessMiddleware` ignores session storage, so `ForbidOldPasswords` does not apply in stateless mode: each request is checked against the currently eligible window steps without recording previously used codes. When an API endpoint requires single-use replay protection, persist the matched step atomically on the user credential record as shown in Recipe 2.

## 5. Remember-me login binding with `LoginViaRememberUser`

**Goal:** When your application restores a session from a remember-me cookie and policy allows skipping a fresh 2FA prompt, record a session approval using the exact same `(user, secret)` binding that `Middleware` verifies.

```go
package remember

import (
	"github.com/bowerbird-si/laravel-go-google2fa/laravelgoogle2fa"
)

func MarkRememberedSession(
	svc *laravelgoogle2fa.Service,
	store laravelgoogle2fa.TwoFactorSession,
	user laravelgoogle2fa.TwoFactorUser,
	viaRemember bool,
	nowUnixSecs uint64,
) (bool, error) {
	a := laravelgoogle2fa.Boot(svc, store)
	return a.LoginViaRememberUser(viaRemember, user, nowUnixSecs)
}
```

**How it works:**
- `LoginViaRememberUser` computes the SHA-256 `google2fa.auth_binding` from `UserSubject(user)` and the decoded secret. Switching accounts, rotating the secret, or unenrolling clears the approval on the next middleware check.

## 6. Deterministic tests with `WithClock` and `MemorySessionStore`

**Goal:** Test TOTP generation, verification windows, lifetime expiration, `KeepAlive`, and `ForbidOldPasswords` without wall-clock sleeps.

```go
package lifecycle_test

import (
	"testing"
	"time"

	"github.com/bowerbird-si/laravel-go-google2fa/laravelgoogle2fa"
)

func TestSessionLifecycle(t *testing.T) {
	const secret = "ADUMJO5634NPDEKW"
	const now uint64 = 786_402_000

	cfg := laravelgoogle2fa.DefaultConfig()
	cfg.Lifetime = 1
	cfg.KeepAlive = true
	cfg.ForbidOldPasswords = true
	cfg.Clock = func() time.Time { return time.Unix(int64(now), 0) }

	svc, err := laravelgoogle2fa.NewService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	store := new(laravelgoogle2fa.MemorySessionStore)
	a := laravelgoogle2fa.Boot(svc, store)

	code, err := svc.GetCurrentOTP(secret)
	if err != nil {
		t.Fatal(err)
	}
	status, err := a.CheckOTP("user-1", secret, code, now)
	if err != nil || status != laravelgoogle2fa.OTPStatusValid {
		t.Fatalf("got (%v, %v), want (valid, nil)", status, err)
	}
	if ok, err := a.IsAuthenticated("user-1", secret, "", now+30); err != nil || !ok {
		t.Fatalf("expected active session: ok=%v err=%v", ok, err)
	}
	// Replaying the same step is rejected while ForbidOldPasswords is enabled.
	if _, ok, err := a.VerifyGoogle2FA(secret, code, now); err != nil || ok {
		t.Fatalf("expected replay rejection: ok=%v err=%v", ok, err)
	}
	// Advancing past the 1-minute lifetime expires and clears the 2FA session.
	if ok, err := a.IsAuthenticated("user-1", secret, "", now+30+180); err != nil || ok {
		t.Fatalf("expected expiry: ok=%v err=%v", ok, err)
	}
}
```
