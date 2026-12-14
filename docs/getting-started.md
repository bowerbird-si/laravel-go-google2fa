# Getting started

Install `laravel-go-google2fa`, generate your first TOTP secret and provisioning URI, verify a code with replay protection, and protect routes in Laravel for Go.

## Prerequisites

- Go 1.27 or newer.
- Laravel for Go `v0.3.0` if you use the `laravelgoogle2fa` adapter (the root `google2fa` package uses only the Go standard library).

## Install

```shellscript
go get github.com/bowerbird-si/laravel-go-google2fa
```

## Quick start (framework-free core)

Import `github.com/bowerbird-si/laravel-go-google2fa` to generate a 160-bit Base32 secret, build an `otpauth://` provisioning URI, and verify a code with replay protection:

```go
package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/bowerbird-si/laravel-go-google2fa"
)

func main() {
	engine, err := google2fa.New(google2fa.WithWindow(0))
	if err != nil {
		panic(err)
	}
	secret, err := engine.GenerateDefaultSecretKey()
	if err != nil {
		panic(err)
	}
	uri, err := engine.GetQRCodeURL("Example", "Account", secret)
	if err != nil {
		panic(err)
	}
	fmt.Println("Provisioning URI:", strings.HasPrefix(uri, "otpauth://totp/Example:Account?"))

	now := time.Unix(1_700_000_000, 0)
	code, err := engine.OATHTOTPAt(secret, now)
	if err != nil {
		panic(err)
	}
	matched, ok, err := engine.VerifyKeyNewerAt(secret, code, nil, nil, now)
	if err != nil {
		panic(err)
	}
	fmt.Println("Accepted:", ok)

	// Pass the persisted step on the next check to block replays.
	_, ok, err = engine.VerifyKeyNewerAt(secret, code, &matched, nil, now)
	if err != nil {
		panic(err)
	}
	fmt.Println("Replay accepted:", ok)
}
```

The same code is compiled and run in [`example_test.go`](../example_test.go).

## Protect routes in Laravel for Go

1. Implement `Google2FASecret() string` on your `auth.Authenticatable` user model (return `""` when 2FA is not enrolled).
2. Register `laravelgoogle2fa.New()` in `laravel.Options.Packages`.
3. Attach `laravelgoogle2fa.Middleware[User]{}` after `StartSession`, `auth.Session[User]{}`, and `auth.Authenticate{}`.

```go
package main

import (
	"net/http"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-google2fa/laravelgoogle2fa"
)

type User struct {
	ID       string
	Secret   string
	Password string
}

func (u User) AuthIdentifier() string    { return u.ID }
func (u User) AuthPassword() string      { return u.Password }
func (u User) AuthRememberToken() string { return "" }
func (u User) Google2FASecret() string   { return u.Secret }

func options() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{
			laravelgoogle2fa.New(func(cfg *laravelgoogle2fa.Config) {
				cfg.Lifetime = 30
				cfg.ForbidOldPasswords = true
			}),
		},
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.Web.Append(auth.Session[User]{})
		},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				route.Middleware(
					auth.Authenticate{},
					laravelgoogle2fa.Middleware[User]{},
				).Any("/account", func(r *web.Request) *web.Response {
					return web.Text("protected").WithStatus(http.StatusOK)
				})
			},
		},
	}
}
```

Submit `one_time_password` in a JSON, URL-encoded form, or multipart POST body (use a JSON string so leading zeros stay intact). Query parameters are never read as OTP input. For API routes that require an OTP on every request without session storage, attach `laravelgoogle2fa.StatelessMiddleware[User]{}` after your API auth guard.

## Configuration and environment variables

`laravelgoogle2fa.New()` reads these environment variables from `app.Env()` before running your configure callbacks:

| Environment variable | Config field | Default | Meaning |
| --- | --- | --- | --- |
| `OTP_ENABLED` | `Enabled` | `true` | Enable or disable middleware enforcement. |
| `OTP_LIFETIME` | `Lifetime` | `0` | 2FA approval lifetime in whole minutes (`0` = no expiry). |
| `OTP_KEEP_ALIVE` | `KeepAlive` | `true` | Refresh `auth_time` on each request using cached approval. |
| `OTP_THROW_EXCEPTION` | `ThrowExceptions` | `true` | Return `ErrEmptyOneTimePassword` from `RequireOneTimePassword`. |

An unparseable environment value keeps its default (`Enabled` stays `true`) and records an error on `app.Env()`, stopping application boot. Use callbacks in `laravelgoogle2fa.New(...)` to customize `SessionVar`, `OTPInput`, `Window`, `ForbidOldPasswords`, `Algorithm`, `OTPLength`, `KeyRegeneration`, `StripCodeWhitespace`, or `ErrorMessages`.

## Next steps

- Copy complete enrollment, atomic replay prevention, and middleware patterns from the [Cookbook](cookbook.md).
- Review security boundaries and application obligations in [Security](security.md).
- Compare PHP `pragmarx/google2fa-laravel` APIs in [Migrating from PHP](migrating-from-php.md).
- Look up error sentinels and common fixes in [Troubleshooting](troubleshooting.md).
