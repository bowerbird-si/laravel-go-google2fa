# laravel-go-google2fa

<!-- kit:badges -->
[![CI](https://img.shields.io/github/actions/workflow/status/bowerbird-si/laravel-go-google2fa/ci.yml?branch=main&style=flat&logo=githubactions&logoColor=white&label=CI)](https://github.com/bowerbird-si/laravel-go-google2fa/actions/workflows/ci.yml) [![status: alpha](https://img.shields.io/badge/status-alpha-orange?style=flat)](#status-and-licence) [![Go reference](https://img.shields.io/badge/pkg.go.dev-reference-blue?style=flat&logo=go)](https://pkg.go.dev/github.com/bowerbird-si/laravel-go-google2fa) [![docs](https://img.shields.io/badge/docs-guide-blue?style=flat&logo=readthedocs)](https://oss.bowerbird.si/go-google2fa/) [![PHP parity: full](https://img.shields.io/badge/parity-full%20%C2%B7%2096%20fixtures-brightgreen?style=flat&logo=php)](#php-parity) [![Go 1.27](https://img.shields.io/badge/Go-1.27-blue?style=flat&logo=go)](#compatibility) [![Licence: MIT](https://img.shields.io/badge/licence-MIT-blue?style=flat)](LICENSE) [![Discord](https://img.shields.io/badge/community-Discord-5865F2?style=flat&logo=discord)](https://bowerbird.si/community)
<!-- /kit:badges -->

Go port of [`pragmarx/google2fa-laravel`](https://github.com/antonioribeiro/google2fa-laravel): RFC 6238 TOTP and RFC 4226 HOTP two-factor authentication for Go and Laravel for Go.

It aims to produce the same output as the PHP package on Laravel for Go, and is tested against fixtures
that PHP itself generates.

**Status:** alpha (`0.1.0`), active development.

## Quick start

```sh
go get github.com/bowerbird-si/laravel-go-google2fa
```

```go
package google2fa_test

import (
	"fmt"
	"strings"
	"time"

	"github.com/bowerbird-si/laravel-go-google2fa"
)

func Example() {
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

	// In an application the authenticator app supplies the code.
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

	// Persist matched atomically with the credential before granting access.
	_, ok, err = engine.VerifyKeyNewerAt(secret, code, &matched, nil, now)
	if err != nil {
		panic(err)
	}
	fmt.Println("Replay accepted:", ok)

	// Output:
	// Provisioning URI: true
	// Accepted: true
	// Replay accepted: false
}
```

The same code is in [`example_test.go`](example_test.go); CI compiles it, and runs it when it has an `// Output:` line.

## PHP parity

<!-- kit:parity -->
Follows [pragmarx/google2fa-laravel](https://github.com/antonioribeiro/google2fa-laravel) 3.0.1 (commit `d885bb5bca8b`).

| Parity level | Abilities | Covered | Diverged | Planned | PHP fixtures | Last verified |
| --- | --- | --- | --- | --- | --- | --- |
| full | 15 | 10 | 5 | 0 | 96 | 2026-12-14 |

Every ability is listed in [`parity.toml`](https://github.com/bowerbird-si/laravel-go-google2fa/blob/main/parity.toml), with the tests that cover it or the reason it differs.
<!-- /kit:parity -->

## Differences from PHP

- `GetQRCodeURL` returns the enrollment URI. Pass it to a QR encoder for image rendering.
- Go checks Base32 bounds and trailing bits, caps the window and digit count, and requires a positive period. It encodes a raw `"0"` prefix, supports full 64-bit counters and rejects negative Unix timestamps. Provisioning validates the secret, uppercases it and rejects control characters in labels.
- `VerifyKeyNewer` returns `(counter, ok, err)`, including a counter on the first successful verification.
- The Laravel for Go adapter resolves the service from the application context and reads the secret from a typed user method. Customize challenges with `OnChallenge` and call the remember-me helper explicitly when your policy permits it.
- Session approval is bound to the account and current secret. Finite lifetimes require a stored approval time. Stateful verification requires an active session, and OTP submissions come from the request body.

## Installation and configuration

See the [guide](https://github.com/bowerbird-si/laravel-go-google2fa/blob/main/docs/index.md).

## Compatibility

<!-- kit:compatibility -->
| Module | Framework | Lowest supported | Latest tested | Go |
| --- | --- | --- | --- | --- |
| `github.com/bowerbird-si/laravel-go-google2fa` | `go.laravel.com` v0.4.0 | v0.4.0 | v0.4.0 | 1.27 |
<!-- /kit:compatibility -->

<!-- kit:counts -->
39 tests · 96 PHP fixtures · 4 fuzz targets (counted by `kit readme`)
<!-- /kit:counts -->

<!-- kit:related -->
## Related packages

- [`laravel-rust-google2fa`](https://github.com/bowerbird-si/laravel-rust-google2fa): the Rust version of this package.
- [`laravel-go-qrcode`](https://github.com/bowerbird-si/laravel-go-qrcode) ([docs](https://oss.bowerbird.si/go-qrcode/)): render otpauth:// provisioning URIs as SVG or PNG QR codes.
<!-- /kit:related -->

## Contributing

Issues and pull requests are welcome, of any size: bug reports, failing test cases, docs fixes, new
features. Contributions written with AI coding agents are welcome too; please say what you checked. Run
`scripts/kit ci` before opening a pull request, and see [CONTRIBUTING.md](CONTRIBUTING.md). If you aren't
sure, open an issue first.

## Credits

Based on [pragmarx/google2fa](https://github.com/antonioribeiro/google2fa) and [pragmarx/google2fa-laravel](https://github.com/antonioribeiro/google2fa-laravel). Their licence notices are in [NOTICE](NOTICE).

## Status and licence

Maintenance status: active.

<!-- kit:licence -->
Licence: [MIT](LICENSE).
<!-- /kit:licence -->

Community package, not affiliated with Laravel.
