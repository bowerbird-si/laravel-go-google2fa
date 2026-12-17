# laravel-go-google2fa

Go port of `pragmarx/google2fa` v9.1.0 and `pragmarx/google2fa-laravel` v3.0.1: RFC 6238 TOTP and RFC 4226 HOTP for Go and Laravel for Go.

The root package `google2fa` provides constant-time TOTP and HOTP generation, verification, canonical Base32 handling, and `otpauth://` URIs using only the Go standard library. The `laravelgoogle2fa` subpackage adds `Package`, `Config`, `Service`, `Authenticator`, and stateful/stateless middleware for Laravel for Go `v0.3.0`, verified against 96 PHP fixtures.

Community package, not affiliated with Laravel.

## Start here

| If you want to… | Read |
| --- | --- |
| Install the module, configure `OTP_*` settings, and protect your first route | [Getting started](getting-started.md) |

## Recipes and operations

| If you want to… | Read |
| --- | --- |
| Follow tested recipes for QR enrollment, atomic replay prevention, custom challenges, and tests | [Cookbook](cookbook.md) |
| Review constant-time guarantees, session binding, memory hygiene, and application obligations | [Security](security.md) |
| Diagnose sentinel errors, body-only OTP input, Base32 validation, and clock skew | [Troubleshooting](troubleshooting.md) |

## Migration

| If you want to… | Read |
| --- | --- |
| Map `pragmarx/google2fa` and `pragmarx/google2fa-laravel` calls, config keys, and middleware to Go | [Migrating from PHP](migrating-from-php.md) |

## Packages and design documents

- `github.com/bowerbird-si/laravel-go-google2fa` (`package google2fa`): `Google2FA`, `Algorithm`, sentinel errors, Base32 helpers, and `otpauth://` URI construction with zero third-party dependencies.
- `github.com/bowerbird-si/laravel-go-google2fa/laravelgoogle2fa` (`package laravelgoogle2fa`): `Package`, `Config`, `Service`, `TwoFactorUser`, `Authenticator`, `TwoFactorSession`, `Middleware`, and `StatelessMiddleware` on `go.laravel.com v0.4.0`.
- Pair `GetQRCodeURL` with [`laravel-go-qrcode`](https://oss.bowerbird.si/go-qrcode/) when rendering QR SVGs or PNGs.
- Threat analysis, architectural decisions, and PHP parity tracking live in [design/threat-model.md](../design/threat-model.md), [design/decisions/0001-go-api-and-core-split.md](../design/decisions/0001-go-api-and-core-split.md), [parity.toml](../parity.toml), and [SECURITY.md](../SECURITY.md).
