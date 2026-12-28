# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.3.0] - 2026-12-28

Requires `go.laravel.com` v0.7.0 (was v0.4.0).

### Changed

- **Breaking:** requires `go.laravel.com` v0.7.0 (was v0.4.0).

### Migration from 0.2

Before, your application's `go.mod` listed:

```go
require (
    github.com/bowerbird-si/laravel-go-google2fa v0.2.0
    go.laravel.com v0.4.0
)
```

Update both dependencies:

```sh
go get go.laravel.com@v0.7.0 github.com/bowerbird-si/laravel-go-google2fa@v0.3.0
go mod tidy
```

After, your `go.mod` should list:

```go
require (
    github.com/bowerbird-si/laravel-go-google2fa v0.3.0
    go.laravel.com v0.7.0
)
```

No package API changes are needed.

## [0.2.0] - 2026-12-17

Requires `go.laravel.com` v0.4.0 (was v0.3.0).

### Changed

- **Breaking:** requires `go.laravel.com` v0.4.0 (was v0.3.0).

### Migration from 0.1

Before, your application's `go.mod` listed:

```go
require (
    github.com/bowerbird-si/laravel-go-google2fa v0.1.0
    go.laravel.com v0.3.0
)
```

Update both dependencies:

```sh
go get go.laravel.com@v0.4.0 github.com/bowerbird-si/laravel-go-google2fa@v0.2.0
go mod tidy
```

After, your `go.mod` should list:

```go
require (
    github.com/bowerbird-si/laravel-go-google2fa v0.2.0
    go.laravel.com v0.4.0
)
```

No package API changes are needed.

## [0.1.0] - 2026-12-14

Requires `go.laravel.com` v0.3.0 (when importing `./laravelgoogle2fa`; the root `google2fa` package uses only the Go standard library).

### Added

- Framework-free `google2fa` core package (Go stdlib only, 386-safe):
  - RFC 4226 HOTP and RFC 6238 TOTP generation and verification (`SHA1`, `SHA256`, `SHA512`) with full 64-bit counters, configurable digit widths (`1..=10`), periods (`>= 1s`), and verification windows (`0..=60`).
  - Constant-time verification across eligible window steps (`crypto/subtle`), branchless RFC 4648 Base32 encoding/decoding, strict canonical validation, and `crypto/rand` secret generation with prefix support.
  - Replay-preventing `VerifyKeyNewer`, `VerifyKeyNewerAt`, `VerifyKeyNewerAtUnix`, and `VerifyAtCounter` returning `(matchedCounter, ok, err)`.
  - RFC 3986 percent-encoded `otpauth://totp/...` provisioning URIs (`GetQRCodeURL`) with control-character and secret validation.
  - Conformance suite verified against 96 PHP-generated fixtures (`pragmarx/google2fa` v9.1.0 / `pragmarx/google2fa-laravel` v3.0.1).
- `laravelgoogle2fa` adapter package for Laravel for Go `v0.3.0`:
  - `Package` registrar (`laravelgoogle2fa.New`), `Config` with fail-closed `OTP_*` environment parsing, and immutable `Service` (`From`, `ConfigFrom`).
  - `Authenticator` (stateful and stateless) with domain-separated SHA-256 `(subject, secret)` session binding, atomic counter advancement on shared session handles, approval expiry that retains credential-bound replay history, fail-closed handling for unreadable counters, empty subjects, and uninitialized services, plus explicit `LoginViaRememberUser`.
  - `Middleware[U]` and `StatelessMiddleware[U]` with body-only OTP extraction preserving `r.Body`, `Cache-Control: no-store` defaults, and customizable `OnChallenge` responders.
- Threat model (`design/threat-model.md`), four native Go fuzz targets with committed corpora (`FuzzBase32Decode`, `FuzzVerifyOTP`, `FuzzQRCodeURL`, `FuzzOTPFromBody`), and full user documentation (`docs/`).
