# 0001 · Framework-free core and Go API

## Context

The OTP algorithms, secret codec, and provisioning URI have uses in standalone Go services and in Laravel for Go. The Laravel integration will own the request, session, and service-provider lifecycle.

## Decision

The root package is `google2fa` and uses the Go standard library. Framework integration belongs in `./laravelgoogle2fa`, which will call the root package.

`New` applies functional options and validates the resulting configuration before publishing an immutable `Google2FA`. The zero value and nil receiver use the default configuration. A configured secret serves as a fallback for an empty secret argument. A nonempty argument overrides it for that call. The engine shares no mutable OTP state across requests. A custom clock must support concurrent calls.

Time-step counters and replay state use `uint64`. HOTP encodes all eight bytes in big-endian order. Unix-second inputs use `int64` and reject times before the Unix epoch. Verification returns the matched counter, a boolean, and an error, so counter zero can represent a successful match.

## Consequences

The core builds on amd64 and 386 with the same counter semantics. Dynamic truncation masks each candidate word to 31 bits before converting it to `int` for constant-time selection. Counter arithmetic and first-match selection retain their full 64-bit width. Applications and the adapter own persistence and atomic updates of replay state.
