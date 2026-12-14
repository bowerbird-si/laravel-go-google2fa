# Threat model for Go OTP verification

The root package generates shared secrets, computes and verifies HOTP and TOTP codes, and builds enrollment URIs. The `laravelgoogle2fa` adapter connects the engine to Laravel for Go and handles HTTP challenges and session approval.

## Assets and trust boundaries

- **Keys and enrollment URIs.** The application supplies stored Base32 keys. The core decodes them into HMAC keys. Provisioning URIs deliver the same credentials to authenticator apps.
- **OTP candidates.** Codes arriving from HTTP clients are untrusted. Company and holder inputs can come from untrusted profile data. Stored credentials can be malformed or stale.
- **Verification state and time.** The caller provides the prior accepted counter and owns its persistence and integrity. The OS or an injected clock supplies time. User and credential identity, session lifetime and approval belong to the application or adapter.
- **Process and OS.** The process holds secrets and derived values in memory. Application logs, error responses and dumps cross a disclosure boundary. Secret generation trusts the OS random source.

## T1 — Online guessing and window amplification

A window of `w` checks up to `2w + 1` steps. With six digits and the default window, each guess can match up to three expected codes. `New`, `VerifyAtCounter` and the verification loop cap the window at 60, limiting an attempt to 121 HMACs. Digit widths are limited to 1 through 10. The loop checks code length and ASCII digits before computing an HMAC. The engine accepts low digit counts for compatibility. Applications must choose a suitable width and throttle attempts per account and source.

## T2 — Timing leakage during OTP verification

Early exits and secret-dependent digest indexing could expose which code or part of a code matched. `dynamicTruncate` scans each in-bounds four-byte word and uses `crypto/subtle` to select the RFC 4226 offset. `writePaddedDigits` takes exactly the configured number of divisions by 10. The verifier computes every eligible step, compares with `subtle.ConstantTimeCompare`, and selects the earliest match with a 64-bit mask. Work depends on public configuration, candidate shape and the eligible interval. Success and the matching step are intentionally returned. These controls describe the source-level behavior. The Go compiler, runtime and hardware do not provide a complete side-channel guarantee.

## T3 — Timing leakage in Base32

A decoder lookup keyed by a secret symbol could leak that symbol through cache behavior. `byteRangeMask`, `asciiUppercase`, `encodeSymbol` and `decodeSymbol` use arithmetic masks. `scanBase32` processes every byte of a bounded secret and accumulates the validity mask before returning an alphabet error. Secret length and validation outcomes remain observable. `TestBase32ByteHelpers` checks the arithmetic against a reference for all 256 byte values. `RemoveInvalidChars` exposes the surviving characters by design and is outside the secret validation path.

## T4 — Replay within the acceptance window

Without stored replay state, an observed code can be reused. `VerifyKeyNewer` and `VerifyAtCounter` accept only eligible steps strictly greater than the supplied previous counter. `Authenticator.CheckOTP` in [authenticator.go](../laravelgoogle2fa/authenticator.go) requires `AdvanceUint64IfGreater` before recording approval when `ForbidOldPasswords` is enabled. Approval expiry in `PasswordExpired` clears `auth_passed` and `auth_time` via `expireApproval` while retaining `auth_binding` and `otp_timestamp` for that credential so an already-consumed step stays rejected if it is still within the acceptance window. [session.go](../laravelgoogle2fa/session.go) serializes advancement on a shared Laravel session handle, stores counters as decimal strings, and fails closed (`ErrCorruptSessionCounter` / `false`) if an existing counter entry is malformed, wrong-typed, overflowing, or imprecise (accepting legacy JSON integers strictly below `2^53`). Laravel loads separate snapshots for concurrent HTTP requests. Separate snapshots, sessions, and processes can accept the same step. Applications that require global single use must atomically claim the step in a shared credential record before granting access. A decimal code can coincide with a code at a later step. The core enforces monotonic counters rather than uniqueness of all code strings. `TestVerificationCounterBoundaries`, `TestVerificationChoosesEarliestMatch`, `TestAuthenticatorExpiryPreservesReplayCounter`, `TestSessionStoreRejectsCorruptCounters`, and `FuzzVerifyOTP` cover these cases.

## T5 — Ambiguous Base32 input

Padding, impossible symbol counts and nonzero trailing bits can create multiple spellings of a key or conceal corruption. The validator accepts only ASCII `A-Z2-7` after ASCII uppercasing. It follows PHP's character, power-of-two and minimum length checks, then rejects impossible lengths and nonzero trailing bits. It accepts both letter cases and emits uppercase for encoding and provisioning. Normalize the case before comparing enrollment records by representation. `TestStrictBase32Validation` covers error precedence and `FuzzBase32Decode` checks re-encoding and round trips.

## T6 — Weak or biased secret generation

A predictable key permits offline code generation. Secret generation fills a buffer via `crypto/rand.Read` and uses each byte's low five bits, which are uniform because 256 is divisible by 32. It masks unused pad bits of the final random symbol and validates the resulting key. Go 1.27 terminates the process if its random source fails. Generation has no fallback random source. The default yields 160 raw key bits. Prefixes contribute no random entropy on their own, and the length option counts the random suffix characters. A caller selecting a short suffix or a prefix-only key assumes responsibility for its entropy.

## T7 — Credential exposure in logs and process memory

`String`, `GoString` and `LogValue` display a stored secret as `[REDACTED]`. Errors carry reason, field or length information without storing input text. `Equal` compares equal-length stored secrets with `subtle.ConstantTimeCompare`. The engine clears working byte slices for encoding and generation, decoded HMAC keys it owns, digests and OTP byte buffers. Go strings, compiler and runtime copies, and key-derived state internal to `crypto/hmac` cannot be reliably erased by this package. The caller owns returned decoded bytes and all returned secret, code and URI strings. Applications should protect stored credentials, avoid logging codes or URIs, and restrict process dumps. `Authenticator.BindingFor` in [authenticator.go](../laravelgoogle2fa/authenticator.go) clears the decoded key after computing the binding, and `computeAuthBinding` clears the digest buffer after hex encoding. The middleware in [middleware.go](../laravelgoogle2fa/middleware.go) clears its OTP byte slice after verification. The HTTP request body and framework-parsed strings remain readable by design. `TestStoredSecretAndRedaction` exercises formatting and structured logging.

## T8 — Provisioning URI injection

Profile fields could add URI delimiters or control bytes. `GetQRCodeURL` rejects ASCII controls in company and holder labels, percent-encodes each label using the RFC 3986 unreserved set, and accepts only canonical Base32 secrets. It writes the validated secret in uppercase and uses five fixed query keys in PHP order. `TestQRCodeURLValidation` and `FuzzQRCodeURL` check the labels, parameter order and delimiter count. A valid label can still mislead a human. The application owns the issuer identity and should deliver the URI or QR image only during authenticated enrollment.

## T9 — Adapter session and request handling

In [middleware.go](../laravelgoogle2fa/middleware.go), `handle` resolves the typed authenticated user first, rejects enrolled users whose `AuthIdentifier()` is empty (`ErrEmptySubject`), validates the stored Base32 secret before reading cached approval, rejects a pre-epoch clock, and requires a session for enrolled users in stateful mode. `Authenticator` fails closed (`ErrUninitializedService` / `ErrNilSession`) when backed by an uninitialized zero-value `Service{}` or a nil stateful store, and guards against typed-nil users in `LoginViaRememberUser`. `Authenticator.twoFactorAuthStillValidFor` in [authenticator.go](../laravelgoogle2fa/authenticator.go) compares the stored subject and credential binding in constant time. `Logout` removes all 2FA session keys when a user becomes a guest, unenrolls, changes accounts, or presents an invalid or rotated secret, while `PasswordExpired` calls `expireApproval` (clearing `auth_passed` and `auth_time` while retaining `auth_binding` and `otp_timestamp`). `PasswordExpired` requires `auth_time` for finite lifetimes and measures absolute elapsed whole minutes, including across clock rollback. `StatelessMiddleware` requires an OTP on each enrolled request and ignores session state (including `ForbidOldPasswords`). `otpFromBody` accepts only framework-parsed body input, and `defaultChallenge` sets `Cache-Control: no-store`. Applications control cache headers when providing a custom challenge, and own route policy, session fixation controls, and account recovery.

## T10 — Oversized or malformed inputs and arithmetic overflow

Secrets longer than 1024 bytes fail before allocation. The prefix length is bounded before encoding and addition. Period zero and digit counts outside 1 through 10 fail during construction. Short digests and negative Unix timestamps yield errors. The search clamps bounds to `0` and `math.MaxUint64` and stops before incrementing its final counter. The 386 tests exercise the same algorithms and full-width counters as amd64. Four native fuzz targets exercise arbitrary Base32 inputs (`FuzzBase32Decode`), counter limits (`FuzzVerifyOTP`), malformed URI input (`FuzzQRCodeURL`), and adapter HTTP body extraction (`FuzzOTPFromBody` in [laravelgoogle2fa/fuzz_test.go](../laravelgoogle2fa/fuzz_test.go)). `otpFromBody` in [middleware.go](../laravelgoogle2fa/middleware.go) propagates body errors from `Request.ParseInput`, which applies the active Laravel route limits and reports malformed or oversized bodies. The adapter buffers the bytes consumed by multipart parsing so downstream handlers can still read them. Keep route upload limits finite. Profile field limits remain the caller's responsibility. The core accepts arbitrary label and candidate lengths, and opt-in whitespace stripping can scan the supplied code.

## Out of scope

Secret storage, QR image rendering, rate limits, recovery codes, phishing resistance, and a compromised process, system clock or authenticator are outside the core's boundary.
