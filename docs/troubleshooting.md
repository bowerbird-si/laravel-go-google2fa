# Troubleshooting

Diagnose `google2fa` and `laravelgoogle2fa` sentinel errors, body-only OTP input, Base32 validation rules, session expiry, and clock skew.

## Error reference

Match errors with `errors.Is`:

| Sentinel error | Trigger | Typical fix |
| --- | --- | --- |
| `google2fa.ErrSecretKeyTooShort` | Secret has fewer than `MinSecretKeyLength` (`16`) Base32 characters (or `< 8` on HOTP/verify paths). | Generate secrets with `GenerateDefaultSecretKey()` (`32` chars). |
| `google2fa.ErrSecretKeyTooLong` | Secret exceeds `MaxSecretKeyLength` (`1024`) Base32 characters (checked before encoding prefixes). | Use standard 160-bit (`32`-char) or 256-bit Base32 secrets. |
| `google2fa.ErrInvalidCharacters` | Secret contains bytes outside RFC 4648 (`A-Z`, `2-7`), such as `=`, `0`, `1`, `8`, `9`, spaces, hyphens, or non-ASCII characters. | Clean formatting with `RemoveInvalidChars` before storing canonical unpadded Base32. |
| `google2fa.ErrIncompatibleWithGoogleAuthenticator` | Secret length is not a power of two while Google Authenticator compatibility is enabled. | Use power-of-two lengths (`16`, `32`, `64`), or pass `WithEnforceGoogleAuthenticatorCompatibility(false)`. |
| `google2fa.ErrInvalidBase32Length` | Unpadded length has `len % 8` in `{1, 3, 6}` and cannot represent whole bytes. | Check for truncated or corrupted secrets in storage. |
| `google2fa.ErrNonCanonicalBase32` | Unused trailing bits in the final Base32 symbol are non-zero. | Re-encode raw key bytes with `ToBase32` or generate fresh keys with `GenerateDefaultSecretKey`. |
| `google2fa.ErrInvalidAlgorithm` | Unrecognized algorithm name passed to `ParseAlgorithm` or `WithAlgorithmString`. | Use `AlgorithmSHA1` (`"sha1"`), `AlgorithmSHA256` (`"sha256"`), or `AlgorithmSHA512` (`"sha512"`). |
| `google2fa.ErrWindowTooLarge` | Verification window exceeds `MaxWindow` (`60`). | Keep `Window` small (`1` is default; ±30 seconds). |
| `google2fa.ErrInvalidOTPLength` | Digit length outside `1..=10`. | Use standard `6` (or `8`) digits. |
| `google2fa.ErrInvalidPeriod` | Key regeneration period set to `0` seconds. | Use a positive period (`30` seconds is standard). |
| `google2fa.ErrInvalidDigestLength` | Digest passed to `OATHTruncate` is too short for its offset nibble. | Pass a complete HMAC digest (at least 20 bytes for SHA-1). |
| `google2fa.ErrInvalidQRParameter` | `company` or `holder` contains ASCII control bytes (`0x00..=0x1F`, `0x7F`). | Sanitize issuer and account labels before calling `GetQRCodeURL`. |
| `google2fa.ErrNegativeTimestamp` | Negative Unix seconds passed to `GetTimestamp`, `OATHTOTPAt`, or `VerifyKeyAt`. | Use post-1970 UTC timestamps (`time.Now()`). |
| `laravelgoogle2fa.ErrEmptyOneTimePassword` | Empty OTP passed to `Authenticator.RequireOneTimePassword` when `ThrowExceptions` is `true`. | Prompt the user for their one-time password. |
| `laravelgoogle2fa.ErrUninitializedService` | `Authenticator` was constructed with a nil or zero-value `&Service{}`. | Construct services with `laravelgoogle2fa.NewService(cfg)` or `laravelgoogle2fa.New(...)`. |
| `laravelgoogle2fa.ErrNilSession` | Stateful `Authenticator` has a nil `TwoFactorSession`. | Pass `NewLaravelSessionStore(r.Session())` or `new(MemorySessionStore)`, or use `BootStateless`. |
| `laravelgoogle2fa.ErrEmptySubject` | An enrolled user returned `""` from `AuthIdentifier()`. | Return a non-empty stable account identifier from `AuthIdentifier()`. |
| `laravelgoogle2fa.ErrCorruptSessionCounter` | Stored `otp_timestamp` in session is malformed, wrong-typed, overflowing, or imprecise. | Clear the corrupted 2FA session via `Authenticator.Logout()` and re-authenticate. |

## Common symptoms and fixes

### Middleware returns `400 Bad Request` even though `?one_time_password=123456` is in the URL

- **Cause:** `Middleware` and `StatelessMiddleware` read `one_time_password` only from a JSON, URL-encoded form, or multipart POST body, never from URL query parameters.
- **Fix:** Send the OTP in the request body as a string (to preserve leading zeros):

```json
{ "one_time_password": "123456" }
```

### Codes with spaces (for example `"123 456"`) return `422 Unprocessable Entity`

- **Cause:** `StripCodeWhitespace` defaults to `false` to match PHP parity, so whitespace characters do not match.
- **Fix:** Enable whitespace stripping in `google2fa.New` or `laravelgoogle2fa.New`:

```go
laravelgoogle2fa.New(func(cfg *laravelgoogle2fa.Config) {
	cfg.StripCodeWhitespace = true
})
```

### Legacy secrets fail with `ErrIncompatibleWithGoogleAuthenticator` or `ErrInvalidCharacters`

- **Cause:** Google Authenticator power-of-two length enforcement defaults to `true`, and decoding rejects `=` padding, spaces, and non-Base32 symbols.
- **Fix:** For non-power-of-two legacy keys, set `EnforceGoogleAuthenticatorCompatibility = false` (or `WithEnforceGoogleAuthenticatorCompatibility(false)`). Strip `=` padding or hyphens with `RemoveInvalidChars` during migration and verify canonical decoding with `Base32Decode`.

### Stateful middleware returns `500 Internal Server Error` about `StartSession`

- **Cause:** `Middleware[User]{}` ran on a route without `go.laravel.com/middleware.StartSession`.
- **Fix:** Attach `Middleware[User]{}` on routes inside the web middleware group after `StartSession` and `auth.Session[User]{}`, or use `StatelessMiddleware[User]{}` on stateless API routes.

### Users are re-prompted for 2FA after rotating their secret or switching accounts

- **Cause:** Every cached 2FA approval is bound to a SHA-256 digest of `(UserSubject(user), decoded_secret)` stored in `google2fa.auth_binding`. Account changes, secret rotations, unenrollment, or malformed stored secrets clear stale approvals automatically.
- **Fix:** This behavior is intentional. When restoring a session via remember-me cookies, call `Authenticator.LoginViaRememberUser` so the stored binding matches `Middleware`.

### Valid codes fail intermittently due to device clock skew

- **Cause:** Authenticator apps compute codes from UTC time in 30-second steps. If the server or phone clock drifts by more than `Window * 30` seconds, codes fall outside the window.
- **Fix:** Verify NTP synchronization on your servers first. If you have a documented drift requirement, widen `Window` cautiously (for example `2` for ±60 seconds) alongside per-user rate limiting.

### Application fails to boot after setting `OTP_ENABLED` or `OTP_LIFETIME`

- **Cause:** `laravelgoogle2fa.New` parses `OTP_*` values via `app.Env()`. Booleans accept `true`/`false`, `1`/`0`, `on`/`off`, `yes`/`no`, `(true)`/`(false)`, and `OTP_LIFETIME` expects an unsigned integer number of minutes. Invalid values keep the fail-closed default and record an error on `app.Env()`.
- **Fix:** Use valid values such as `OTP_ENABLED=false` or `OTP_LIFETIME=15`.

## Next steps

- Follow tested patterns in the [Cookbook](cookbook.md).
- Review security boundaries in [Security](security.md).
- Compare PHP `pragmarx/google2fa-laravel` APIs in [Migrating from PHP](migrating-from-php.md).
