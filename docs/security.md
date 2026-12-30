# Security

Security properties enforced by `laravel-go-google2fa`, trust boundaries around secrets and OTP codes, and controls your application must provide.

## What the package enforces

- **OS CSPRNG secret generation:** `GenerateSecretKey`, `GenerateDefaultSecretKey`, and `GenerateSecretKeyWithPrefix` draw bytes from `crypto/rand.Read` with uniform 5-bit indexing (`256 % 32 == 0`, zero modulo bias).
- **Constant-time verification and Base32 handling:** Verification evaluates every step in `[start..=end]` without early exit, compares expected codes with `crypto/subtle.ConstantTimeCompare`, and selects the earliest matching step without secret-dependent branches. Dynamic truncation scans all candidate offsets in fixed order with `crypto/subtle.ConstantTimeSelect`, digit rendering runs fixed-width divisions, and Base32 encoding and decoding avoid secret-dependent branches and lookup tables.
- **Replay protection:** `VerifyKeyNewer`, `VerifyKeyNewerAt`, `VerifyKeyNewerAtUnix`, and `VerifyAtCounter` reject any time step less than or equal to the last verified counter. When `ForbidOldPasswords` is enabled in `laravelgoogle2fa.Config`, `Authenticator.CheckOTP` advances the stored counter conditionally via `TwoFactorSession.AdvanceUint64IfGreater` and fails closed (`ErrCorruptSessionCounter`) if a stored counter is unreadable. Approval expiry clears `auth_passed` and `auth_time` while retaining the credential-bound `otp_timestamp` so an already-consumed step stays blocked within its window.
- **Memory hygiene and redaction:** Decoded raw key bytes, HMAC digests, expected OTP digit buffers, random generation buffers, and middleware-extracted OTP byte slices are wiped with Go's built-in `clear`. `Google2FA`'s `String`, `GoString`, and `LogValue` methods print `[REDACTED]` instead of a stored fallback secret, and `Equal` compares stored secrets with `crypto/subtle.ConstantTimeCompare`.
- **Strict Base32 canonicality:** Decoding rejects characters outside `A-Z` and `2-7` (including `=` padding), invalid unpadded lengths (`len % 8` in `{1, 3, 6}`), and non-zero trailing bits.
- **URI parameter validation:** `GetQRCodeURL` validates the Base32 secret (uppercasing it in the output) and rejects ASCII control bytes (`0x00..=0x1F`, `0x7F`) in `company` and `holder` before RFC 3986 percent-encoding.
- **Bounded work:** Verification windows are capped at `MaxWindow` (`60`), secrets at `MaxSecretKeyLength` (`1024`, checked before encoding prefixes), digit widths at `1..=10`, and periods at `>= 1` second.
- **Account- and secret-bound fail-closed middleware:** Both `Middleware` and `Authenticator` reject enrolled users with an empty `AuthIdentifier()` (`ErrEmptySubject`), reject uninitialized zero-value `Service{}` values (`ErrUninitializedService`), validate the stored secret, and compute a domain-separated SHA-256 `auth_binding` over `(UserSubject(user), decoded_secret)` before trusting cached session approval. Switching accounts, rotating or removing a secret, logging out to a guest session, or hitting a malformed stored secret clears stale approval. Finite `Lifetime` settings expire approvals when `auth_time` is missing or when clock rollback exceeds `Lifetime`. Stateful middleware requires `StartSession` for enrolled users, reads OTPs only from the request body (JSON, URL-encoded form, or multipart), and sets `Cache-Control: no-store` on default challenge responses. `StatelessMiddleware` ignores session storage (including `ForbidOldPasswords`) and verifies an OTP on every enrolled request.
- **Checked environment configuration:** `laravelgoogle2fa.New` parses `OTP_*` variables through `app.Env()`; an invalid value keeps its fail-closed default (`Enabled` stays `true`) and fails application boot via `env.Err()`.

## What your application must still do

- **Encrypt secrets at rest:** Store each user's Base32 TOTP secret encrypted in your database (for example with `go.laravel.com/crypt`) and never log secrets, provisioning URIs, or submitted OTP codes.
- **Rate-limit verification attempts:** A 6-digit TOTP code has 1,000,000 values per 30-second step. Apply per-user and per-IP rate limiting on every route that verifies OTP codes.
- **Persist replay counters atomically across requests:** `LaravelSessionStore.AdvanceUint64IfGreater` serializes concurrent advances on one shared `*session.Session` handle, while standard HTTP session drivers load and save independent snapshots per request. For strict single-use enforcement across parallel HTTP requests or separate sessions, persist the counter returned by `VerifyKeyNewer` on the user credential record with an atomic conditional update (`WHERE last_counter IS NULL OR last_counter < $1`).
- **Keep `Window` small:** Keep the default `Window` of `1` (±30 seconds) unless you have a documented clock-drift requirement.
- **Keep OTP codes out of URLs and flashed input:** Submit OTP codes in POST request bodies, never in query strings, and exclude the configured OTP input field if your application flashes submitted form fields.
- **Know when the middleware lets requests through:** `Enabled == false`, a guest request, or an authenticated user whose `Google2FASecret()` returns `""` passes without a challenge. Require re-authentication before allowing a user to clear or rotate their secret.
- **Set `Cache-Control: no-store` on custom challenges:** If you provide `OnChallenge`, set `Cache-Control: no-store` on the response.
- **Bound request bodies and 2FA session lifetime:** Keep finite `web.Limits` on protected routes (the middleware buffers multipart bytes it parses so downstream handlers can still read `r.Body`), and configure a finite `Lifetime` when session-long 2FA approval is too broad.
- **Regenerate session IDs on elevation and provide recovery codes:** Regenerate the session ID when elevating an existing session, and provide single-use hashed recovery codes for device loss.

## Reporting vulnerabilities

Report security issues privately by following [SECURITY.md](../SECURITY.md), and see [design/threat-model.md](../design/threat-model.md) for the full threat model.

## Next steps

- Follow enrollment, atomic replay prevention, and middleware recipes in the [Cookbook](cookbook.md).
- Diagnose sentinel errors and middleware behavior in [Troubleshooting](troubleshooting.md).

The Laravel session store locks each read, write, removal and counter advance across wrappers in one process. A login, expiry or logout touches several keys. Serialize those operations per session when requests can overlap. Use a shared session lock across workers.
