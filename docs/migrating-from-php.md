# Migrating from PHP

Map `pragmarx/google2fa` v9.1.0 and `pragmarx/google2fa-laravel` v3.0.1 calls, configuration keys, and middleware to `laravel-go-google2fa`.

## Core API mapping (`pragmarx/google2fa`)

| PHP (`PragmaRX\Google2FA\Google2FA`) | Go (`github.com/bowerbird-si/laravel-go-google2fa`) |
| --- | --- |
| `new Google2FA()` | `google2fa.Default()` or `google2fa.New(opts...)` |
| `generateSecretKey($length = 32, $prefix = '')` | `GenerateDefaultSecretKey()` (`32` chars) / `GenerateSecretKey(length)` / `GenerateSecretKeyWithPrefix(length, prefix)` |
| `generateBase32RandomKey($length = 16, $prefix = '')` | `GenerateSecretKey(16)` / `GenerateSecretKeyWithPrefix(length, prefix)` (`GenerateDefaultSecretKey()` uses 32 chars) |
| `setSecret($secret)` / `getSecret()` | `WithSecret(secret)` / `HasSecret()` (no raw getter; stored secrets are redacted in `String`, `GoString`, and `LogValue`) |
| `base32Decode($secret)` | `engine.Base32Decode(secret)` |
| `toBase32($string)` | `google2fa.ToBase32(bytes)` / `google2fa.Base32Encode(bytes)` |
| `removeInvalidChars($string)` | `google2fa.RemoveInvalidChars(input)` |
| `getTimestamp()` | `engine.CurrentTimestamp()` / `engine.GetTimestamp(unixSecs)` |
| `oathTotp($secret, $counter)` | `engine.OATHTOTP(secret, counter)` / `engine.OATHHOTP(secret, counter)` / `engine.OATHTOTPAt(secret, t)` |
| `oathTruncate($hash)` | `engine.OATHTruncate(digest)` |
| `getCurrentOtp($secret)` | `engine.GetCurrentOTP(secret)` |
| `verifyKey($secret, $key, $window, $timestamp)` | `engine.VerifyKey(secret, code)` / `engine.VerifyKeyAt(secret, code, t)` / `engine.VerifyKeyWithWindow(secret, code, window, unixSecs)` |
| `verify($key, $secret)` | `engine.Verify(code, secret)` |
| `verifyKeyNewer($secret, $key, $oldTimestamp, $window, $timestamp)` | `engine.VerifyKeyNewer(secret, code, oldTimestamp, window)` / `engine.VerifyKeyNewerAt(...)` / `engine.VerifyAtCounter(secret, code, window, counter, oldCounter)` |
| `findValidOTP($secret, $key, $window, $startingTimestamp, $timestamp, $oldTimestamp)` | `engine.VerifyAtCounter(secret, code, window, counter, oldCounter)` (searches `[counter-window .. counter+window]` clamped to steps strictly greater than `oldCounter`) |
| `getQRCodeUrl($company, $holder, $secret)` | `engine.GetQRCodeURL(company, holder, secret)` |
| `setAlgorithm($alg)` / `getAlgorithm()` | `WithAlgorithm(alg)` / `WithAlgorithmString(s)` / `engine.Algorithm()` |
| `setOneTimePasswordLength($len)` | `WithOTPLength(digits)` / `engine.OTPLength()` |
| `setKeyRegeneration($secs)` | `WithKeyRegeneration(period)` / `engine.KeyRegeneration()` |
| `setWindow($window)` / `getWindow($window)` | `WithWindow(window)` / `engine.Window()` / `engine.GetWindow(override)` |
| `setEnforceGoogleAuthenticatorCompatibility($bool)` | `WithEnforceGoogleAuthenticatorCompatibility(bool)` |

## Laravel adapter mapping (`pragmarx/google2fa-laravel`)

| PHP (`pragmarx/google2fa-laravel`) | Go (`github.com/bowerbird-si/laravel-go-google2fa/laravelgoogle2fa`) |
| --- | --- |
| `config/google2fa.php` | `laravelgoogle2fa.Config` (defaulted by `DefaultConfig()` and `OTP_*` env vars) |
| `config/google2fa.php` (`auth`, `guard`) | Route middleware order: append `auth.Session[User]{}` to the web group and attach `auth.Authenticate{}` before `Middleware[User]{}`, or attach `auth.Via(...)` before `StatelessMiddleware[User]{}` |
| `ServiceProvider` | `laravelgoogle2fa.New(configure...)` in `laravel.Options.Packages` |
| `Facade` (`Google2FA::...`) | `laravelgoogle2fa.From(ctx)` returning `*laravelgoogle2fa.Service` |
| `Middleware` | `laravelgoogle2fa.Middleware[User]{}` |
| `MiddlewareStateless` | `laravelgoogle2fa.StatelessMiddleware[User]{}` |
| `Support\Authenticator` | `laravelgoogle2fa.Boot(svc, store)` / `laravelgoogle2fa.BootStateless(svc)` |
| `Constants::OTP_EMPTY` / `OTP_VALID` / `OTP_INVALID` | `OTPStatusEmpty` / `OTPStatusValid` / `OTPStatusInvalid` |
| `otp_secret_column` on Eloquent model | `HasTwoFactorSecret` (`Google2FASecret() string`) on your `auth.Authenticatable` user |
| `Listeners\LoginViaRemember` | `Authenticator.LoginViaRememberUser(viaRemember, user, now)` |

## Before and after

PHP:

```php
$google2fa = new \PragmaRX\Google2FA\Google2FA();
$google2fa->setAlgorithm(\PragmaRX\Google2FA\Support\Constants::SHA1);

$secret = $google2fa->generateSecretKey();
$url = $google2fa->getQRCodeUrl($appName, $user->email, $secret);
$ok = $google2fa->verifyKey($secret, $code);
```

Go:

```go
engine, err := google2fa.New(google2fa.WithAlgorithm(google2fa.AlgorithmSHA1))
if err != nil {
	return err
}
secret, err := engine.GenerateDefaultSecretKey()
if err != nil {
	return err
}
url, err := engine.GetQRCodeURL(appName, user.Email, secret)
if err != nil {
	return err
}
ok, err := engine.VerifyKey(secret, code)
```

## Deliberate differences from PHP

- **QR image rendering (`getQRCodeInline` / `qrcode_image_backend`):** `GetQRCodeURL` returns the `otpauth://` provisioning URI. Render SVG or PNG images with a dedicated QR module such as [`laravel-go-qrcode`](https://oss.bowerbird.si/go-qrcode/).
- **Return type of `VerifyKeyNewer`:** Go returns `(matched uint64, ok bool, err error)` and always yields the matched time-step counter on match (including on the first login when `oldTimestamp` is `nil`, and at step `0`) so callers can persist it immediately.
- **Full 64-bit counters and non-negative Unix seconds:** HOTP encodes all 8 big-endian bytes of the `uint64` counter per RFC 4226/6238, verification windows saturate at `0` and `math.MaxUint64`, and Unix-second helpers return `ErrNegativeTimestamp` for pre-1970 values.
- **Strict Base32, prefix handling, bounds, and URI validation:** Go enforces `MaxSecretKeyLength` (`1024`, checked before encoding prefixes), `MaxWindow` (`60`), `1..=10` OTP digits, a positive regeneration period, canonical unpadded RFC 4648 Base32 decoding (`ErrInvalidBase32Length`, `ErrNonCanonicalBase32`), and encodes a raw `[]byte("0")` prefix to `"GA"`. `GetQRCodeURL` validates the secret, writes it in uppercase, and rejects ASCII control characters in `company` and `holder` (`ErrInvalidQRParameter`).
- **Bound sessions and body-only OTP input:** Cached 2FA approvals store a SHA-256 `google2fa.auth_binding` over `(UserSubject(user), decoded_secret)` and clear stale approval on account changes, secret rotation, unenrollment, or malformed secrets. Finite `Lifetime` settings expire approvals when `auth_time` is absent or when absolute minute drift exceeds `Lifetime`. Stateful middleware requires an active session (`StartSession`) for enrolled users, and both middlewares read `one_time_password` only from the request body (JSON, URL-encoded form, or multipart), never from query parameters.
- **Laravel for Go integration:** Uses `laravelgoogle2fa.New`, `laravelgoogle2fa.From(ctx)`, `HasTwoFactorSecret`, typed `Config`, explicit `LoginViaRememberUser`, and an `OnChallenge` responder callback instead of PHP's global facade, dynamic model columns, Blade views, and legacy event listeners.

## Next steps

- Copy complete enrollment, atomic replay prevention, and middleware recipes from the [Cookbook](cookbook.md).
- Review constant-time guarantees and application obligations in [Security](security.md).
- Look up sentinel errors and common fixes in [Troubleshooting](troubleshooting.md).
