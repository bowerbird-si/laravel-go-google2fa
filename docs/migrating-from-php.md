# Migrating from PHP

This page lists each pragmarx/google2fa-laravel call and its Go equivalent, for code moving from PHP.

| PHP | Go |
| --- | --- |
| `generateSecretKey()` | `GenerateDefaultSecretKey()` |
| `generateSecretKey($length, $prefix)` | `GenerateSecretKeyWithPrefix(length, []byte(prefix))` |
| `toBase32($bytes)`, `base32Decode($secret)` | `ToBase32(bytes)`, `engine.Base32Decode(secret)` |
| `oathTotp($secret, $counter)` | `engine.OATHTOTP(secret, counter)` |
| `getCurrentOtp($secret)` | `engine.GetCurrentOTP(secret)` |
| `verifyKey($secret, $key)` | `engine.VerifyKey(secret, code)` |
| `verify($key, $secret)` | `engine.Verify(code, secret)` |
| `verifyKeyNewer($secret, $key, $oldTimestamp, $window)` | `engine.VerifyKeyNewer(secret, code, oldCounter, window)` |
| `getQRCodeUrl($company, $holder, $secret)` | `engine.GetQRCodeURL(company, holder, secret)` |
| `getQRCodeInline(...)` | Render the enrollment URI with a QR image encoder. |
| `setAlgorithm`, `setWindow`, `setSecret` | Pass `WithAlgorithmString`, `WithWindow` and `WithSecret` when calling `New`. |

`VerifyKeyNewer` returns a counter, a match boolean and an error. On the first attempt,
pass a nil old counter. On success, atomically persist the returned counter and supply
it on the next attempt. This works even for a successful match at step zero.

Store unpadded canonical Base32 keys. Go reports `ErrInvalidBase32Length` for impossible
symbol counts and `ErrNonCanonicalBase32` for nonzero trailing bits. It caps keys at 1024
Base32 characters, caps the verification window at 60, accepts 1 through 10 OTP digits and
requires a positive time-step period. `GenerateSecretKeyWithPrefix` encodes a raw `"0"`
prefix like any other byte. Use an adequate random suffix.

Pass counters as `uint64` and Unix seconds as `int64`. HOTP includes all eight bytes of a
counter and Unix-time methods return `ErrNegativeTimestamp` for pre-epoch values.
Provisioning URIs use uppercase Base32 keys and reject ASCII control bytes in labels with
`ErrInvalidQRParameter`.
