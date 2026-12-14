# Security

Protect enrollment credentials and limit online OTP attempts at the application boundary. Persist replay state atomically when enforcing single use.

- Use the default 32-character random secret for new enrollments. Protect it at rest and restrict access to the provisioning URI or QR image during enrollment.
- Keep secrets, provisioning URIs and submitted codes out of logs. `Google2FA` redacts its stored secret in supported formatting paths. Returned strings still contain credentials.
- Rate-limit verification per user and per source. Choose a window that reflects the clock drift you support. The default accepts one step on either side of the current time.
- Use `VerifyKeyNewer` for replay checks. On a match, update the last accepted counter for that credential only if the new counter is strictly greater. Grant access only if the atomic update succeeds. Use a distinct replay record for each rotated credential.
- Validate stored credentials during enrollment or migration. Handle verification and configuration errors before granting access. Bound request bodies and profile field lengths in your application.
- Use the [security policy](../SECURITY.md) to report vulnerabilities.
