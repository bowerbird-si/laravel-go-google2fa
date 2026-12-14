# Getting started

This page shows how to add laravel-go-google2fa to a project and where to go from there.

Add the module:

```sh
go get github.com/bowerbird-si/laravel-go-google2fa
```

Then follow the quick start in the [README](https://github.com/bowerbird-si/laravel-go-google2fa#quick-start).

## Protect a Laravel for Go route

Add `laravelgoogle2fa.New()` to `laravel.Options.Packages`. Implement
`Google2FASecret() string` on your Laravel authentication user type, with
an empty string for unenrolled users. Add `auth.Session[User]{}` after
`StartSession`, then attach `auth.Authenticate{}` and
`laravelgoogle2fa.Middleware[User]{}` to the routes that require both factors.
See the [compiled Laravel configuration example](../laravelgoogle2fa/example_test.go).

Submit `one_time_password` in the POST body. Use a string to preserve leading
zeros. A missing code produces a 400 response, and an incorrect code produces
422. Send `Accept: application/json` for JSON challenge messages. For API
routes that verify an OTP on every request, use
`laravelgoogle2fa.StatelessMiddleware[User]{}` after your API auth guard.

The package reads `OTP_ENABLED`, `OTP_LIFETIME` (whole minutes),
`OTP_KEEP_ALIVE` and `OTP_THROW_EXCEPTION` at boot. Pass callbacks to
`laravelgoogle2fa.New` to configure the session key prefix, OTP field name,
and core settings.

See [Migrating from PHP](migrating-from-php.md) for the adapter API and
[Security](security.md) for replay protection.
