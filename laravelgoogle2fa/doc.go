// Package laravelgoogle2fa adapts pragmarx/google2fa-laravel to Laravel for Go.
// Community package, not affiliated with Laravel.
//
// Register New() in laravel.Options.Packages. Use Middleware[User] after
// first-factor authentication and StartSession, or StatelessMiddleware[User]
// after an API guard. Apply route-level rate limits to OTP submissions.
package laravelgoogle2fa
