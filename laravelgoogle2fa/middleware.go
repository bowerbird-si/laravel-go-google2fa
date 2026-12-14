package laravelgoogle2fa

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"

	"go.laravel.com/auth"
	"go.laravel.com/web"
)

// ChallengeContext carries the PHP challenge status and message to an
// application response. For example, an empty submission on POST has Status 400.
type ChallengeContext struct {
	// Status is the HTTP status computed by MakeChallengeStatus.
	Status int
	// OTPStatus describes the verification outcome.
	OTPStatus OTPStatus
	// Message is the configured message for Status.
	Message string
	// WantsJSON indicates that the client expects a JSON response.
	WantsJSON bool
}

// ChallengeResponder replaces PHP's challenge view and response rendering.
// For example, use it to render a custom OTP form with Cache-Control: no-store.
type ChallengeResponder func(r *web.Request, ctx ChallengeContext) *web.Response

// Middleware is PHP's session-backed Google2FA middleware. Install
// Middleware[User]{} after StartSession and the first-factor auth guard.
type Middleware[U TwoFactorUser] struct {
	// OnChallenge overrides the default text or JSON challenge response.
	OnChallenge ChallengeResponder
}

// Handle checks the active enrollment and session approval before accepting a
// submitted OTP, like PHP's Middleware::handle.
func (m Middleware[U]) Handle(r *web.Request, next web.Next) *web.Response {
	return handle[U](r, next, false, m.OnChallenge)
}

// StatelessMiddleware is PHP's MiddlewareStateless. Install
// StatelessMiddleware[User]{} after the first-factor API guard.
type StatelessMiddleware[U TwoFactorUser] struct {
	// OnChallenge overrides the default text or JSON challenge response.
	OnChallenge ChallengeResponder
}

// Handle requires an OTP on each enrolled request, like PHP's
// MiddlewareStateless::handle.
func (m StatelessMiddleware[U]) Handle(r *web.Request, next web.Next) *web.Response {
	return handle[U](r, next, true, m.OnChallenge)
}

func handle[U TwoFactorUser](r *web.Request, next web.Next, stateless bool, onChallenge ChallengeResponder) *web.Response {
	svc := From(r)
	if !svc.isInitialized() {
		return web.Fail(ErrUninitializedService)
	}
	hasSession := !stateless && r.HasSession()
	a := BootStateless(svc)
	if hasSession {
		a = Boot(svc, NewLaravelSessionStore(r.Session()))
	}
	user := auth.User[U](r)
	if user == nil {
		a.Logout()
		return next(r)
	}
	secret := (*user).Google2FASecret()
	if !IsActivated(secret) {
		a.Logout()
		return next(r)
	}
	if !svc.config.Enabled {
		return next(r)
	}

	subject := UserSubject(*user)
	if subject == "" {
		a.Logout()
		return web.Fail(ErrEmptySubject)
	}
	binding, err := a.bindingOrLogout(subject, secret)
	if err != nil {
		return web.Fail(err)
	}
	now := svc.now().Unix()
	if now < 0 {
		return web.Fail(errors.New("laravelgoogle2fa: clock returned a time before the Unix epoch"))
	}
	if !stateless && !hasSession {
		return web.Fail(errors.New("laravelgoogle2fa: session-backed middleware requires StartSession"))
	}
	if a.twoFactorAuthStillValidFor(binding, uint64(now)) {
		return next(r)
	}

	otp, err := otpFromBody(r, svc.config.OTPInput)
	if err != nil {
		return web.Fail(err)
	}
	status, err := a.checkOTPFor(binding, secret, string(otp), uint64(now))
	clear(otp)
	if err != nil {
		return web.Fail(err)
	}
	if status == OTPStatusValid {
		return next(r)
	}

	code := MakeChallengeStatus(r.Method == http.MethodGet, status)
	challenge := ChallengeContext{
		Status:    code,
		OTPStatus: status,
		Message:   a.ErrorMessageForStatus(code),
		WantsJSON: r.ExpectsJSON(),
	}
	if onChallenge != nil {
		return onChallenge(r, challenge)
	}
	return defaultChallenge(challenge)
}

func otpFromBody(r *web.Request, field string) ([]byte, error) {
	mediaType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Body != nil && r.Body != http.NoBody && mediaType == "multipart/form-data" {
		if err := parseMultipartPreservingBody(r); err != nil {
			return nil, err
		}
	} else if err := r.ParseInput(); err != nil {
		return nil, err
	}

	// Bind uses the framework's cached body fields. Query parameters belong
	// to the separate Query API and cannot supply an OTP here.
	body, err := r.Bind[any]()
	if err != nil {
		return nil, err
	}
	fields, _ := body.(map[string]any)
	switch value := fields[field].(type) {
	case string:
		return []byte(value), nil
	case float64, int64, uint64:
		// Read the JSON number token as supplied, avoiding rounding a
		// fractional or exponential value to a sequence of OTP digits.
		raw, err := r.JSON[map[string]json.RawMessage]()
		return raw[field], err
	default:
		return nil, nil
	}
}

func parseMultipartPreservingBody(r *web.Request) error {
	// Laravel buffers JSON and URL-encoded bodies. Its multipart parser
	// streams from Body, so save the bytes it reads through the limited reader
	// and replay them before any unread tail.
	body := r.Body
	var consumed bytes.Buffer
	r.Body = struct {
		io.Reader
		io.Closer
	}{io.TeeReader(body, &consumed), body}

	err := r.ParseInput()
	r.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(&consumed, body), body}
	return err
}

func defaultChallenge(ctx ChallengeContext) *web.Response {
	var response *web.Response
	if ctx.WantsJSON {
		response = web.JSON(map[string]string{"message": ctx.Message})
	} else {
		message := ctx.Message
		if ctx.Status == http.StatusOK {
			message = "One-time password required."
		}
		response = web.Text(message)
	}
	return response.WithStatus(ctx.Status).WithHeader("Cache-Control", "no-store")
}
