package laravelgoogle2fa_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bowerbird-si/laravel-go-google2fa/laravelgoogle2fa"
	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/middleware"
	"go.laravel.com/routing"
	"go.laravel.com/session"
	"go.laravel.com/web"
)

type fixtureUser struct {
	id, secret string
}

func (u fixtureUser) AuthIdentifier() string  { return u.id }
func (fixtureUser) AuthPassword() string      { return "fixture-password-hash" }
func (fixtureUser) AuthRememberToken() string { return "" }
func (u fixtureUser) Google2FASecret() string { return u.secret }

type fixtureUsers struct {
	auth.ModelUsers[fixtureUser]
	byID map[string]fixtureUser
}

func (u fixtureUsers) Find(_ context.Context, id string) (*fixtureUser, error) {
	user, ok := u.byID[id]
	if !ok {
		return nil, nil
	}
	return &user, nil
}

type browser struct {
	app     *laravel.App
	cookies map[string]*http.Cookie
}

func (b *browser) request(method, path, contentType, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://example.test"+path, strings.NewReader(body))
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	for _, cookie := range b.cookies {
		r.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	b.app.ServeHTTP(rec, r)
	for _, cookie := range rec.Result().Cookies() {
		if cookie.MaxAge < 0 {
			delete(b.cookies, cookie.Name)
		} else {
			b.cookies[cookie.Name] = cookie
		}
	}
	return rec
}

func requireStatus(t *testing.T, rec *httptest.ResponseRecorder, want int) {
	t.Helper()
	if got := rec.Code; got != want {
		t.Fatalf("HTTP %d, want %d: %s", got, want, rec.Body.String())
	}
}

func clockedPackage(changes ...func(*laravelgoogle2fa.Config)) *laravelgoogle2fa.Package {
	configure := func(c *laravelgoogle2fa.Config) { c.Clock = func() time.Time { return time.Unix(fixtureNow, 0) } }
	return laravelgoogle2fa.New(append([]func(*laravelgoogle2fa.Config){configure}, changes...)...)
}

// TestSessionMiddlewareInvalidation runs first-factor and 2FA middleware in a real app.
func TestSessionMiddlewareInvalidation(t *testing.T) {
	users := fixtureUsers{byID: map[string]fixtureUser{
		"a": {id: "a", secret: secretA}, "b": {id: "b", secret: secretA},
	}}
	options := appOptions(clockedPackage(func(c *laravelgoogle2fa.Config) {
		c.Lifetime = 1
		c.ForbidOldPasswords = true
	}), nil)
	options.Users = []laravel.UserProvider{laravel.Users[fixtureUser](users)}
	options.Logger = slog.New(slog.NewTextHandler(t.Output(), nil))
	options.Routes.Bare = func(route *routing.Router, _ *config.Config) {
		group := route.Middleware(middleware.StartSession{Store: session.NewMemoryStore(time.Hour)}, auth.Session[fixtureUser]{})
		group.Post("/signin/{id}", func(r *web.Request) *web.Response {
			user, err := users.Find(r, r.PathValue("id"))
			if err != nil {
				return web.Fail(err)
			}
			if user == nil {
				return web.Abort(http.StatusNotFound)
			}
			if err := auth.Login(r, user, false); err != nil {
				return web.Fail(err)
			}
			return web.NoContent()
		})
		group.Post("/seed/{mode}", func(r *web.Request) *web.Response {
			store := laravelgoogle2fa.NewLaravelSessionStore(r.Session())
			a := laravelgoogle2fa.Boot(laravelgoogle2fa.From(r), store)
			switch r.PathValue("mode") {
			case "guest":
				if err := a.Login("a", secretA, fixtureNow); err != nil {
					return web.Fail(err)
				}
			case "missing":
				store.Forget(a.SessionKey(laravelgoogle2fa.SessionAuthTime))
			case "future":
				store.PutUint64(a.SessionKey(laravelgoogle2fa.SessionAuthTime), fixtureNow+120)
			}
			return web.NoContent()
		})
		group.Get("/state", func(r *web.Request) *web.Response {
			store := laravelgoogle2fa.NewLaravelSessionStore(r.Session())
			a := laravelgoogle2fa.Boot(laravelgoogle2fa.From(r), store)
			assertCleared(t, a, store)
			return web.NoContent()
		})
		group.Get("/expired-state", func(r *web.Request) *web.Response {
			store := laravelgoogle2fa.NewLaravelSessionStore(r.Session())
			a := laravelgoogle2fa.Boot(laravelgoogle2fa.From(r), store)
			assertApprovalExpired(t, a, store)
			return web.NoContent()
		})
		group.Middleware(laravelgoogle2fa.Middleware[fixtureUser]{}).
			Any("/protected", func(*web.Request) *web.Response { return web.NoContent() })
		group.Middleware(laravelgoogle2fa.StatelessMiddleware[fixtureUser]{}).
			Post("/stateless", func(*web.Request) *web.Response { return web.NoContent() })
	}
	app := mustApp(t, options)
	svc := laravelgoogle2fa.From(app.Context(context.Background()))
	b := browser{app: app, cookies: make(map[string]*http.Cookie)}
	send := func(method, path, body string, status int) *httptest.ResponseRecorder {
		t.Helper()
		rec := b.request(method, path, "application/x-www-form-urlencoded", body)
		requireStatus(t, rec, status)
		return rec
	}
	submit := func(secret string) {
		t.Helper()
		send(http.MethodPost, "/protected", "one_time_password="+currentOTP(t, svc, secret), http.StatusNoContent)
	}
	send(http.MethodPost, "/seed/guest", "", 204)
	send(http.MethodGet, "/protected", "", 204)
	send(http.MethodGet, "/state", "", 204)

	send(http.MethodPost, "/signin/a", "", 204)
	get := send(http.MethodGet, "/protected", "", 200)
	if get.Body.String() != "One-time password required." || get.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected GET challenge: %s", get.Body.String())
	}
	submit(secretA)
	send(http.MethodPost, "/stateless", "", 400)
	send(http.MethodPost, "/stateless", "one_time_password="+currentOTP(t, svc, secretA), 204)
	send(http.MethodGet, "/protected", "", 204)
	send(http.MethodPost, "/signin/b", "", 204)
	send(http.MethodPost, "/protected", "", 400)
	send(http.MethodGet, "/state", "", 204)

	submit(secretA)
	users.byID["b"] = fixtureUser{id: "b", secret: secretB}
	send(http.MethodPost, "/protected", "", 400)
	send(http.MethodGet, "/state", "", 204)
	submit(secretB)
	send(http.MethodPost, "/seed/missing", "", 204)
	send(http.MethodPost, "/protected", "", 400)
	send(http.MethodGet, "/expired-state", "", 204)
	// Already-consumed step is still blocked after approval expires.
	send(http.MethodPost, "/protected", "one_time_password="+currentOTP(t, svc, secretB), 422)
	// Next step within the configured window succeeds.
	nextCodeB, err := svc.Google2FA().OATHTOTPAtUnix(secretB, fixtureNow+30)
	if err != nil {
		t.Fatal(err)
	}
	send(http.MethodPost, "/protected", "one_time_password="+nextCodeB, 204)
	send(http.MethodPost, "/seed/future", "", 204)
	send(http.MethodPost, "/protected", "", 400)
	send(http.MethodGet, "/expired-state", "", 204)
	send(http.MethodPost, "/protected", "one_time_password="+nextCodeB, 422)

	users.byID["b"] = fixtureUser{id: "b"}
	send(http.MethodPost, "/protected", "", 204)
	send(http.MethodGet, "/state", "", 204)
	users.byID["b"] = fixtureUser{id: "b", secret: secretB}
	submit(secretB)
	users.byID["b"] = fixtureUser{id: "b", secret: "synthetic-invalid!"}
	failed := send(http.MethodPost, "/protected", "", 500)
	if strings.Contains(failed.Body.String(), "synthetic-invalid!") {
		t.Fatal("500 response exposed the stored credential")
	}
	send(http.MethodGet, "/state", "", 204)
}

// TestStatelessMiddlewareBodyInput exercises auth.Via, body formats, limits and raw-body preservation.
func TestStatelessMiddlewareBodyInput(t *testing.T) {
	options := appOptions(clockedPackage(func(c *laravelgoogle2fa.Config) {
		c.OTPInput = "otp"
	}), nil)
	protect := laravelgoogle2fa.StatelessMiddleware[fixtureUser]{}
	options.Routes.Bare = func(route *routing.Router, _ *config.Config) {
		group := route.Middleware(fixtureGuard(), protect)
		group.Post("/body", func(r *web.Request) *web.Response {
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				return web.Fail(err)
			}
			return web.Text(string(raw)).WithStatus(http.StatusAccepted)
		})
		group.Post("/small", func(*web.Request) *web.Response { return web.NoContent() }).
			Limits(web.Limits{Body: 32, Uploads: 128, Fields: 4, Files: 1})
		route.Middleware(fixtureGuard(), laravelgoogle2fa.Middleware[fixtureUser]{}).
			Post("/needs-session", func(*web.Request) *web.Response { return web.NoContent() })
	}
	app := mustApp(t, options)
	b := browser{app: app}
	code := currentOTP(t, laravelgoogle2fa.From(app.Context(context.Background())), secretA)

	var multipartBody bytes.Buffer
	writer := multipart.NewWriter(&multipartBody)
	if err := writer.WriteField("otp", code); err != nil {
		t.Fatal(err)
	}
	if err := writer.WriteField("file", "synthetic field data"); err != nil {
		t.Fatal(err)
	}
	file, err := writer.CreateFormFile("file", "fixture.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(file, "synthetic file data"); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name, mediaType, body string
	}{
		{"json string", "application/json", fmt.Sprintf(`{"otp":%q,"other":"retained"}`, code)},
		{"json number", "application/json", fmt.Sprintf(`{"otp":%s}`, code)},
		{"form", "application/x-www-form-urlencoded", url.Values{"otp": {code}, "other": {"retained"}}.Encode()},
		{"multipart", writer.FormDataContentType(), multipartBody.String()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for range 2 {
				rec := b.request(http.MethodPost, "/body?otp=wrong", tc.mediaType, tc.body)
				requireStatus(t, rec, http.StatusAccepted)
				if rec.Body.String() != tc.body {
					t.Fatalf("downstream body changed (%d bytes, want %d)", rec.Body.Len(), len(tc.body))
				}
			}
		})
	}

	for _, tc := range []struct {
		path, mediaType, body string
		status                int
	}{
		{"/body?otp=" + code, "", "", 400},
		{"/body?otp=" + code, "application/json", `{"otp":"wrong"}`, 422},
		{"/body", "application/json", `{"otp":` + code + `.0}`, 422},
		{"/body", "application/json", `["` + code + `"]`, 400},
		{"/body", "application/json", `{"otp":true}`, 400},
		{"/body", "application/json", `{"otp":`, 400},
		{"/body", "application/x-www-form-urlencoded", "otp=%", 400},
		{"/body", "multipart/form-data", "otp=" + code, 400},
		{"/small", "application/json", `{"otp":"` + strings.Repeat("x", 64) + `"}`, 413},
		{"/small", writer.FormDataContentType(), multipartBody.String(), 413},
		{"/needs-session", "application/json", fmt.Sprintf(`{"otp":%q}`, code), 500},
	} {
		requireStatus(t, b.request(http.MethodPost, tc.path, tc.mediaType, tc.body), tc.status)
	}
}

// TestMiddlewareChallengeResponder checks response negotiation, cache policy, and a custom responder.
func TestMiddlewareChallengeResponder(t *testing.T) {
	options := appOptions(clockedPackage(func(c *laravelgoogle2fa.Config) {
		c.ErrorMessages.WrongOTP = "Fixture invalid OTP."
	}), nil)
	var seen laravelgoogle2fa.ChallengeContext
	options.Routes.Bare = func(route *routing.Router, _ *config.Config) {
		group := route.Middleware(fixtureGuard())
		handle := func(*web.Request) *web.Response { return web.NoContent() }
		group.Middleware(laravelgoogle2fa.StatelessMiddleware[fixtureUser]{}).Post("/default", handle)
		group.Middleware(laravelgoogle2fa.StatelessMiddleware[fixtureUser]{
			OnChallenge: func(_ *web.Request, ctx laravelgoogle2fa.ChallengeContext) *web.Response {
				seen = ctx
				return web.Text("Custom OTP form").WithStatus(ctx.Status).WithHeader("Cache-Control", "no-store")
			},
		}).Post("/custom", handle)
	}
	app := mustApp(t, options)
	request := func(path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "https://example.test"+path, strings.NewReader(body))
		r.Header.Set("Accept", "application/json")
		r.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		app.ServeHTTP(rec, r)
		return rec
	}
	rec := request("/default", `{"one_time_password":"wrong"}`)
	requireStatus(t, rec, 422)
	if !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") ||
		rec.Header().Get("Cache-Control") != "no-store" || rec.Body.String() != `{"message":"Fixture invalid OTP."}` {
		t.Fatalf("unexpected JSON challenge: %s, %v", rec.Body.String(), rec.Header())
	}
	rec = request("/custom", "{}")
	requireStatus(t, rec, 400)
	if seen.Status != 400 || seen.OTPStatus != laravelgoogle2fa.OTPStatusEmpty || !seen.WantsJSON ||
		seen.Message != "One Time Password cannot be empty." || rec.Body.String() != "Custom OTP form" {
		t.Fatalf("custom challenge: %+v, %q", seen, rec.Body.String())
	}
}

// TestMiddlewareNegativeClock checks that a pre-epoch clock fails the route closed.
func TestMiddlewareNegativeClock(t *testing.T) {
	options := appOptions(clockedPackage(func(c *laravelgoogle2fa.Config) {
		c.Clock = func() time.Time { return time.Unix(-1, 0) }
	}), nil)
	options.Routes.Bare = func(route *routing.Router, _ *config.Config) {
		route.Middleware(fixtureGuard(), laravelgoogle2fa.StatelessMiddleware[fixtureUser]{}).
			Post("/api", func(*web.Request) *web.Response { return web.NoContent() })
	}
	b := browser{app: mustApp(t, options)}
	requireStatus(t, b.request(http.MethodPost, "/api", "", ""), 500)
}

// TestMiddlewareEmptySubjectFailsClosed ensures an enrolled user with an empty
// AuthIdentifier cannot bypass stateful or stateless 2FA as a guest.
func TestMiddlewareEmptySubjectFailsClosed(t *testing.T) {
	emptyIDGuard := auth.Via(func(*web.Request) (*fixtureUser, error) {
		return &fixtureUser{id: "", secret: secretA}, nil
	})
	var reached bool
	options := appOptions(clockedPackage(), nil)
	options.Routes.Bare = func(route *routing.Router, _ *config.Config) {
		handler := func(*web.Request) *web.Response {
			reached = true
			return web.NoContent()
		}
		route.Middleware(
			middleware.StartSession{Store: session.NewMemoryStore(time.Hour)},
			emptyIDGuard,
			laravelgoogle2fa.Middleware[fixtureUser]{},
		).Get("/stateful", handler)
		route.Middleware(
			emptyIDGuard,
			laravelgoogle2fa.StatelessMiddleware[fixtureUser]{},
		).Post("/stateless", handler)
	}
	b := browser{app: mustApp(t, options), cookies: make(map[string]*http.Cookie)}
	requireStatus(t, b.request(http.MethodGet, "/stateful", "", ""), http.StatusInternalServerError)
	requireStatus(t, b.request(http.MethodPost, "/stateless", "", ""), http.StatusInternalServerError)
	if reached {
		t.Fatal("protected handler ran for enrolled user with empty subject")
	}
}

// TestMiddlewareUninitializedServiceFailsClosed ensures a zero-value Service
// registered directly in the container fails closed on both middleware variants,
// while an explicitly disabled service built with NewService permits access.
type zeroServicePackage struct{}

func (zeroServicePackage) Register(app *laravel.Registrar) error {
	app.Services(&laravelgoogle2fa.Service{})
	return nil
}

func TestMiddlewareUninitializedServiceFailsClosed(t *testing.T) {
	var reached bool
	options := appOptions(zeroServicePackage{}, nil)
	options.Routes.Bare = func(route *routing.Router, _ *config.Config) {
		handler := func(*web.Request) *web.Response {
			reached = true
			return web.NoContent()
		}
		route.Middleware(
			middleware.StartSession{Store: session.NewMemoryStore(time.Hour)},
			fixtureGuard(),
			laravelgoogle2fa.Middleware[fixtureUser]{},
		).Get("/stateful", handler)
		route.Middleware(
			fixtureGuard(),
			laravelgoogle2fa.StatelessMiddleware[fixtureUser]{},
		).Post("/stateless", handler)
	}
	b := browser{app: mustApp(t, options), cookies: make(map[string]*http.Cookie)}
	requireStatus(t, b.request(http.MethodGet, "/stateful", "", ""), http.StatusInternalServerError)
	requireStatus(t, b.request(http.MethodPost, "/stateless", "", ""), http.StatusInternalServerError)
	if reached {
		t.Fatal("protected handler ran with an uninitialized zero-value Service")
	}

	// Explicitly disabled service created via Package/NewService still passes.
	disabledOpts := appOptions(clockedPackage(func(c *laravelgoogle2fa.Config) { c.Enabled = false }), nil)
	disabledOpts.Routes.Bare = func(route *routing.Router, _ *config.Config) {
		handler := func(*web.Request) *web.Response { return web.NoContent() }
		route.Middleware(
			middleware.StartSession{Store: session.NewMemoryStore(time.Hour)},
			fixtureGuard(),
			laravelgoogle2fa.Middleware[fixtureUser]{},
		).Get("/stateful", handler)
		route.Middleware(
			fixtureGuard(),
			laravelgoogle2fa.StatelessMiddleware[fixtureUser]{},
		).Post("/stateless", handler)
	}
	db := browser{app: mustApp(t, disabledOpts), cookies: make(map[string]*http.Cookie)}
	requireStatus(t, db.request(http.MethodGet, "/stateful", "", ""), http.StatusNoContent)
	requireStatus(t, db.request(http.MethodPost, "/stateless", "", ""), http.StatusNoContent)
}

func fixtureGuard() web.Middleware {
	return auth.Via(func(*web.Request) (*fixtureUser, error) {
		return &fixtureUser{id: "a", secret: secretA}, nil
	})
}
