package laravelgoogle2fa_test

import (
	"html"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-google2fa"
	"github.com/bowerbird-si/laravel-go-google2fa/laravelgoogle2fa"
)

func TestCookbookEnrollmentAndAtomicReplay(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	cfg := laravelgoogle2fa.DefaultConfig()
	cfg.Clock = func() time.Time { return now }
	svc, err := laravelgoogle2fa.NewService(cfg)
	if err != nil {
		t.Fatal(err)
	}

	// Recipe 1: StartEnrollment + ConfirmEnrollment
	secret, err := svc.GenerateDefaultSecretKey()
	if err != nil {
		t.Fatal(err)
	}
	uri, err := svc.GetQRCodeURL("Acme Corp", "account-1", secret)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(uri, "otpauth://totp/Acme%20Corp:account-1?secret=") {
		t.Fatalf("provisioning URI missing expected prefix (len=%d)", len(uri))
	}
	code, err := svc.GetCurrentOTP(secret)
	if err != nil {
		t.Fatal(err)
	}
	matched, ok, err := svc.VerifyKeyNewer(secret, code, nil, nil)
	if err != nil || !ok {
		t.Fatalf("confirm enrollment failed: ok=%v err=%v", ok, err)
	}

	// Recipe 2: Database-backed atomic replay prevention
	stored := matched
	verifyOnce := func(candidate string) (bool, error) {
		step, valid, err := svc.VerifyKeyNewer(secret, candidate, &stored, nil)
		if err != nil || !valid {
			return false, err
		}
		if step <= stored {
			return false, nil
		}
		stored = step
		return true, nil
	}
	if replayed, err := verifyOnce(code); err != nil || replayed {
		t.Fatalf("replayed enrollment code should be rejected: ok=%v err=%v", replayed, err)
	}

	// Next step succeeds and advances stored counter.
	now = now.Add(30 * time.Second)
	nextCode, err := svc.GetCurrentOTP(secret)
	if err != nil {
		t.Fatal(err)
	}
	if accepted, err := verifyOnce(nextCode); err != nil || !accepted {
		t.Fatalf("next step code should pass: ok=%v err=%v", accepted, err)
	}
}

func TestCookbookCustomChallengeAndStatelessRoutes(t *testing.T) {
	const secret = "ADUMJO5634NPDEKW"
	fixed := time.Unix(786_402_000, 0)
	user := fixtureUser{id: "42", secret: secret}
	users := fixtureUsers{byID: map[string]fixtureUser{"42": user}}

	opts := appOptions(laravelgoogle2fa.New(func(cfg *laravelgoogle2fa.Config) {
		cfg.Clock = func() time.Time { return fixed }
	}), nil)
	opts.Users = []laravel.UserProvider{laravel.Users[fixtureUser](users)}
	opts.Logger = slog.New(slog.NewTextHandler(t.Output(), nil))
	opts.Middleware = func(m *laravel.Middleware, _ *config.Config) {
		m.Web.Append(auth.Session[fixtureUser]{})
	}
	opts.Routes.Web = func(route *routing.Router, _ *config.Config) {
		route.Get("/login", func(r *web.Request) *web.Response {
			if err := auth.Login(r, &user, false); err != nil {
				return web.Fail(err)
			}
			return web.NoContent()
		})
		guard := laravelgoogle2fa.Middleware[fixtureUser]{
			OnChallenge: func(r *web.Request, ctx laravelgoogle2fa.ChallengeContext) *web.Response {
				if ctx.WantsJSON {
					return web.JSON(map[string]any{
						"status":  ctx.OTPStatus,
						"message": ctx.Message,
					}).WithStatus(ctx.Status).WithHeader("Cache-Control", "no-store")
				}
				body := `<form method="post"><input type="hidden" name="_token" value="` +
					html.EscapeString(r.Session().Token()) + `"><p>` +
					html.EscapeString(ctx.Message) +
					`</p><input name="one_time_password" inputmode="numeric" autocomplete="one-time-code"></form>`
				return web.HTML(body).
					WithStatus(ctx.Status).
					WithHeader("Cache-Control", "no-store")
			},
		}
		route.Middleware(auth.Authenticate{}, guard).Any("/settings/security", func(_ *web.Request) *web.Response {
			return web.Text("security settings")
		})
	}
	opts.Routes.API = func(route *routing.Router, _ *config.Config) {
		apiGuard := func(_ *web.Request) (*fixtureUser, error) {
			u := user
			return &u, nil
		}
		route.Middleware(
			auth.Via(apiGuard),
			laravelgoogle2fa.StatelessMiddleware[fixtureUser]{},
		).Post("/keys/revoke-all", func(_ *web.Request) *web.Response {
			return web.Text("revoked")
		})
	}
	app := mustApp(t, opts)

	// Recipe 3: Full Web middleware stack (including CSRF): GET renders HTML form with
	// _token and Cache-Control: no-store, POST with wrong OTP returns 422, POST with
	// valid OTP approves the session, and a subsequent GET reaches the protected route.
	client := &browser{app: app, cookies: map[string]*http.Cookie{}}
	requireStatus(t, client.request(http.MethodGet, "/login", "", ""), http.StatusNoContent)
	rec := client.request(http.MethodGet, "/settings/security", "", "")
	requireStatus(t, rec, http.StatusOK)
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	formHTML := rec.Body.String()
	const tokenPrefix = `name="_token" value="`
	start := strings.Index(formHTML, tokenPrefix)
	if start < 0 {
		t.Fatalf("expected CSRF _token input in challenge form, got %q", formHTML)
	}
	rest := formHTML[start+len(tokenPrefix):]
	end := strings.IndexByte(rest, '"')
	if end <= 0 {
		t.Fatalf("malformed _token input in challenge form")
	}
	csrfToken := rest[:end]
	if !strings.Contains(formHTML, `<input name="one_time_password"`) {
		t.Fatalf("expected HTML challenge form, got %q", formHTML)
	}

	code, err := google2fa.Default().OATHTOTPAt(secret, fixed)
	if err != nil {
		t.Fatal(err)
	}
	requireStatus(t, client.request(http.MethodPost, "/settings/security", "application/x-www-form-urlencoded",
		"_token="+csrfToken+"&one_time_password=000000"), http.StatusUnprocessableEntity)
	approved := client.request(http.MethodPost, "/settings/security", "application/x-www-form-urlencoded",
		"_token="+csrfToken+"&one_time_password="+code)
	requireStatus(t, approved, http.StatusOK)
	if approved.Body.String() != "security settings" {
		t.Fatalf("approved POST body = %q, want security settings", approved.Body.String())
	}
	cached := client.request(http.MethodGet, "/settings/security", "", "")
	requireStatus(t, cached, http.StatusOK)
	if cached.Body.String() != "security settings" {
		t.Fatalf("cached GET body = %q, want security settings", cached.Body.String())
	}

	// Recipe 4: Stateless API route rejects missing OTP (400) and accepts valid JSON body (200).
	missingReq := httptest.NewRequest(http.MethodPost, "https://example.test/api/keys/revoke-all", nil)
	missingReq.Header.Set("Accept", "application/json")
	missingRec := httptest.NewRecorder()
	app.ServeHTTP(missingRec, missingReq)
	requireStatus(t, missingRec, http.StatusBadRequest)

	validReq := httptest.NewRequest(http.MethodPost, "https://example.test/api/keys/revoke-all",
		strings.NewReader(`{"one_time_password":"`+code+`"}`))
	validReq.Header.Set("Accept", "application/json")
	validReq.Header.Set("Content-Type", "application/json")
	validRec := httptest.NewRecorder()
	app.ServeHTTP(validRec, validReq)
	requireStatus(t, validRec, http.StatusOK)
}

func TestCookbookRememberMeAndLifecycle(t *testing.T) {
	const secret = "ADUMJO5634NPDEKW"
	const now uint64 = 786_402_000

	cfg := laravelgoogle2fa.DefaultConfig()
	cfg.Lifetime = 1
	cfg.KeepAlive = true
	cfg.ForbidOldPasswords = true
	cfg.Clock = func() time.Time { return time.Unix(int64(now), 0) }
	svc, err := laravelgoogle2fa.NewService(cfg)
	if err != nil {
		t.Fatal(err)
	}

	// Recipe 5: Remember-me login binding
	rememberStore := new(laravelgoogle2fa.MemorySessionStore)
	rememberAuth := laravelgoogle2fa.Boot(svc, rememberStore)
	user := fixtureUser{id: "7", secret: secret}
	if ok, err := rememberAuth.LoginViaRememberUser(true, user, now); err != nil || !ok {
		t.Fatalf("LoginViaRememberUser failed: ok=%v err=%v", ok, err)
	}
	if ok, err := rememberAuth.TwoFactorAuthStillValid("7", secret, now+10); err != nil || !ok {
		t.Fatalf("expected bound session after remember login: ok=%v err=%v", ok, err)
	}

	// Recipe 6: Deterministic session lifecycle
	store := new(laravelgoogle2fa.MemorySessionStore)
	a := laravelgoogle2fa.Boot(svc, store)
	code, err := svc.GetCurrentOTP(secret)
	if err != nil {
		t.Fatal(err)
	}
	status, err := a.CheckOTP("user-1", secret, code, now)
	if err != nil || status != laravelgoogle2fa.OTPStatusValid {
		t.Fatalf("CheckOTP got (%v, %v), want (valid, nil)", status, err)
	}
	if ok, err := a.IsAuthenticated("user-1", secret, "", now+30); err != nil || !ok {
		t.Fatalf("expected active session: ok=%v err=%v", ok, err)
	}
	if _, ok, err := a.VerifyGoogle2FA(secret, code, now); err != nil || ok {
		t.Fatalf("expected replay rejection: ok=%v err=%v", ok, err)
	}
	if ok, err := a.IsAuthenticated("user-1", secret, "", now+30+180); err != nil || ok {
		t.Fatalf("expected expired session: ok=%v err=%v", ok, err)
	}
}
