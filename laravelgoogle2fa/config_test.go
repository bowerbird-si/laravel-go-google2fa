package laravelgoogle2fa_test

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bowerbird-si/laravel-go-google2fa"
	"github.com/bowerbird-si/laravel-go-google2fa/laravelgoogle2fa"
	laravel "go.laravel.com"
	"go.laravel.com/config"
)

// TestConfigDefaultsAndEnvironment checks the PHP configuration defaults and overrides.
func TestConfigDefaultsAndEnvironment(t *testing.T) {
	cfg := laravelgoogle2fa.DefaultConfig()
	if !cfg.Enabled || cfg.Lifetime != 0 || !cfg.KeepAlive || !cfg.ThrowExceptions ||
		cfg.SessionVar != "google2fa" || cfg.OTPInput != "one_time_password" || cfg.Window != 1 ||
		cfg.ForbidOldPasswords || cfg.Algorithm != google2fa.AlgorithmSHA1 || cfg.OTPLength != 6 ||
		cfg.KeyRegeneration != 30 || !cfg.EnforceGoogleAuthenticatorCompatibility || cfg.StripCodeWhitespace {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	for status, want := range map[int]string{
		http.StatusBadRequest:          "One Time Password cannot be empty.",
		http.StatusUnprocessableEntity: "The 'One Time Password' typed was wrong.",
		http.StatusOK:                  "An unknown error has occurred. Please try again.",
	} {
		if got := cfg.ErrorMessages.ForStatus(status); got != want {
			t.Errorf("status %d: got %q, want %q", status, got, want)
		}
	}
	for _, values := range []struct {
		truth     string
		falsehood string
	}{
		{"TrUe", "FaLsE"}, {"1", "0"}, {"ON", "OFF"}, {"YES", "NO"}, {"(TRUE)", "(FALSE)"},
	} {
		env := config.NewEnv(map[string]string{
			"OTP_ENABLED": values.falsehood, "OTP_KEEP_ALIVE": values.truth, "OTP_THROW_EXCEPTION": values.falsehood,
			"OTP_LIFETIME": "18446744073709551615",
		})
		got := laravelgoogle2fa.ConfigFromEnv(env)
		if got.Enabled || !got.KeepAlive || got.ThrowExceptions || got.Lifetime != math.MaxUint64 || env.Err() != nil {
			t.Fatalf("unexpected configuration: %s (%v)", got, env.Err())
		}
	}
	env := config.NewEnv(map[string]string{"OTP_ENABLED": "maybe", "OTP_KEEP_ALIVE": "2", "OTP_LIFETIME": "-1", "OTP_THROW_EXCEPTION": "enabled"})
	got := laravelgoogle2fa.ConfigFromEnv(env)
	if !got.Enabled || !got.KeepAlive || got.Lifetime != 0 || !got.ThrowExceptions {
		t.Fatalf("malformed override changed defaults: %s", got)
	}
	for _, name := range []string{"OTP_ENABLED", "OTP_KEEP_ALIVE", "OTP_LIFETIME", "OTP_THROW_EXCEPTION"} {
		if err := env.Err(); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("missing recorded error for %s: %v", name, err)
		}
	}
}

// TestProviderBoot validates package registration and isolates config per app.
func TestProviderBoot(t *testing.T) {
	pkg := laravelgoogle2fa.New(nil, func(c *laravelgoogle2fa.Config) { c.Lifetime++ })
	first := mustApp(t, appOptions(pkg, map[string]string{"OTP_LIFETIME": "4"}))
	second := mustApp(t, appOptions(pkg, map[string]string{"OTP_LIFETIME": "7"}))
	firstCtx := first.Context(context.Background())
	secondCtx := second.Context(context.Background())
	one, two := laravelgoogle2fa.From(firstCtx), laravelgoogle2fa.From(secondCtx)
	if one == two || laravelgoogle2fa.ConfigFrom(firstCtx).Lifetime != 5 || two.Config().Lifetime != 8 {
		t.Fatal("package did not build independent services after applying env")
	}
	copied := one.Config()
	copied.Lifetime = 100
	engine := one.Google2FA()
	*engine = *google2fa.Default()
	if one.Config().Lifetime != 5 || two.Config().Lifetime != 8 {
		t.Fatal("editing returned configuration changed a service")
	}
	if defaults := mustApp(t, appOptions(&laravelgoogle2fa.Package{}, nil)); !laravelgoogle2fa.ConfigFrom(defaults.Context(context.Background())).Enabled {
		t.Fatal("zero-value Package did not install defaults")
	}
	for _, tc := range []struct {
		name string
		pkg  laravel.Package
		env  map[string]string
	}{
		{name: "invalid env", pkg: pkg, env: map[string]string{"OTP_ENABLED": "maybe"}},
		{name: "invalid callback", pkg: laravelgoogle2fa.New(func(c *laravelgoogle2fa.Config) { c.KeyRegeneration = 0 })},
		{name: "nil package", pkg: (*laravelgoogle2fa.Package)(nil)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app, err := laravel.New(appOptions(tc.pkg, tc.env))
			if err == nil {
				app.Close()
				t.Fatal("expected invalid boot to fail")
			}
		})
	}
}

// TestConfigValidationAndServiceHelpers exercises core configuration and forwarding.
func TestConfigValidationAndServiceHelpers(t *testing.T) {
	for name, change := range map[string]func(*laravelgoogle2fa.Config){
		"namespace": func(c *laravelgoogle2fa.Config) { c.SessionVar = "" },
		"input":     func(c *laravelgoogle2fa.Config) { c.OTPInput = " " },
		"window":    func(c *laravelgoogle2fa.Config) { c.Window = google2fa.MaxWindow + 1 },
		"digits":    func(c *laravelgoogle2fa.Config) { c.OTPLength = 0 },
		"algorithm": func(c *laravelgoogle2fa.Config) { c.Algorithm = "invalid" },
	} {
		t.Run(name, func(t *testing.T) {
			c := laravelgoogle2fa.DefaultConfig()
			change(&c)
			if c.Validate() == nil {
				t.Fatal("invalid configuration accepted")
			}
		})
	}

	svc := service(t, func(c *laravelgoogle2fa.Config) {
		c.OTPLength = 8
		c.Algorithm = google2fa.AlgorithmSHA256
		c.KeyRegeneration = 60
		c.Window = 0
		c.StripCodeWhitespace = true
		c.EnforceGoogleAuthenticatorCompatibility = false
		c.ErrorMessages.Unknown = "hidden-config-value"
	})
	c := svc.Config()
	for _, formatted := range []string{fmt.Sprint(c), fmt.Sprintf("%#v", c), c.LogValue().String()} {
		if strings.Contains(formatted, "hidden-config-value") {
			t.Fatalf("config diagnostic included configured message: %s", formatted)
		}
	}
	engine := svc.Google2FA()
	if engine.Window() != 0 || engine.Algorithm() != google2fa.AlgorithmSHA256 || engine.OTPLength() != 8 ||
		engine.KeyRegeneration() != 60 || engine.EnforceGoogleAuthenticatorCompatibility() {
		t.Fatal("engine configuration was not forwarded")
	}
	*engine = *google2fa.Default()
	for _, generate := range []func() (string, error){
		svc.GenerateDefaultSecretKey,
		func() (string, error) { return svc.GenerateSecretKey(24) },
		func() (string, error) { return svc.GenerateSecretKeyWithPrefix(24, []byte("fixture")) },
	} {
		secret, err := generate()
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.Google2FA().ValidateSecret(secret); err != nil {
			t.Fatal(err)
		}
	}
	if uri, err := svc.GetQRCodeURL("Fixture", "Account", secretA); err != nil || !strings.Contains(uri, "algorithm=SHA256&digits=8&period=60") {
		t.Fatalf("unexpected provisioning URI parameters (error: %v)", err)
	}
	code, err := svc.GetCurrentOTP(secretA)
	if err != nil || len(code) != 8 {
		t.Fatalf("GetCurrentOTP: width %d, error %v", len(code), err)
	}
	if ok, err := svc.VerifyKey(secretA, " "+code+" "); !ok || err != nil {
		t.Fatalf("VerifyKey: %v, %v", ok, err)
	}
	now := time.Unix(fixtureNow, 0)
	if ok, err := svc.VerifyKeyAt(secretA, code, now); !ok || err != nil {
		t.Fatalf("VerifyKeyAt: %v, %v", ok, err)
	}
	step, ok, err := svc.VerifyKeyNewer(secretA, code, nil, nil)
	if step != fixtureNow/60 || !ok || err != nil {
		t.Fatalf("VerifyKeyNewer: %d, %v, %v", step, ok, err)
	}
	if _, ok, err := svc.VerifyKeyNewerAt(secretA, code, &step, nil, now); ok || err != nil {
		t.Fatalf("VerifyKeyNewerAt replay: %v, %v", ok, err)
	}
}

func appOptions(pkg laravel.Package, override map[string]string) laravel.Options {
	env := map[string]string{
		"APP_KEY":          "base64:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
		"APP_URL":          "https://example.test",
		"APP_ENV":          "testing",
		"APP_DEBUG":        "false",
		"SESSION_DRIVER":   "memory",
		"CACHE_STORE":      "memory",
		"QUEUE_CONNECTION": "sync",
	}
	for key, value := range override {
		env[key] = value
	}
	return laravel.Options{
		Env:      config.NewEnv(env),
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Packages: []laravel.Package{pkg},
	}
}

func mustApp(t *testing.T, opts laravel.Options) *laravel.App {
	t.Helper()
	app, err := laravel.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := app.Close(); err != nil {
			t.Error(err)
		}
	})
	return app
}
