package laravelgoogle2fa

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/bowerbird-si/laravel-go-google2fa"
	laravel "go.laravel.com"
)

var _ laravel.Package = (*Package)(nil)

// Package installs the per-application service, like PHP's
// Google2FAServiceProvider. Its zero value installs the defaults.
type Package struct {
	configure []func(*Config)
}

// New creates a Package. Callbacks run in order after the PHP OTP_* environment
// settings are read. For example, New(func(c *Config) { c.Lifetime = 10 })
// sets a ten-minute lifetime.
func New(configure ...func(cfg *Config)) *Package {
	return &Package{configure: slices.Clone(configure)}
}

// Register validates configuration and installs a fresh Service in app, like
// PHP's binding of pragmarx.google2fa.
func (p *Package) Register(app *laravel.Registrar) error {
	if p == nil {
		return errors.New("laravelgoogle2fa: package is nil")
	}

	env := app.Env()
	cfg := ConfigFromEnv(env)
	if err := env.Err(); err != nil {
		return fmt.Errorf("laravelgoogle2fa: %w", err)
	}
	for _, configure := range p.configure {
		if configure != nil {
			configure(&cfg)
		}
	}
	svc, err := NewService(cfg)
	if err != nil {
		return err
	}
	app.Services(svc)
	return nil
}

// Service holds immutable, concurrent-safe configuration and an OTP engine.
// It corresponds to the PHP pragmarx.google2fa container service. Construct one
// with NewService; a zero-value Service fails closed in Authenticator.
type Service struct {
	initialized bool
	config      Config
	engine      google2fa.Google2FA
}

// NewService creates a service without a Laravel application, for example
// NewService(DefaultConfig()) in a unit test.
func NewService(cfg Config) (*Service, error) {
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	engine, err := cfg.BuildGoogle2FA()
	if err != nil {
		return nil, fmt.Errorf("laravelgoogle2fa: %w", err)
	}
	return &Service{initialized: true, config: cfg, engine: *engine}, nil
}

func (s *Service) isInitialized() bool {
	return s != nil && s.initialized
}

// Config returns a copy of the active PHP google2fa settings.
func (s *Service) Config() Config { return s.config }

// Google2FA returns a copy of the configured PHP Google2FA engine.
func (s *Service) Google2FA() *google2fa.Google2FA {
	engine := s.engine
	return &engine
}

// GenerateSecretKey generates a Base32 key, like PHP's generateSecretKey(32).
func (s *Service) GenerateSecretKey(length int) (string, error) {
	return s.engine.GenerateSecretKey(length)
}

// GenerateDefaultSecretKey generates a Base32 key using PHP's default length.
func (s *Service) GenerateDefaultSecretKey() (string, error) {
	return s.engine.GenerateDefaultSecretKey()
}

// GenerateSecretKeyWithPrefix generates a Base32 key with a raw prefix, like
// PHP's generateSecretKey with a prefix argument.
func (s *Service) GenerateSecretKeyWithPrefix(length int, prefix []byte) (string, error) {
	return s.engine.GenerateSecretKeyWithPrefix(length, prefix)
}

// GetCurrentOTP returns the current code, like PHP's getCurrentOtp.
func (s *Service) GetCurrentOTP(secret string) (string, error) {
	return s.engine.GetCurrentOTP(secret)
}

// GetQRCodeURL builds the enrollment URI, like PHP's getQRCodeUrl.
func (s *Service) GetQRCodeURL(company, holder, secret string) (string, error) {
	return s.engine.GetQRCodeURL(company, holder, secret)
}

// VerifyKey checks a code at the service clock, like PHP's verifyKey.
func (s *Service) VerifyKey(secret, code string) (bool, error) {
	return s.engine.VerifyKey(secret, code)
}

// VerifyKeyAt checks a code at a supplied time, like PHP's verifyKey with a
// timestamp argument.
func (s *Service) VerifyKeyAt(secret, code string, t time.Time) (bool, error) {
	return s.engine.VerifyKeyAt(secret, code, t)
}

// VerifyKeyNewer checks for a code newer than oldTimestamp at the service clock,
// like PHP's verifyKeyNewer. A nil oldTimestamp accepts the first matching step.
func (s *Service) VerifyKeyNewer(secret, code string, oldTimestamp, window *uint64) (uint64, bool, error) {
	return s.engine.VerifyKeyNewer(secret, code, oldTimestamp, window)
}

// VerifyKeyNewerAt checks for a code newer than oldTimestamp at a supplied time,
// like PHP's verifyKeyNewer with a timestamp argument.
func (s *Service) VerifyKeyNewerAt(secret, code string, oldTimestamp, window *uint64, t time.Time) (uint64, bool, error) {
	return s.engine.VerifyKeyNewerAt(secret, code, oldTimestamp, window, t)
}

func (s *Service) now() time.Time {
	if s == nil || s.config.Clock == nil {
		return time.Now()
	}
	return s.config.Clock()
}

// From resolves the PHP pragmarx.google2fa service through the Laravel
// application context, for example From(r).VerifyKey(secret, code). It panics
// if the context lacks an application with Package registered.
func From(ctx context.Context) *Service { return laravel.ServicesOf[*Service](ctx) }

// ConfigFrom returns a copy of the PHP google2fa settings from the application,
// for example ConfigFrom(r).OTPInput.
func ConfigFrom(ctx context.Context) Config { return From(ctx).Config() }
