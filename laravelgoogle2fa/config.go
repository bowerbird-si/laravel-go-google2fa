package laravelgoogle2fa

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/bowerbird-si/laravel-go-google2fa"
	"go.laravel.com/config"
)

const (
	// DefaultSessionVar is PHP's google2fa.session_var default.
	DefaultSessionVar = "google2fa"
	// DefaultOTPInput is PHP's google2fa.otp_input default.
	DefaultOTPInput = "one_time_password"
)

// ErrorMessages holds PHP's google2fa.error_messages, as in DefaultErrorMessages().
type ErrorMessages struct {
	// WrongOTP is the message for an invalid OTP (HTTP 422).
	WrongOTP string
	// CannotBeEmpty is the message for a missing OTP (HTTP 400).
	CannotBeEmpty string
	// Unknown is the fallback challenge message.
	Unknown string
}

// DefaultErrorMessages returns the messages from PHP's config/google2fa.php.
func DefaultErrorMessages() ErrorMessages {
	return ErrorMessages{
		WrongOTP:      "The 'One Time Password' typed was wrong.",
		CannotBeEmpty: "One Time Password cannot be empty.",
		Unknown:       "An unknown error has occurred. Please try again.",
	}
}

// ForStatus selects a message like PHP's getErrorBagForStatusCode. For example,
// DefaultErrorMessages().ForStatus(http.StatusBadRequest) reports a missing OTP.
func (m ErrorMessages) ForStatus(status int) string {
	switch status {
	case http.StatusUnprocessableEntity:
		return m.WrongOTP
	case http.StatusBadRequest:
		return m.CannotBeEmpty
	default:
		return m.Unknown
	}
}

// Config mirrors PHP's config/google2fa.php and engine options. Start with
// DefaultConfig() when constructing a service outside a Laravel application.
type Config struct {
	// Enabled controls middleware enforcement (OTP_ENABLED, default true).
	Enabled bool
	// Lifetime is PHP's approval lifetime in minutes (OTP_LIFETIME, default 0 for no expiry).
	Lifetime uint64
	// KeepAlive refreshes auth_time on cached approval (OTP_KEEP_ALIVE, default true).
	KeepAlive bool
	// SessionVar is the session key prefix, for example "google2fa".
	SessionVar string
	// OTPInput is the body field name, for example "one_time_password".
	OTPInput string
	// Window is the allowed TOTP drift in steps on either side (default 1).
	Window uint64
	// ForbidOldPasswords requires increasing counters per session (default false).
	ForbidOldPasswords bool
	// ThrowExceptions controls RequireOneTimePassword (OTP_THROW_EXCEPTION, default true).
	ThrowExceptions bool
	// ErrorMessages configures the messages for OTP challenges.
	ErrorMessages ErrorMessages
	// Algorithm is the PHP HMAC algorithm, for example google2fa.AlgorithmSHA1.
	Algorithm google2fa.Algorithm
	// OTPLength is the PHP one_time_password_length (default 6).
	OTPLength int
	// KeyRegeneration is the PHP key_regeneration period in seconds (default 30).
	KeyRegeneration uint64
	// EnforceGoogleAuthenticatorCompatibility enables the Base32 length compatibility check.
	EnforceGoogleAuthenticatorCompatibility bool
	// StripCodeWhitespace removes ASCII whitespace before checking a code (default false).
	StripCodeWhitespace bool
	// Clock supplies the time when no explicit timestamp is given. A nil
	// Clock uses time.Now. A custom clock must be safe for concurrent calls.
	Clock func() time.Time
}

// DefaultConfig returns PHP's default OTP and session settings.
func DefaultConfig() Config {
	return Config{
		Enabled:                                 true,
		KeepAlive:                               true,
		SessionVar:                              DefaultSessionVar,
		OTPInput:                                DefaultOTPInput,
		Window:                                  google2fa.DefaultWindow,
		ThrowExceptions:                         true,
		ErrorMessages:                           DefaultErrorMessages(),
		Algorithm:                               google2fa.AlgorithmSHA1,
		OTPLength:                               google2fa.DefaultOTPLength,
		KeyRegeneration:                         google2fa.DefaultKeyRegeneration,
		EnforceGoogleAuthenticatorCompatibility: true,
	}
}

// Validate checks the PHP configuration values and core options. For example,
// assigning a zero KeyRegeneration to DefaultConfig() produces an error.
func (c Config) Validate() error {
	_, err := c.BuildGoogle2FA()
	return err
}

// BuildGoogle2FA builds the configured engine, like PHP's service provider.
func (c Config) BuildGoogle2FA() (*google2fa.Google2FA, error) {
	if strings.TrimSpace(c.SessionVar) == "" {
		return nil, errors.New("laravelgoogle2fa: session namespace must not be empty")
	}
	if strings.TrimSpace(c.OTPInput) == "" {
		return nil, errors.New("laravelgoogle2fa: OTP input name must not be empty")
	}
	return google2fa.New(
		google2fa.WithAlgorithm(c.Algorithm),
		google2fa.WithWindow(c.Window),
		google2fa.WithOTPLength(c.OTPLength),
		google2fa.WithKeyRegeneration(c.KeyRegeneration),
		google2fa.WithEnforceGoogleAuthenticatorCompatibility(c.EnforceGoogleAuthenticatorCompatibility),
		google2fa.WithStripCodeWhitespace(c.StripCodeWhitespace),
		google2fa.WithClock(c.Clock),
	)
}

// String formats safe settings from PHP's config/google2fa.php for diagnostics.
func (c Config) String() string {
	return fmt.Sprintf("laravelgoogle2fa.Config{Enabled:%t, Lifetime:%d, KeepAlive:%t, Window:%d, ForbidOldPasswords:%t, ThrowExceptions:%t, OTPLength:%d, KeyRegeneration:%d, EnforceGoogleAuthenticatorCompatibility:%t, StripCodeWhitespace:%t}",
		c.Enabled, c.Lifetime, c.KeepAlive, c.Window, c.ForbidOldPasswords, c.ThrowExceptions,
		c.OTPLength, c.KeyRegeneration, c.EnforceGoogleAuthenticatorCompatibility, c.StripCodeWhitespace)
}

// GoString formats the same safe settings as Config.String for %#v.
func (c Config) GoString() string { return c.String() }

// LogValue formats the same safe settings as Config.String for log/slog.
func (c Config) LogValue() slog.Value { return slog.StringValue(c.String()) }

// ConfigFromEnv overlays PHP's OTP_* environment variables on DefaultConfig().
// Invalid values retain the defaults and are recorded in env.Err().
func ConfigFromEnv(env *config.Env) Config {
	cfg := DefaultConfig()
	cfg.readFrom(env)
	return cfg
}

func (c *Config) readFrom(env *config.Env) {
	if env == nil {
		return
	}
	c.Enabled = env.Value("OTP_ENABLED", c.Enabled, parseEnvBool)
	c.Lifetime = env.Value("OTP_LIFETIME", c.Lifetime, parseEnvLifetime)
	c.KeepAlive = env.Value("OTP_KEEP_ALIVE", c.KeepAlive, parseEnvBool)
	c.ThrowExceptions = env.Value("OTP_THROW_EXCEPTION", c.ThrowExceptions, parseEnvBool)
}

func parseEnvBool(raw string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "true", "1", "on", "yes", "(true)":
		return true, nil
	case "false", "0", "off", "no", "(false)":
		return false, nil
	default:
		return false, errors.New("isn't a boolean")
	}
}

func parseEnvLifetime(raw string) (uint64, error) {
	minutes, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 64)
	if err != nil {
		return 0, errors.New("isn't an unsigned number of minutes")
	}
	return minutes, nil
}
