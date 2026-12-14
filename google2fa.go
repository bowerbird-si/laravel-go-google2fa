package google2fa

import (
	"crypto/subtle"
	"fmt"
	"log/slog"
	"strconv"
	"time"
)

// Version is the version of this module.
const Version = "0.1.0"

// Google2FA is an immutable HOTP and TOTP engine corresponding to PHP Google2FA.
// The zero value and a nil receiver use the defaults, as does Default().
type Google2FA struct {
	settings *settings
}

type settings struct {
	algorithm  Algorithm
	window     uint64
	digits     int
	period     uint64
	enforceGA  bool
	stripSpace bool
	secret     string
	clock      func() time.Time
}

var defaultSettings = settings{
	algorithm: AlgorithmSHA1,
	window:    DefaultWindow,
	digits:    DefaultOTPLength,
	period:    DefaultKeyRegeneration,
	enforceGA: true,
	clock:     time.Now,
}

func (g *Google2FA) config() *settings {
	if g == nil || g.settings == nil {
		return &defaultSettings
	}
	return g.settings
}

// Option configures a new engine, as in New(WithWindow(0)).
type Option func(*settings)

// New constructs an engine with validated options, for example New(WithOTPLength(8)).
// Options apply in order, and a nil option is ignored.
func New(opts ...Option) (*Google2FA, error) {
	cfg := defaultSettings
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if !cfg.algorithm.Valid() {
		return nil, &Error{Kind: ErrInvalidAlgorithm}
	}
	if err := checkWindow(cfg.window); err != nil {
		return nil, err
	}
	if err := checkDigits(cfg.digits); err != nil {
		return nil, err
	}
	if cfg.period == 0 {
		return nil, &Error{Kind: ErrInvalidPeriod}
	}
	if cfg.secret != "" {
		if _, err := scanBase32(cfg.secret, cfg.enforceGA, false); err != nil {
			return nil, err
		}
	}
	return &Google2FA{settings: &cfg}, nil
}

// Default returns an engine with PHP's default configuration, including SHA-1 and six digits.
func Default() *Google2FA { return &Google2FA{} }

// WithAlgorithm sets the HMAC algorithm, like PHP setAlgorithm("sha256").
func WithAlgorithm(algorithm Algorithm) Option {
	return func(cfg *settings) { cfg.algorithm = algorithm }
}

// WithAlgorithmString accepts a PHP setAlgorithm identifier, such as "sha256".
func WithAlgorithmString(algorithm string) Option { return WithAlgorithm(Algorithm(algorithm)) }

// WithWindow sets the verification window, like PHP setWindow(2).
func WithWindow(window uint64) Option {
	return func(cfg *settings) { cfg.window = window }
}

// WithOTPLength sets the decimal code width, like PHP setOneTimePasswordLength(8).
func WithOTPLength(digits int) Option {
	return func(cfg *settings) { cfg.digits = digits }
}

// WithKeyRegeneration sets the period in seconds, like PHP setKeyRegeneration(60).
func WithKeyRegeneration(period uint64) Option {
	return func(cfg *settings) { cfg.period = period }
}

// WithEnforceGoogleAuthenticatorCompatibility sets the power-of-two secret length check,
// like PHP setEnforceGoogleAuthenticatorCompatibility(false).
func WithEnforceGoogleAuthenticatorCompatibility(enforce bool) Option {
	return func(cfg *settings) { cfg.enforceGA = enforce }
}

// WithStripCodeWhitespace allows ASCII whitespace in verification codes when enabled,
// for example "123 456". PHP verifyKey checks codes as supplied.
func WithStripCodeWhitespace(strip bool) Option {
	return func(cfg *settings) { cfg.stripSpace = strip }
}

// WithSecret sets the fallback secret, like PHP setSecret. Pass an empty secret
// to clear it. A nonempty value is validated by New with the final options.
func WithSecret(secret string) Option {
	return func(cfg *settings) { cfg.secret = secret }
}

// WithClock supplies the clock behind PHP's implicit getTimestamp behavior.
// For example, return time.Unix(59, 0) in a test. The function must be safe
// for concurrent calls. Passing nil restores time.Now.
func WithClock(clock func() time.Time) Option {
	if clock == nil {
		clock = time.Now
	}
	return func(cfg *settings) { cfg.clock = clock }
}

// Algorithm returns the configured hash, like PHP getAlgorithm (default AlgorithmSHA1).
func (g *Google2FA) Algorithm() Algorithm { return g.config().algorithm }

// Window returns the configured verification window, like PHP getWindow() (default 1).
func (g *Google2FA) Window() uint64 { return g.config().window }

// GetWindow returns override when supplied, like PHP getWindow(0). Nil uses Window.
func (g *Google2FA) GetWindow(override *uint64) uint64 {
	if override != nil {
		return *override
	}
	return g.Window()
}

// OTPLength returns the decimal width, like PHP getOneTimePasswordLength() (default 6).
func (g *Google2FA) OTPLength() int { return g.config().digits }

// KeyRegeneration returns the period in seconds, like PHP getKeyRegeneration() (default 30).
func (g *Google2FA) KeyRegeneration() uint64 { return g.config().period }

// EnforceGoogleAuthenticatorCompatibility reports whether PHP's power-of-two length check is enabled.
func (g *Google2FA) EnforceGoogleAuthenticatorCompatibility() bool { return g.config().enforceGA }

// StripCodeWhitespace reports whether verification strips ASCII whitespace, for example in "123 456".
func (g *Google2FA) StripCodeWhitespace() bool { return g.config().stripSpace }

// HasSecret reports whether a fallback secret is configured, without returning it as PHP getSecret does.
func (g *Google2FA) HasSecret() bool { return g.config().secret != "" }

func (g *Google2FA) resolveSecret(override string) string {
	if override != "" {
		return override
	}
	return g.config().secret
}

// Equal reports whether two engines have the same OTP settings and stored secret.
// It compares equal-length secrets in constant time and ignores the clock function.
func (g *Google2FA) Equal(other *Google2FA) bool {
	a, b := g.config(), other.config()
	secretsEqual := subtle.ConstantTimeCompare([]byte(a.secret), []byte(b.secret)) == 1
	return secretsEqual && a.algorithm == b.algorithm && a.window == b.window &&
		a.digits == b.digits && a.period == b.period && a.enforceGA == b.enforceGA &&
		a.stripSpace == b.stripSpace
}

// String describes the engine for fmt, displaying a stored secret as [REDACTED].
func (g *Google2FA) String() string {
	cfg := g.config()
	return fmt.Sprintf("Google2FA{Algorithm:%s Window:%d OTPLength:%d KeyRegeneration:%d EnforceGoogleAuthenticatorCompatibility:%t StripCodeWhitespace:%t Secret:%s}",
		cfg.algorithm, cfg.window, cfg.digits, cfg.period, cfg.enforceGA, cfg.stripSpace, g.secretLabel())
}

// GoString redacts the stored secret when formatting with %#v.
func (g *Google2FA) GoString() string { return g.String() }

// LogValue provides structured slog attributes and displays a stored secret as [REDACTED].
func (g *Google2FA) LogValue() slog.Value {
	cfg := g.config()
	return slog.GroupValue(
		slog.String("algorithm", cfg.algorithm.String()),
		slog.Uint64("window", cfg.window),
		slog.Int("digits", cfg.digits),
		slog.Uint64("period", cfg.period),
		slog.Bool("enforce_ga", cfg.enforceGA),
		slog.Bool("strip_code_whitespace", cfg.stripSpace),
		slog.String("secret", g.secretLabel()),
	)
}

func (g *Google2FA) secretLabel() string {
	if g.HasSecret() {
		return "[REDACTED]"
	}
	return "(unset)"
}

// GenerateSecretKey returns a random key of length Base32 characters, like PHP generateSecretKey(32).
func (g *Google2FA) GenerateSecretKey(length int) (string, error) {
	return g.GenerateSecretKeyWithPrefix(length, nil)
}

// GenerateDefaultSecretKey returns a 32-character random key, like PHP generateSecretKey().
func (g *Google2FA) GenerateDefaultSecretKey() (string, error) {
	return g.GenerateSecretKey(DefaultSecretKeyLength)
}

// GenerateSecretKeyWithPrefix appends length random characters to the Base32 encoding of prefix,
// like PHP generateSecretKey(30, "0"). The combined length must pass secret validation.
func (g *Google2FA) GenerateSecretKeyWithPrefix(length int, prefix []byte) (string, error) {
	return generateSecretKey(length, prefix, g.EnforceGoogleAuthenticatorCompatibility())
}

// ValidateSecret checks a canonical Base32 key, extending PHP validateSecret. An empty
// argument uses the configured secret, as in ValidateSecret("") after WithSecret.
func (g *Google2FA) ValidateSecret(secret string) error {
	_, err := scanBase32(g.resolveSecret(secret), g.EnforceGoogleAuthenticatorCompatibility(), false)
	return err
}

// Base32Decode decodes a validated key, like PHP base32Decode. An empty argument uses
// the configured secret. The caller owns the returned bytes and can wipe them with clear.
func (g *Google2FA) Base32Decode(secret string) ([]byte, error) {
	return scanBase32(g.resolveSecret(secret), g.EnforceGoogleAuthenticatorCompatibility(), true)
}

// GetTimestamp converts Unix seconds to a time-step counter, like PHP getTimestamp(59).
func (g *Google2FA) GetTimestamp(unixSecs int64) (uint64, error) {
	if unixSecs < 0 {
		return 0, &Error{Kind: ErrNegativeTimestamp}
	}
	return uint64(unixSecs) / g.KeyRegeneration(), nil
}

// CurrentTimestamp returns the current time-step counter, like PHP getTimestamp().
func (g *Google2FA) CurrentTimestamp() (uint64, error) {
	return g.GetTimestamp(g.config().clock().Unix())
}

// OATHTruncate returns the decimal suffix of a digest's 31-bit value, like PHP oathTruncate.
// For example, at six digits 1034567 produces "034567" and 7 produces "7".
func (g *Google2FA) OATHTruncate(digest []byte) (string, error) {
	value, err := dynamicTruncate(digest)
	if err != nil {
		return "", err
	}
	var decimal [MaxOTPLength]byte
	defer clear(decimal[:])
	suffix := strconv.AppendUint(decimal[:0], uint64(value), 10)
	return string(suffix[max(0, len(suffix)-g.OTPLength()):]), nil
}

// OATHHOTP computes the zero-padded code for a full 64-bit counter, as in PHP oathTotp(secret, 0).
// An empty secret argument uses the configured secret.
func (g *Google2FA) OATHHOTP(secret string, counter uint64) (string, error) {
	key, err := g.decodeOTPSecret(secret)
	if err != nil {
		return "", err
	}
	defer clear(key)
	var code [MaxOTPLength]byte
	defer clear(code[:])
	digits := g.OTPLength()
	hotpDigits(newMAC(g.Algorithm(), key), counter, digits, &code)
	return string(code[:digits]), nil
}

// OATHTOTP computes a code at a time-step counter, like PHP oathTotp(secret, 1).
func (g *Google2FA) OATHTOTP(secret string, counter uint64) (string, error) {
	return g.OATHHOTP(secret, counter)
}

// OATHTOTPAt computes PHP oathTotp at a given instant, for example time.Unix(59, 0).
func (g *Google2FA) OATHTOTPAt(secret string, t time.Time) (string, error) {
	return g.OATHTOTPAtUnix(secret, t.Unix())
}

// OATHTOTPAtUnix computes PHP oathTotp after converting Unix seconds to a counter.
func (g *Google2FA) OATHTOTPAtUnix(secret string, unixSecs int64) (string, error) {
	counter, err := g.GetTimestamp(unixSecs)
	if err != nil {
		return "", err
	}
	return g.OATHTOTP(secret, counter)
}

// GetCurrentOTP computes the code at the configured clock time, like PHP getCurrentOtp(secret).
func (g *Google2FA) GetCurrentOTP(secret string) (string, error) {
	return g.OATHTOTPAt(secret, g.config().clock())
}

// VerifyKey checks a code at the configured clock time, like PHP verifyKey(secret, code).
func (g *Google2FA) VerifyKey(secret, code string) (bool, error) {
	return g.VerifyKeyAt(secret, code, g.config().clock())
}

// VerifyKeyAt checks a code at a given time, like PHP verifyKey with an explicit timestamp.
func (g *Google2FA) VerifyKeyAt(secret, code string, t time.Time) (bool, error) {
	return g.VerifyKeyAtUnix(secret, code, t.Unix())
}

// VerifyKeyAtUnix checks a code at Unix seconds, using PHP verifyKey's configured window.
func (g *Google2FA) VerifyKeyAtUnix(secret, code string, unixSecs int64) (bool, error) {
	return g.VerifyKeyWithWindow(secret, code, g.Window(), unixSecs)
}

// VerifyKeyWithWindow checks a code with an explicit PHP verifyKey window, such as 0 for the exact step.
func (g *Google2FA) VerifyKeyWithWindow(secret, code string, window uint64, unixSecs int64) (bool, error) {
	_, ok, err := g.VerifyKeyNewerAtUnix(secret, code, nil, &window, unixSecs)
	return ok, err
}

// Verify swaps VerifyKey's arguments, like PHP verify(code, secret).
func (g *Google2FA) Verify(code, secret string) (bool, error) {
	return g.VerifyKey(secret, code)
}

// VerifyKeyNewer checks a code at the configured clock time, like PHP verifyKeyNewer.
// A match returns its counter and true. Use nil oldTimestamp for a first verification.
func (g *Google2FA) VerifyKeyNewer(secret, code string, oldTimestamp, window *uint64) (uint64, bool, error) {
	return g.VerifyKeyNewerAt(secret, code, oldTimestamp, window, g.config().clock())
}

// VerifyKeyNewerAt checks a code at a supplied time, like PHP verifyKeyNewer with an explicit timestamp.
func (g *Google2FA) VerifyKeyNewerAt(secret, code string, oldTimestamp, window *uint64, t time.Time) (uint64, bool, error) {
	return g.VerifyKeyNewerAtUnix(secret, code, oldTimestamp, window, t.Unix())
}

// VerifyKeyNewerAtUnix checks a code at Unix seconds, like PHP verifyKeyNewer after time-step conversion.
func (g *Google2FA) VerifyKeyNewerAtUnix(secret, code string, oldTimestamp, window *uint64, unixSecs int64) (uint64, bool, error) {
	counter, err := g.GetTimestamp(unixSecs)
	if err != nil {
		return 0, false, err
	}
	return g.VerifyAtCounter(secret, code, window, counter, oldTimestamp)
}

// VerifyAtCounter checks a code against the window around counter, like PHP verifyKey with
// explicit time steps. A match is the earliest eligible step greater than oldCounter, if set.
// For single-use enforcement, atomically persist that step before granting access.
func (g *Google2FA) VerifyAtCounter(secret, code string, window *uint64, counter uint64, oldCounter *uint64) (uint64, bool, error) {
	effectiveWindow := g.GetWindow(window)
	if err := checkWindow(effectiveWindow); err != nil {
		return 0, false, err
	}
	key, err := g.decodeOTPSecret(secret)
	if err != nil {
		return 0, false, err
	}
	defer clear(key)

	digits := g.OTPLength()
	var normalized [MaxOTPLength]byte
	candidate := normalized[:0]
	defer clear(normalized[:])
	if g.StripCodeWhitespace() {
		for i := 0; i < len(code); i++ {
			b := code[i]
			if b == ' ' || (b >= '\t' && b <= '\r') {
				continue
			}
			if len(candidate) == digits {
				return 0, false, nil
			}
			candidate = append(candidate, b)
		}
	} else {
		if len(code) != digits {
			return 0, false, nil
		}
		candidate = normalized[:copy(normalized[:], code)]
	}
	return findValidOTPConstantTime(g.Algorithm(), key, candidate, digits, effectiveWindow, counter, oldCounter)
}

func (g *Google2FA) decodeOTPSecret(secret string) ([]byte, error) {
	secret = g.resolveSecret(secret)
	// Preserve PHP oathTotp's early short-secret check on HOTP and verification paths.
	if len(secret) < 8 {
		return nil, &Error{Kind: ErrSecretKeyTooShort, Value: uint64(len(secret))}
	}
	return scanBase32(secret, g.EnforceGoogleAuthenticatorCompatibility(), true)
}
