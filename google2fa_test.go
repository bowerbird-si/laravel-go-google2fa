package google2fa

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestVersion(t *testing.T) {
	if Version == "" {
		t.Fatal("Version is empty")
	}
}

const testSecret = "ADUMJO5634NPDEKW"
const testTime int64 = 786402000

func mustNew(t testing.TB, opts ...Option) *Google2FA {
	t.Helper()
	g, err := New(opts...)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func TestConfigurationErrors(t *testing.T) {
	for _, tc := range []struct {
		opt Option
		err error
	}{
		{WithAlgorithmString("SHA1"), ErrInvalidAlgorithm},
		{WithAlgorithm(Algorithm("invalid")), ErrInvalidAlgorithm},
		{WithWindow(MaxWindow + 1), ErrWindowTooLarge},
		{WithOTPLength(-1), ErrInvalidOTPLength},
		{WithOTPLength(0), ErrInvalidOTPLength},
		{WithOTPLength(MaxOTPLength + 1), ErrInvalidOTPLength},
		{WithKeyRegeneration(0), ErrInvalidPeriod},
		{WithSecret("sensitive!"), ErrInvalidCharacters},
	} {
		g, err := New(tc.opt)
		var detail *Error
		if g != nil || !errors.Is(err, tc.err) || !errors.As(err, &detail) {
			t.Fatalf("New: got %v, want %v", err, tc.err)
		}
		if strings.Contains(err.Error(), "sensitive!") {
			t.Fatal("error revealed input")
		}
	}
	for _, name := range []Algorithm{AlgorithmSHA1, AlgorithmSHA256, AlgorithmSHA512} {
		parsed, err := ParseAlgorithm(name.String())
		if err != nil || parsed != name || !parsed.Valid() || parsed.OTPAuthName() != strings.ToUpper(name.String()) {
			t.Fatalf("algorithm %q: got %q, %v", name, parsed, err)
		}
	}
}

func TestStoredSecretAndRedaction(t *testing.T) {
	opts := []Option{WithSecret(testSecret), WithClock(func() time.Time { return time.Unix(testTime, 0) })}
	g := mustNew(t, opts...)
	if !g.HasSecret() || !g.Equal(mustNew(t, WithSecret(testSecret))) ||
		g.Equal(Default()) || g.Equal(mustNew(t, WithSecret(rfcHOTPSecret))) ||
		g.Equal(mustNew(t, WithSecret("ADUMJO5634NPDEKX"))) ||
		g.Equal(mustNew(t, append(opts, WithWindow(2))...)) ||
		g.Equal(mustNew(t, WithSecret(strings.ToLower(testSecret)))) {
		t.Fatal("unexpected stored secret or equality result")
	}
	var logged bytes.Buffer
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("engine", "value", g)
	for _, formatted := range []string{
		g.String(), g.GoString(), g.LogValue().String(), fmt.Sprintf("%v %+v %#v", g, g, g), logged.String(),
	} {
		if strings.Contains(formatted, testSecret) || !strings.Contains(formatted, "[REDACTED]") {
			t.Fatal("formatting failed to redact the secret")
		}
	}
	code, err := g.GetCurrentOTP("")
	if err != nil || code != "512396" {
		t.Fatalf("stored key: %q, %v", code, err)
	}
	override, err := g.OATHHOTP(rfcHOTPSecret, 0)
	if err != nil || override != "755224" {
		t.Fatalf("explicit key: %q, %v", override, err)
	}
	if ok, err := g.Verify(code, ""); err != nil || !ok {
		t.Fatalf("verify with stored key: %t, %v", ok, err)
	}
	if _, err := g.Verify(testSecret, code); !errors.Is(err, ErrSecretKeyTooShort) {
		t.Fatalf("swapped Verify arguments: %v", err)
	}
}

func TestStripCodeWhitespace(t *testing.T) {
	for _, tc := range []struct {
		strip bool
		code  string
		want  bool
	}{
		{false, "512 396", false},
		{true, " \t512\r\n\v\f396 ", true},
		{true, "512\u00a0396", false},
		{true, "512-396", false},
		{true, "512 3967", false},
	} {
		g := mustNew(t, WithStripCodeWhitespace(tc.strip))
		ok, err := g.VerifyKeyAtUnix(testSecret, tc.code, testTime)
		if err != nil || ok != tc.want || g.StripCodeWhitespace() != tc.strip {
			t.Errorf("strip %t, code %q: got %t, %v, want %t", tc.strip, tc.code, ok, err, tc.want)
		}
	}
}

func TestTimestampAndReplay(t *testing.T) {
	g := mustNew(t, WithClock(func() time.Time { return time.Unix(-1, 0) }))
	if _, err := g.CurrentTimestamp(); !errors.Is(err, ErrNegativeTimestamp) {
		t.Fatalf("negative clock: %v", err)
	}
	if _, err := g.OATHTOTPAt(testSecret, time.Unix(0, -1)); !errors.Is(err, ErrNegativeTimestamp) {
		t.Fatalf("negative instant: %v", err)
	}
	if _, err := g.VerifyKey(testSecret, "123456"); !errors.Is(err, ErrNegativeTimestamp) {
		t.Fatalf("verify at negative instant: %v", err)
	}
	if _, _, err := g.VerifyKeyNewerAtUnix(testSecret, "123456", nil, nil, -1); !errors.Is(err, ErrNegativeTimestamp) {
		t.Fatalf("replay verification at negative instant: %v", err)
	}

	g = mustNew(t, WithWindow(0), WithClock(func() time.Time { return time.Unix(0, 0) }))
	step, ok, err := g.VerifyKeyNewer(rfcHOTPSecret, "755224", nil, nil)
	if err != nil || !ok || step != 0 {
		t.Fatalf("first match at counter zero: got %d, %t, %v", step, ok, err)
	}
	step, ok, err = g.VerifyKeyNewer(rfcHOTPSecret, "755224", &step, nil)
	if err != nil || ok || step != 0 {
		t.Fatalf("replay at counter zero: got %d, %t, %v", step, ok, err)
	}
	var exact uint64
	g = Default()
	if g.GetWindow(&exact) != 0 || g.GetWindow(nil) != DefaultWindow {
		t.Fatal("wrong window override")
	}
	if ok, err := g.VerifyKeyWithWindow(testSecret, "558854", 2, testTime); err != nil || !ok {
		t.Fatalf("explicit window: %t, %v", ok, err)
	}
}

func TestZeroValueAndNilSafety(t *testing.T) {
	for _, g := range []*Google2FA{nil, {}, Default(), mustNew(t, nil, WithClock(nil))} {
		if !g.Equal(Default()) || g.Algorithm() != AlgorithmSHA1 || g.Window() != DefaultWindow ||
			g.OTPLength() != DefaultOTPLength || g.KeyRegeneration() != DefaultKeyRegeneration ||
			!g.EnforceGoogleAuthenticatorCompatibility() || g.HasSecret() {
			t.Fatal("expected default configuration")
		}
		if code, err := g.OATHTOTPAtUnix(testSecret, testTime); err != nil || code != "512396" {
			t.Fatalf("default TOTP: got %q, %v", code, err)
		}
		if err := g.ValidateSecret(""); !errors.Is(err, ErrSecretKeyTooShort) {
			t.Fatalf("missing secret: %v", err)
		}
		if g.String() == "" || g.GoString() == "" || g.LogValue().Kind() != slog.KindGroup {
			t.Fatal("default engine has invalid formatting")
		}
	}
}

func TestConcurrentVerification(t *testing.T) {
	now := time.Unix(testTime, 0)
	g := mustNew(t, WithSecret(testSecret), WithClock(func() time.Time { return now }))
	for i := 0; i < 8; i++ {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			t.Parallel()
			code, err := g.GetCurrentOTP("")
			if err != nil || code != "512396" {
				t.Fatalf("current OTP: %q, %v", code, err)
			}
			step, ok, err := g.VerifyKeyNewer("", code, nil, nil)
			if err != nil || !ok || step != uint64(testTime)/DefaultKeyRegeneration {
				t.Fatalf("verify: %d, %t, %v", step, ok, err)
			}
		})
	}
}
