package google2fa

import (
	"bytes"
	"encoding/base32"
	"errors"
	"math"
	"strings"
	"testing"
)

func TestBase32ByteHelpers(t *testing.T) {
	for n := 0; n < 256; n++ {
		b := byte(n)
		for _, bounds := range [][2]byte{{'a', 'z'}, {'A', 'Z'}, {'2', '7'}, {26, 31}, {0, 255}} {
			var want byte
			if b >= bounds[0] && b <= bounds[1] {
				want = 0xff
			}
			if got := byteRangeMask(b, bounds[0], bounds[1]); got != want {
				t.Fatalf("range mask for %#x in %v: got %#x, want %#x", b, bounds, got, want)
			}
		}
		wantUpper := b
		if b >= 'a' && b <= 'z' {
			wantUpper -= 'a' - 'A'
		}
		if got := asciiUppercase(b); got != wantUpper {
			t.Fatalf("uppercase for %#x: got %#x, want %#x", b, got, wantUpper)
		}
		value, valid := decodeSymbol(b)
		index := strings.IndexByte(ValidForBase32, b)
		if index < 0 && (valid != 0 || value != 0) ||
			index >= 0 && (valid != 0xff || value != byte(index)) {
			t.Fatalf("decode for %#x: value = %d, valid = %#x", b, value, valid)
		}
		if n < len(ValidForBase32) && encodeSymbol(b) != ValidForBase32[n] {
			t.Fatalf("wrong encoding for %d", n)
		}
	}

	raw := make([]byte, 256)
	for i := range raw {
		raw[i] = byte(i)
	}
	g := mustNew(t, WithEnforceGoogleAuthenticatorCompatibility(false))
	for length := 0; length <= len(raw); length++ {
		want := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw[:length])
		got := Base32Encode(raw[:length])
		if got != want {
			t.Fatalf("encoding mismatch for %d bytes", length)
		}
		if length*8/5 >= MinSecretKeyLength {
			decoded, err := g.Base32Decode(got)
			if err != nil || !bytes.Equal(decoded, raw[:length]) {
				t.Fatalf("round trip failed for %d bytes: %v", length, err)
			}
		}
	}
}

func TestStrictBase32Validation(t *testing.T) {
	strict := Default()
	unrestricted := mustNew(t, WithEnforceGoogleAuthenticatorCompatibility(false))
	for _, tc := range []struct {
		name, secret string
		engine       *Google2FA
		want         error
	}{
		{"max-before-alphabet", "!" + strings.Repeat("A", MaxSecretKeyLength), strict, ErrSecretKeyTooLong},
		{"at-max", strings.Repeat("A", MaxSecretKeyLength), strict, nil},
		{"alphabet-before-length", "abc!", strict, ErrInvalidCharacters},
		{"empty-before-power-of-two", "", strict, ErrSecretKeyTooShort},
		{"power-of-two-before-minimum", "ABC", strict, ErrIncompatibleWithGoogleAuthenticator},
		{"minimum-before-rfc-length", "ABC", unrestricted, ErrSecretKeyTooShort},
		{"padding", testSecret + "=", unrestricted, ErrInvalidCharacters},
		{"non-ascii", "K" + testSecret, strict, ErrInvalidCharacters},
		{"space", " " + testSecret, strict, ErrInvalidCharacters},
		{"impossible-1", strings.Repeat("A", 17), unrestricted, ErrInvalidBase32Length},
		{"impossible-3", strings.Repeat("A", 19), unrestricted, ErrInvalidBase32Length},
		{"impossible-6", strings.Repeat("A", 22), unrestricted, ErrInvalidBase32Length},
		{"trailing-bits", strings.Repeat("A", 19) + "B", unrestricted, ErrNonCanonicalBase32},
		{"canonical", strings.Repeat("A", 19) + "Q", unrestricted, nil},
		{"mixed-case", "ADUMjo5634NPDEKW", strict, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.engine.ValidateSecret(tc.secret)
			if !errors.Is(err, tc.want) {
				t.Fatalf("ValidateSecret: %v, want %v", err, tc.want)
			}
			out, err := tc.engine.Base32Decode(tc.secret)
			if !errors.Is(err, tc.want) || (out != nil) != (tc.want == nil) {
				t.Fatalf("Base32Decode: %v, want %v", err, tc.want)
			}
		})
	}
}

func TestGenerateSecretKeys(t *testing.T) {
	g := mustNew(t, WithEnforceGoogleAuthenticatorCompatibility(false))
	for _, length := range []int{16, 18, 20, 21, 23, 24, 32, MaxSecretKeyLength} {
		for i := 0; i < 16; i++ {
			secret, err := g.GenerateSecretKey(length)
			if err != nil || len(secret) != length || g.ValidateSecret(secret) != nil {
				t.Fatalf("failed to generate canonical secret of length %d: %v", length, err)
			}
		}
	}
	secret, err := GenerateDefaultSecretKey()
	if err != nil || len(secret) != DefaultSecretKeyLength || Default().ValidateSecret(secret) != nil {
		t.Fatalf("default generation failed: %v", err)
	}
	secret, err = GenerateSecretKeyWithPrefix(30, []byte("0"))
	if err != nil || len(secret) != 32 || !strings.HasPrefix(secret, "GA") {
		t.Fatalf("zero-byte-text prefix generation failed: %v", err)
	}
	prefix := []byte("0123456789")
	secret, err = GenerateSecretKeyWithPrefix(0, prefix)
	if err != nil || secret != ToBase32(prefix) {
		t.Fatalf("prefix-only generation failed: %v", err)
	}
	if _, err := GenerateSecretKey(20); !errors.Is(err, ErrIncompatibleWithGoogleAuthenticator) {
		t.Fatalf("default compatibility: got %v", err)
	}
	for _, tc := range []struct {
		length int
		prefix []byte
		want   error
	}{
		{-1, prefix, ErrSecretKeyTooShort},
		{math.MaxInt, prefix, ErrSecretKeyTooLong},
		{MaxSecretKeyLength + 1, nil, ErrSecretKeyTooLong},
		{0, make([]byte, MaxSecretKeyLength*5/8+1), ErrSecretKeyTooLong},
		{MaxSecretKeyLength, []byte("0"), ErrSecretKeyTooLong},
		{17, nil, ErrInvalidBase32Length},
	} {
		if _, err := g.GenerateSecretKeyWithPrefix(tc.length, tc.prefix); !errors.Is(err, tc.want) {
			t.Errorf("length %d, prefix bytes %d: got %v, want %v", tc.length, len(tc.prefix), err, tc.want)
		}
	}
}
