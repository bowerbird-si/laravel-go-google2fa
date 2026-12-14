package google2fa

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestRawURLEncodeBytes(t *testing.T) {
	for n := 0; n < 256; n++ {
		input := string([]byte{byte(n)})
		want := fmt.Sprintf("%%%02X", n)
		if strings.Contains("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~", input) {
			want = input
		}
		if got := rawURLEncode(input); got != want {
			t.Fatalf("rawURLEncode(%#x) = %q, want %q", n, got, want)
		}
	}
}

func TestQRCodeURLValidation(t *testing.T) {
	g := mustNew(t, WithEnforceGoogleAuthenticatorCompatibility(false), WithSecret(strings.ToLower(testSecret)))
	for b := 0; b < 0x80; b++ {
		if b >= 0x20 && b != 0x7f {
			continue
		}
		bad := "Label" + string(rune(b))
		for _, tc := range []struct{ company, holder, field string }{
			{bad, "Label", "company"},
			{"Label", bad, "holder"},
		} {
			uri, err := g.GetQRCodeURL(tc.company, tc.holder, "")
			var detail *Error
			if uri != "" || !errors.Is(err, ErrInvalidQRParameter) || !errors.As(err, &detail) || detail.Field != tc.field {
				t.Fatalf("label control byte %d in %s: %v", b, tc.field, err)
			}
		}
	}

	for _, tc := range []struct {
		secret string
		want   error
	}{
		{testSecret + "&issuer=override", ErrInvalidCharacters},
		{strings.Repeat("A", 19) + "B", ErrNonCanonicalBase32},
		{strings.Repeat("A", MaxSecretKeyLength+1), ErrSecretKeyTooLong},
	} {
		if uri, err := g.GetQRCodeURL("Example", "Account", tc.secret); uri != "" || !errors.Is(err, tc.want) {
			t.Fatalf("invalid secret: got %v, want %v", err, tc.want)
		}
	}

	uri, err := g.GetQRCodeURL("Example & Co", "Account?/#", "")
	want := "otpauth://totp/Example%20%26%20Co:Account%3F%2F%23?secret=" + testSecret +
		"&issuer=Example%20%26%20Co&algorithm=SHA1&digits=6&period=30"
	if err != nil || uri != want {
		t.Fatalf("got %q, %v, want %q", uri, err, want)
	}
}
