package google2fa

import (
	"bytes"
	"math"
	"net/url"
	"strings"
	"testing"
)

func FuzzBase32Decode(f *testing.F) {
	f.Add([]byte("0123456789"), testSecret)
	f.Add([]byte{0, 255, 7, 128, 5, 6, 70, 8, 24, 10, 11}, strings.ToLower(testSecret))
	f.Add([]byte{}, strings.Repeat("A", 19)+"B")
	g := mustNew(f, WithEnforceGoogleAuthenticatorCompatibility(false))
	f.Fuzz(func(t *testing.T, raw []byte, secret string) {
		if decoded, err := g.Base32Decode(secret); err == nil {
			if got, want := ToBase32(decoded), strings.ToUpper(secret); got != want {
				t.Fatal("accepted a noncanonical secret")
			}
			clear(decoded)
		}
		if len(raw) >= MinSecretKeyLength*5/8 && len(raw) <= MaxSecretKeyLength*5/8 {
			decoded, err := g.Base32Decode(ToBase32(raw))
			if err != nil || !bytes.Equal(decoded, raw) {
				t.Fatalf("round trip failed: %v", err)
			}
			clear(decoded)
		}
	})
}

func FuzzVerifyOTP(f *testing.F) {
	f.Add(testSecret, "512 396", uint64(26213400), uint64(1), uint64(0), uint8(6), uint8(0), false, false)
	f.Add(rfcHOTPSecret, "", uint64(0), MaxWindow, uint64(0), uint8(1), uint8(1), true, false)
	f.Add(rfcHOTPSecret, "", uint64(math.MaxUint64), MaxWindow, uint64(math.MaxUint64-1), uint8(10), uint8(2), true, true)
	f.Add(testSecret, "094451", uint64(math.MaxUint64), uint64(1), uint64(math.MaxUint64), uint8(6), uint8(0), true, true)
	f.Fuzz(func(t *testing.T, secret, code string, counter, window, old uint64, digits, alg uint8, generate, replay bool) {
		algorithm := [...]Algorithm{AlgorithmSHA1, AlgorithmSHA256, AlgorithmSHA512}[alg%3]
		g, err := New(WithAlgorithm(algorithm), WithOTPLength(int(digits)%13), WithStripCodeWhitespace(true))
		if err != nil {
			return
		}
		// Exercise all valid windows often and still pass oversized ones to the public API.
		if alg%2 != 0 {
			window %= MaxWindow + 1
		}
		if generate {
			secret = rfcHOTPSecret
			code, err = g.OATHHOTP(secret, counter)
			if err != nil {
				t.Fatal(err)
			}
		}
		var oldCounter *uint64
		if replay {
			oldCounter = &old
		}
		step, ok, err := g.VerifyAtCounter(secret, code, &window, counter, oldCounter)
		if generate && window <= MaxWindow && (!replay || old < counter) && (!ok || err != nil) {
			t.Fatalf("generated code did not verify: %v", err)
		}
		if window <= MaxWindow {
			normalized := strings.Join(strings.FieldsFunc(code, func(r rune) bool { return r == ' ' || (r >= '\t' && r <= '\r') }), "")
			end := counter + min(window, math.MaxUint64-counter)
			var want uint64
			found := false
			for n := counter - min(counter, window); ; n++ {
				expected, genErr := g.OATHHOTP(secret, n)
				if genErr != nil {
					break
				}
				if (!replay || n > old) && expected == normalized {
					want, found = n, true
					break
				}
				if n == end {
					break
				}
			}
			if ok != found || (found && (step != want || err != nil)) {
				t.Fatalf("step %d/%t, want %d/%t", step, ok, want, found)
			}
		}
		if err != nil || !ok {
			return
		}
		start := counter - min(counter, window)
		end := counter + min(window, math.MaxUint64-counter)
		if step < start || step > end || (replay && step <= old) {
			t.Fatalf("matched a step outside the eligible interval: %d", step)
		}
		next, ok, err := g.VerifyAtCounter(secret, code, &window, counter, &step)
		if err != nil || (ok && next <= step) {
			t.Fatalf("replay did not advance: %d -> %d, %t, %v", step, next, ok, err)
		}
	})
}

func FuzzQRCodeURL(f *testing.F) {
	f.Add("Example & Co", "Account:/#?=", strings.ToLower(testSecret))
	f.Add("Café", "\x00", testSecret)
	f.Add("", "", strings.Repeat("A", 19)+"B")
	g := mustNew(f, WithEnforceGoogleAuthenticatorCompatibility(false))
	f.Fuzz(func(t *testing.T, company, holder, secret string) {
		uri, err := g.GetQRCodeURL(company, holder, secret)
		validLabel := func(s string) bool { return strings.IndexFunc(s, func(r rune) bool { return r < 32 || r == 127 }) < 0 }
		if decoded, decodeErr := g.Base32Decode(secret); decodeErr == nil {
			clear(decoded)
			if validLabel(company) && validLabel(holder) && err != nil {
				t.Fatal("valid provisioning input rejected")
			}
		}
		if err != nil {
			if uri != "" {
				t.Fatal("error returned a provisioning URI")
			}
			return
		}
		for i := 0; i < len(uri); i++ {
			if uri[i] < 0x21 || uri[i] > 0x7e {
				t.Fatal("URI contains whitespace or non-printable bytes")
			}
		}
		const prefix = "otpauth://totp/"
		label, query, found := strings.Cut(strings.TrimPrefix(uri, prefix), "?")
		if !strings.HasPrefix(uri, prefix) || !found || strings.Count(label, ":") != 1 ||
			strings.Count(uri, "?") != 1 || strings.Contains(uri, "#") {
			t.Fatal("unexpected URI delimiters")
		}
		path, err := url.PathUnescape(label)
		if err != nil || path != company+":"+holder {
			t.Fatal("label did not round-trip")
		}
		fields := strings.Split(query, "&")
		names := []string{"secret=", "issuer=", "algorithm=", "digits=", "period="}
		if len(fields) != len(names) {
			t.Fatal("unexpected query parameter count")
		}
		for i, name := range names {
			if !strings.HasPrefix(fields[i], name) {
				t.Fatal("unexpected query parameter order")
			}
		}
		params, err := url.ParseQuery(query)
		if err != nil || params.Get("secret") != strings.ToUpper(secret) || params.Get("issuer") != company ||
			params.Get("algorithm") != "SHA1" || params.Get("digits") != "6" || params.Get("period") != "30" {
			t.Fatal("query parameters did not round-trip")
		}
	})
}
