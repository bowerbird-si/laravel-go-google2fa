package laravelgoogle2fa

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.laravel.com/web"
)

func FuzzOTPFromBody(f *testing.F) {
	f.Add("application/json", []byte(`{"one_time_password":"123456"}`), "")
	f.Add("application/json", []byte(`{"one_time_password":123456}`), "")
	f.Add("application/json", []byte(`{"one_time_password":123456.0}`), "")
	f.Add("application/json", []byte(`{"one_time_password":1e5}`), "")
	f.Add("application/json", []byte(`{"one_time_password":"111111","one_time_password":"222222"}`), "")
	f.Add("application/json", []byte(`{"one_time_password":{"nested":"123456"}}`), "")
	f.Add("application/json", []byte(`{"one_time_password":["123456"]}`), "")
	f.Add("application/json", []byte(`{"one_time_password":true}`), "")
	f.Add("application/json", []byte(`{"one_time_password":null}`), "")
	f.Add("application/json", []byte(`{"one_time_password":`), "")
	f.Add("application/x-www-form-urlencoded", []byte("one_time_password=012345&other=ok"), "")
	f.Add("application/x-www-form-urlencoded", []byte("one_time_password=%ZZ"), "")
	f.Add("multipart/form-data; boundary=abc", []byte("--abc\r\nContent-Disposition: form-data; name=\"one_time_password\"\r\n\r\n654321\r\n--abc--\r\n"), "")
	f.Add("multipart/form-data", []byte("one_time_password=123456"), "")
	f.Add("text/plain", []byte("one_time_password=123456"), "one_time_password=999999")
	f.Add("", []byte{}, "one_time_password=123456")

	f.Fuzz(func(t *testing.T, contentType string, body []byte, query string) {
		if len(body) > 16*1024 {
			return
		}
		target := "https://example.test/verify"
		if query != "" {
			// Ensure a valid URL query for httptest without crashing on raw control bytes.
			cleaned := strings.Map(func(r rune) rune {
				if r < 0x20 || r == 0x7f || r == ' ' || r == '#' {
					return -1
				}
				return r
			}, query)
			if cleaned != "" {
				target += "?" + cleaned
			}
		}

		req := httptest.NewRequest(http.MethodPost, target, bytes.NewReader(body))
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		wreq := web.NewRequest(req)
		wreq.SetLimits(web.Limits{Body: 8192, Uploads: 8192, Fields: 64, Files: 8})

		otp, err := otpFromBody(wreq, DefaultOTPInput)
		defer clear(otp)
		if strings.HasPrefix(contentType, "multipart/form-data") {
			parsed := web.NewRequest(httptest.NewRequest(http.MethodPost, target, bytes.NewReader(body)))
			parsed.Header.Set("Content-Type", contentType)
			parsed.SetLimits(web.Limits{Body: 8192, Uploads: 8192, Fields: 64, Files: 8})
			if parsed.ParseInput() == nil {
				got, parseErr := otpFromBody(parsed, DefaultOTPInput)
				defer clear(got)
				if parseErr != nil || err != nil || !bytes.Equal(got, otp) {
					t.Fatal("pre-parsed multipart field differs")
				}
			}
		}

		// Empty request body must never yield an OTP from the query string.
		if len(body) == 0 && err == nil && len(otp) != 0 {
			t.Fatalf("empty body produced OTP %q with query %q", string(otp), query)
		}

		// When parsing succeeded, r.Body must still return the original body bytes.
		if err == nil {
			preserved, readErr := io.ReadAll(wreq.Body)
			if readErr != nil {
				t.Fatalf("reading preserved body: %v", readErr)
			}
			if !bytes.Equal(preserved, body) {
				t.Fatalf("body changed: got %d bytes, want %d bytes", len(preserved), len(body))
			}
		}
	})
}
