package google2fa

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

type conformanceCase struct {
	ID           string
	Fn           string
	Algorithm    *string
	Digits       *int
	Period       *uint64
	Window       *uint64
	EnforceGA    *bool `json:"enforce_ga"`
	Input        string
	InputHex     *string `json:"input_hex"`
	HashHex      string  `json:"hash_hex"`
	UnixSecs     *int64  `json:"unix_secs"`
	Counter      *uint64
	OldTimestamp *uint64 `json:"old_timestamp"`
	CallWindow   *uint64 `json:"call_window"`
	Secret       string
	Code         string
	Company      string
	Holder       string
	SetAlgorithm string `json:"set_algorithm"`
}

type conformanceFixture struct {
	GeneratedBy struct {
		PHP      string
		Packages map[string]string
	} `json:"generated_by"`
	Cases []struct {
		ID  string
		Out any
	}
}

func readConformanceJSON(t *testing.T, path string, out any) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	d := json.NewDecoder(strings.NewReader(string(data)))
	d.UseNumber()
	if err := d.Decode(out); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

func TestPHPConformance(t *testing.T) {
	root := "testdata/conformance"
	groups, err := filepath.Glob(filepath.Join(root, "cases", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	fixtures, err := filepath.Glob(filepath.Join(root, "fixtures", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != len(fixtures) {
		t.Fatalf("case groups = %d, fixture groups = %d", len(groups), len(fixtures))
	}
	seen := make(map[string]bool)
	for _, group := range groups {
		var inputs struct{ Cases []conformanceCase }
		var fixture conformanceFixture
		readConformanceJSON(t, group, &inputs)
		readConformanceJSON(t, filepath.Join(root, "fixtures", filepath.Base(group)), &fixture)
		if !strings.HasPrefix(fixture.GeneratedBy.PHP, "8.4.") ||
			fixture.GeneratedBy.Packages["pragmarx/google2fa"] != "v9.1.0" {
			t.Fatalf("%s: unexpected PHP fixture provenance", group)
		}
		if len(inputs.Cases) == 0 || len(inputs.Cases) != len(fixture.Cases) {
			t.Fatalf("%s: case count = %d, fixture count = %d", group, len(inputs.Cases), len(fixture.Cases))
		}
		for i, input := range inputs.Cases {
			want := fixture.Cases[i]
			if input.ID == "" || input.ID != want.ID || seen[input.ID] {
				t.Fatalf("%s: missing, mismatched, or duplicate case ID %q", group, input.ID)
			}
			seen[input.ID] = true
			t.Run(input.ID, func(t *testing.T) {
				got, err := evalConformanceCase(t, input)
				if err != nil {
					got = fixtureError(t, err)
				}
				if !reflect.DeepEqual(got, want.Out) {
					t.Fatalf("got %#v, want %#v", got, want.Out)
				}
			})
		}
	}
	if len(seen) != 96 {
		t.Fatalf("executed %d fixtures, want 96", len(seen))
	}
}

func fixtureError(t *testing.T, err error) map[string]any {
	t.Helper()
	for _, entry := range []struct {
		kind error
		name string
	}{
		{ErrSecretKeyTooShort, "secret_key_too_short"},
		{ErrInvalidCharacters, "invalid_characters"},
		{ErrIncompatibleWithGoogleAuthenticator, "incompatible_with_google_authenticator"},
		{ErrInvalidAlgorithm, "invalid_algorithm"},
	} {
		if errors.Is(err, entry.kind) {
			return map[string]any{"error": entry.name}
		}
	}
	t.Fatalf("unexpected error: %v", err)
	return nil
}

func (c conformanceCase) counter(t *testing.T, g *Google2FA) (uint64, error) {
	t.Helper()
	if c.UnixSecs != nil {
		return g.GetTimestamp(*c.UnixSecs)
	}
	if c.Counter == nil {
		t.Fatal("missing counter and unix_secs")
	}
	return *c.Counter, nil
}

func evalConformanceCase(t *testing.T, c conformanceCase) (any, error) {
	t.Helper()
	var opts []Option
	if c.Algorithm != nil {
		opts = append(opts, WithAlgorithmString(*c.Algorithm))
	}
	if c.Digits != nil {
		opts = append(opts, WithOTPLength(*c.Digits))
	}
	if c.Period != nil {
		opts = append(opts, WithKeyRegeneration(*c.Period))
	}
	if c.Window != nil {
		opts = append(opts, WithWindow(*c.Window))
	}
	if c.EnforceGA != nil {
		opts = append(opts, WithEnforceGoogleAuthenticatorCompatibility(*c.EnforceGA))
	}
	g, err := New(opts...)
	if err != nil {
		return nil, err
	}

	switch c.Fn {
	case "oath_totp":
		if c.UnixSecs != nil {
			return g.OATHTOTPAtUnix(c.Secret, *c.UnixSecs)
		}
		counter, err := c.counter(t, g)
		if err != nil {
			return nil, err
		}
		return g.OATHTOTP(c.Secret, counter)
	case "oath_truncate":
		digest, err := hex.DecodeString(c.HashHex)
		if err != nil {
			t.Fatal(err)
		}
		return g.OATHTruncate(digest)
	case "to_base32":
		input := []byte(c.Input)
		if c.InputHex != nil {
			input, err = hex.DecodeString(*c.InputHex)
			if err != nil {
				t.Fatal(err)
			}
		}
		return ToBase32(input), nil
	case "base32_decode":
		raw, err := g.Base32Decode(c.Secret)
		defer clear(raw)
		return hex.EncodeToString(raw), err
	case "remove_invalid_chars":
		return RemoveInvalidChars(c.Input), nil
	case "verify_key", "verify_key_newer":
		counter, err := c.counter(t, g)
		if err != nil {
			return nil, err
		}
		step, ok, err := g.VerifyAtCounter(c.Secret, c.Code, c.CallWindow, counter, c.OldTimestamp)
		// PHP emits a boolean for ordinary verification and a counter when an old
		// step was supplied and a newer match was found.
		if c.Fn == "verify_key_newer" && c.OldTimestamp != nil && ok {
			return json.Number(strconv.FormatUint(step, 10)), err
		}
		return ok, err
	case "verify":
		counter, err := c.counter(t, g)
		if err != nil {
			return nil, err
		}
		now := time.Unix(int64(counter*g.KeyRegeneration()), 0)
		g, err := New(append(opts, WithClock(func() time.Time { return now }))...)
		if err != nil {
			return nil, err
		}
		return g.Verify(c.Code, c.Secret)
	case "get_qr_code_url":
		return g.GetQRCodeURL(c.Company, c.Holder, c.Secret)
	case "set_algorithm":
		algorithm, err := ParseAlgorithm(c.SetAlgorithm)
		return algorithm.String(), err
	default:
		t.Fatalf("unknown conformance operation %q", c.Fn)
		return nil, nil
	}
}
