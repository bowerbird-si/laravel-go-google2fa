package google2fa

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"testing"
)

const rfcHOTPSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

func TestDynamicTruncationAndDigits(t *testing.T) {
	g := Default()
	for size := 0; size <= 64; size++ {
		for offset := 0; offset < 16; offset++ {
			digest := make([]byte, size)
			for i := range digest {
				digest[i] = 0xff - byte(i)
			}
			if size > 0 {
				digest[size-1] = byte(offset)
			}
			value, err := dynamicTruncate(digest)
			if offset+4 > size {
				if !errors.Is(err, ErrInvalidDigestLength) {
					t.Fatalf("digest length %d, offset %d: %v", size, offset, err)
				}
				continue
			}
			want := binary.BigEndian.Uint32(digest[offset:offset+4]) & 0x7fff_ffff
			if err != nil || value != want {
				t.Fatalf("digest length %d, offset %d: got %d, %v, want %d", size, offset, value, err, want)
			}
		}
	}
	for _, value := range []uint32{0, 7, 1034567, 2147483647} {
		modulus := uint64(1)
		for digits := MinOTPLength; digits <= MaxOTPLength; digits++ {
			modulus *= 10
			var out [MaxOTPLength]byte
			writePaddedDigits(value, digits, &out)
			if got, want := string(out[:digits]), fmt.Sprintf("%0*d", digits, uint64(value)%modulus); got != want {
				t.Fatalf("digits for %d at width %d: got %q, want %q", value, digits, got, want)
			}
		}
	}
	if _, err := g.OATHTruncate(nil); !errors.Is(err, ErrInvalidDigestLength) {
		t.Fatalf("short digest: %v", err)
	}
}

func TestVerificationCounterBoundaries(t *testing.T) {
	g := Default()
	for _, tc := range []struct {
		counter uint64
		code    string
	}{
		{0, "755224"},
		{1 << 32, "999456"},
		{math.MaxUint64, "094451"},
	} {
		code, err := g.OATHHOTP(rfcHOTPSecret, tc.counter)
		if err != nil || code != tc.code {
			t.Fatalf("HOTP at %d: got %q, %v, want %q", tc.counter, code, err, tc.code)
		}
		step, ok, err := g.VerifyAtCounter(rfcHOTPSecret, code, nil, tc.counter, nil)
		if err != nil || !ok || step != tc.counter {
			t.Fatalf("verify at %d: got %d, %t, %v", tc.counter, step, ok, err)
		}
		step, ok, err = g.VerifyAtCounter(rfcHOTPSecret, code, nil, tc.counter, &tc.counter)
		if err != nil || ok || step != 0 {
			t.Fatalf("replay at %d: got %d, %t, %v", tc.counter, step, ok, err)
		}
	}
	old := uint64(math.MaxUint64 - 1)
	step, ok, err := g.VerifyAtCounter(rfcHOTPSecret, "094451", nil, math.MaxUint64, &old)
	if err != nil || !ok || step != math.MaxUint64 {
		t.Fatalf("newest at uint64 limit: got %d, %t, %v", step, ok, err)
	}
	window := uint64(math.MaxUint64)
	if _, _, err := g.VerifyAtCounter(rfcHOTPSecret, "755224", &window, 0, nil); !errors.Is(err, ErrWindowTooLarge) {
		t.Fatalf("oversized window: %v", err)
	}
}

func TestVerificationChoosesEarliestMatch(t *testing.T) {
	// RFC 4226 counters 1 and 2 have the same last digit: 287082 and 359152.
	g := mustNew(t, WithOTPLength(1), WithWindow(2))
	step, ok, err := g.VerifyAtCounter(rfcHOTPSecret, "2", nil, 2, nil)
	if err != nil || !ok || step != 1 {
		t.Fatalf("first collision match: got %d, %t, %v", step, ok, err)
	}
	step, ok, err = g.VerifyAtCounter(rfcHOTPSecret, "2", nil, 2, &step)
	if err != nil || !ok || step != 2 {
		t.Fatalf("next collision match: got %d, %t, %v", step, ok, err)
	}
	for _, bad := range []string{"", "22", "٢", "a", " "} {
		if _, ok, err := g.VerifyAtCounter(rfcHOTPSecret, bad, nil, 2, nil); err != nil || ok {
			t.Errorf("malformed code %q: got %t, %v", bad, ok, err)
		}
	}
	for _, digits := range []int{0, MaxOTPLength + 1} {
		if _, _, err := findValidOTPConstantTime(AlgorithmSHA1, nil, nil, digits, 0, 0, nil); !errors.Is(err, ErrInvalidOTPLength) {
			t.Fatalf("invalid digit count %d: %v", digits, err)
		}
	}
}
