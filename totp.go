package google2fa

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"hash"
	"math"
)

const (
	// DefaultWindow is PHP's default of one time step on either side.
	DefaultWindow uint64 = 1
	// MaxWindow bounds verification to at most 121 time steps.
	MaxWindow uint64 = 60
	// DefaultKeyRegeneration is PHP's default TOTP period of 30 seconds.
	DefaultKeyRegeneration uint64 = 30
	// DefaultOTPLength is PHP's default of six decimal digits.
	DefaultOTPLength = 6
	// MinOTPLength is the smallest supported decimal OTP width.
	MinOTPLength = 1
	// MaxOTPLength is the largest supported width for a 31-bit RFC 4226 result.
	MaxOTPLength = 10
)

func checkWindow(window uint64) error {
	if window > MaxWindow {
		return &Error{Kind: ErrWindowTooLarge, Value: window}
	}
	return nil
}

func checkDigits(digits int) error {
	if digits < MinOTPLength || digits > MaxOTPLength {
		return &Error{Kind: ErrInvalidOTPLength}
	}
	return nil
}

func newMAC(algorithm Algorithm, secret []byte) hash.Hash {
	switch algorithm {
	case AlgorithmSHA256:
		return hmac.New(sha256.New, secret)
	case AlgorithmSHA512:
		return hmac.New(sha512.New, secret)
	default:
		// New validates the algorithm and the zero value resolves to SHA-1.
		return hmac.New(sha1.New, secret)
	}
}

// dynamicTruncate scans every in-bounds offset, so the digest never determines a memory address.
func dynamicTruncate(digest []byte) (uint32, error) {
	if len(digest) < 4 {
		return 0, &Error{Kind: ErrInvalidDigestLength, Value: uint64(len(digest))}
	}
	target := int32(digest[len(digest)-1] & 15)
	maxOffset := min(15, len(digest)-4)
	selected := 0
	found := 0
	for offset := 0; offset <= maxOffset; offset++ {
		// Keep the word within the range of int even on 386 before selecting.
		word := binary.BigEndian.Uint32(digest[offset:offset+4]) & 0x7fff_ffff
		match := subtle.ConstantTimeEq(int32(offset), target)
		selected = subtle.ConstantTimeSelect(match, int(word), selected)
		found |= match
	}
	if maxOffset < 15 && found == 0 {
		return 0, &Error{Kind: ErrInvalidDigestLength, Value: uint64(len(digest))}
	}
	return uint32(selected), nil
}

func writePaddedDigits(value uint32, digits int, out *[MaxOTPLength]byte) {
	for i := digits - 1; i >= 0; i-- {
		quotient := value / 10
		out[i] = '0' + byte(value-quotient*10)
		value = quotient
	}
}

func hotpDigits(mac hash.Hash, counter uint64, digits int, out *[MaxOTPLength]byte) {
	var message [8]byte
	binary.BigEndian.PutUint64(message[:], counter)
	mac.Reset()
	mac.Write(message[:])
	var buffer [sha512.Size]byte
	digest := mac.Sum(buffer[:0])
	// All configured HMACs produce at least 20 bytes, covering every possible offset.
	value, _ := dynamicTruncate(digest)
	clear(digest)
	writePaddedDigits(value, digits, out)
}

func findValidOTPConstantTime(algorithm Algorithm, secret []byte, code []byte, digits int, window, counter uint64, oldCounter *uint64) (uint64, bool, error) {
	if err := checkWindow(window); err != nil {
		return 0, false, err
	}
	if err := checkDigits(digits); err != nil {
		return 0, false, err
	}
	if len(code) != digits {
		return 0, false, nil
	}
	for _, b := range code {
		if b < '0' || b > '9' {
			return 0, false, nil
		}
	}

	start := counter - min(counter, window)
	end := counter + min(window, math.MaxUint64-counter)
	if oldCounter != nil {
		old := *oldCounter
		if old >= end {
			return 0, false, nil
		}
		start = max(start, old+1)
	}

	mac := newMAC(algorithm, secret)
	var expected [MaxOTPLength]byte
	var matched uint64
	found := 0
	for step := start; ; step++ {
		hotpDigits(mac, step, digits, &expected)
		match := subtle.ConstantTimeCompare(expected[:digits], code)
		clear(expected[:])
		// Convert the first-match bit to a full-width mask on both 32- and 64-bit Go.
		mask := uint64(0) - uint64(match&(1-found))
		matched = (matched &^ mask) | (step & mask)
		found |= match
		if step == end {
			break
		}
	}
	return matched, found == 1, nil
}
