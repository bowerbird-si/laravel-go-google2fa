package google2fa

import (
	"crypto/rand"
	"strings"
)

const (
	// ValidForBase32 is PHP Constants::VALID_FOR_B32, the RFC 4648 uppercase alphabet.
	ValidForBase32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	// DefaultSecretKeyLength is PHP generateSecretKey's default length (160 raw key bits).
	DefaultSecretKeyLength = 32
	// MinSecretKeyLength is PHP's minimum of 16 Base32 characters (80 raw key bits).
	MinSecretKeyLength = 16
	// MaxSecretKeyLength caps secrets at 1024 Base32 characters before allocating.
	MaxSecretKeyLength = 1024
)

// byteRangeMask returns 0xff exactly when lo <= b <= hi.
func byteRangeMask(b, lo, hi byte) byte {
	value := int16(b)
	return byte(((int16(lo) - 1 - value) & (value - int16(hi) - 1)) >> 8)
}

func asciiUppercase(b byte) byte {
	return b ^ (byteRangeMask(b, 'a', 'z') & 0x20)
}

// encodeSymbol takes a five-bit value.
func encodeSymbol(value byte) byte {
	return 'A' + value + (byteRangeMask(value, 26, 31) & 215)
}

func decodeSymbol(symbol byte) (value, valid byte) {
	upper := byteRangeMask(symbol, 'A', 'Z')
	digit := byteRangeMask(symbol, '2', '7')
	return (upper & (symbol - 'A')) | (digit & (symbol - '2' + 26)), upper | digit
}

func base32Length(n int) int {
	return n/5*8 + (n%5*8+4)/5
}

// ToBase32 encodes bytes as uppercase unpadded Base32, like PHP toBase32.
// The output length ceil(8 * len(input) / 5) must fit in an int. On 32-bit
// platforms this limits the input to 1,342,177,279 bytes.
// For example, ToBase32([]byte("0")) returns "GA".
func ToBase32(input []byte) string {
	out := make([]byte, base32Length(len(input)))
	defer clear(out)
	encodeBase32(out, input)
	return string(out)
}

// Base32Encode is an alias for ToBase32, the PHP toBase32 equivalent.
func Base32Encode(input []byte) string { return ToBase32(input) }

func encodeBase32(out, input []byte) {
	var buffer uint16
	var bits uint
	index := 0
	for _, b := range input {
		buffer = buffer<<8 | uint16(b)
		bits += 8
		for bits >= 5 {
			bits -= 5
			out[index] = encodeSymbol(byte(buffer>>bits) & 31)
			index++
		}
	}
	if bits > 0 {
		out[index] = encodeSymbol(byte(buffer<<(5-bits)) & 31)
	}
}

// RemoveInvalidChars keeps only A-Z and 2-7, like PHP removeInvalidChars.
// For example, RemoveInvalidChars("A b2=") returns "A2".
func RemoveInvalidChars(input string) string {
	var out strings.Builder
	for i := 0; i < len(input); i++ {
		if _, valid := decodeSymbol(input[i]); valid != 0 {
			out.WriteByte(input[i])
		}
	}
	return out.String()
}

func validateBase32Length(length int, enforceGA bool) error {
	switch {
	case length <= 0:
		return &Error{Kind: ErrSecretKeyTooShort}
	case enforceGA && length&(length-1) != 0:
		return &Error{Kind: ErrIncompatibleWithGoogleAuthenticator, Value: uint64(length)}
	case length < MinSecretKeyLength:
		return &Error{Kind: ErrSecretKeyTooShort, Value: uint64(length)}
	}
	switch length % 8 {
	case 1, 3, 6:
		return &Error{Kind: ErrInvalidBase32Length, Value: uint64(length)}
	}
	return nil
}

// scanBase32 validates every input byte and optionally writes the decoded bytes.
// It bounds allocations first and reports alphabet errors before length or padding errors.
func scanBase32(secret string, enforceGA, decode bool) ([]byte, error) {
	length := len(secret)
	if length > MaxSecretKeyLength {
		return nil, &Error{Kind: ErrSecretKeyTooLong, Value: uint64(length)}
	}

	var out []byte
	if decode {
		out = make([]byte, length*5/8)
	}
	validAll := byte(0xff)
	var buffer uint16
	var bits uint
	index := 0
	for i := 0; i < length; i++ {
		value, valid := decodeSymbol(asciiUppercase(secret[i]))
		validAll &= valid
		buffer = buffer<<5 | uint16(value)
		bits += 5
		if bits >= 8 {
			bits -= 8
			if decode {
				out[index] = byte(buffer >> bits)
				index++
			}
		}
	}

	var err error
	switch {
	case validAll != 0xff:
		err = &Error{Kind: ErrInvalidCharacters}
	default:
		err = validateBase32Length(length, enforceGA)
		if err == nil && buffer&((1<<bits)-1) != 0 {
			err = &Error{Kind: ErrNonCanonicalBase32}
		}
	}
	if err != nil {
		clear(out)
		return nil, err
	}
	return out, nil
}

// GenerateSecretKey generates a secret with default settings, like PHP generateSecretKey(32).
func GenerateSecretKey(length int) (string, error) { return Default().GenerateSecretKey(length) }

// GenerateDefaultSecretKey generates a 32-character secret, like PHP generateSecretKey().
func GenerateDefaultSecretKey() (string, error) { return Default().GenerateDefaultSecretKey() }

// GenerateSecretKeyWithPrefix uses default settings, like PHP generateSecretKey(30, "0").
func GenerateSecretKeyWithPrefix(length int, prefix []byte) (string, error) {
	return Default().GenerateSecretKeyWithPrefix(length, prefix)
}

func generateSecretKey(length int, prefix []byte, enforceGA bool) (string, error) {
	if length < 0 {
		return "", &Error{Kind: ErrSecretKeyTooShort}
	}
	// Bound both inputs before calculating the encoded length or adding lengths.
	if len(prefix) > MaxSecretKeyLength*5/8 {
		return "", &Error{Kind: ErrSecretKeyTooLong, Field: "prefix", Value: uint64(len(prefix))}
	}
	prefixLength := base32Length(len(prefix))
	if length > MaxSecretKeyLength-prefixLength {
		return "", &Error{Kind: ErrSecretKeyTooLong, Value: uint64(length) + uint64(prefixLength)}
	}
	total := prefixLength + length
	if err := validateBase32Length(total, enforceGA); err != nil {
		return "", err
	}

	out := make([]byte, total)
	defer clear(out)
	encodeBase32(out[:prefixLength], prefix)
	random := out[prefixLength:]
	if _, err := rand.Read(random); err != nil {
		return "", &Error{Kind: ErrRandomnessFailed}
	}
	if length > 0 {
		// 256 is divisible by 32. Clear any unused bits of the final random symbol.
		random[length-1] &= ^byte((1 << (total * 5 % 8)) - 1)
		for i, b := range random {
			random[i] = encodeSymbol(b & 31)
		}
	}
	secret := string(out)
	if _, err := scanBase32(secret, enforceGA, false); err != nil {
		return "", err
	}
	return secret, nil
}
