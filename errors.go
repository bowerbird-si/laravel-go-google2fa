package google2fa

import "errors"

var (
	// ErrInvalidCharacters corresponds to PHP InvalidCharactersException.
	ErrInvalidCharacters = errors.New("invalid Base32 characters")
	// ErrSecretKeyTooShort corresponds to PHP SecretKeyTooShortException.
	ErrSecretKeyTooShort = errors.New("secret key is too short")
	// ErrSecretKeyTooLong indicates a secret beyond the Go limit of 1024 Base32 bytes.
	ErrSecretKeyTooLong = errors.New("secret key is too long")
	// ErrIncompatibleWithGoogleAuthenticator corresponds to PHP IncompatibleWithGoogleAuthenticatorException.
	ErrIncompatibleWithGoogleAuthenticator = errors.New("secret key length must be a power of two")
	// ErrInvalidBase32Length indicates an impossible unpadded RFC 4648 length, such as 17 bytes.
	ErrInvalidBase32Length = errors.New("invalid unpadded Base32 length")
	// ErrNonCanonicalBase32 indicates nonzero trailing Base32 pad bits.
	ErrNonCanonicalBase32 = errors.New("noncanonical Base32 trailing bits")
	// ErrInvalidAlgorithm corresponds to PHP InvalidAlgorithmException.
	ErrInvalidAlgorithm = errors.New("invalid HMAC algorithm")
	// ErrInvalidOTPLength indicates a digit count outside 1 through 10.
	ErrInvalidOTPLength = errors.New("OTP length must be between 1 and 10 digits")
	// ErrInvalidPeriod indicates a zero TOTP period.
	ErrInvalidPeriod = errors.New("TOTP period must be positive")
	// ErrWindowTooLarge indicates a verification window above 60 steps in either direction.
	ErrWindowTooLarge = errors.New("verification window is too large")
	// ErrInvalidDigestLength indicates that the digest cannot supply the four bytes required by oathTruncate.
	ErrInvalidDigestLength = errors.New("digest is too short for dynamic truncation")
	// ErrInvalidQRParameter indicates an ASCII control character in a provisioning label.
	ErrInvalidQRParameter = errors.New("invalid provisioning label")
	// ErrRandomnessFailed indicates that the system random source failed.
	ErrRandomnessFailed = errors.New("system randomness failed")
	// ErrNegativeTimestamp indicates a timestamp before the Unix epoch.
	ErrNegativeTimestamp = errors.New("timestamp precedes the Unix epoch")
)

// Error wraps a sentinel with optional field and numeric context, without storing input text.
// Use errors.Is(err, ErrInvalidCharacters) to check a validation failure.
type Error struct {
	// Kind is the reason for the failure, such as ErrInvalidBase32Length.
	Kind error
	// Field names the affected parameter when applicable, such as "company".
	Field string
	// Value is the offending length or numeric setting when available.
	Value uint64
}

// Error returns the failure reason without including parameter values.
func (e *Error) Error() string {
	if kind := e.Unwrap(); kind != nil {
		return kind.Error()
	}
	return "google2fa error"
}

// Unwrap returns the sentinel for errors.Is.
func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Kind
}
