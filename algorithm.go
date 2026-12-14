package google2fa

// Algorithm names an HMAC hash, as returned by PHP getAlgorithm (for example, "sha1").
type Algorithm string

const (
	// AlgorithmSHA1 is PHP Constants::SHA1 and the default for HOTP and TOTP.
	AlgorithmSHA1 Algorithm = "sha1"
	// AlgorithmSHA256 is PHP Constants::SHA256.
	AlgorithmSHA256 Algorithm = "sha256"
	// AlgorithmSHA512 is PHP Constants::SHA512.
	AlgorithmSHA512 Algorithm = "sha512"
)

// ParseAlgorithm accepts the same case-sensitive names as PHP setAlgorithm, such as "sha256".
func ParseAlgorithm(name string) (Algorithm, error) {
	algorithm := Algorithm(name)
	if !algorithm.Valid() {
		return "", &Error{Kind: ErrInvalidAlgorithm}
	}
	return algorithm, nil
}

// Valid reports whether PHP setAlgorithm accepts a, for example AlgorithmSHA1.
func (a Algorithm) Valid() bool {
	switch a {
	case AlgorithmSHA1, AlgorithmSHA256, AlgorithmSHA512:
		return true
	default:
		return false
	}
}

// OTPAuthName returns the algorithm label used by PHP getQRCodeUrl, such as "SHA1".
// It returns an empty string for unsupported algorithms.
func (a Algorithm) OTPAuthName() string {
	switch a {
	case AlgorithmSHA1:
		return "SHA1"
	case AlgorithmSHA256:
		return "SHA256"
	case AlgorithmSHA512:
		return "SHA512"
	default:
		return ""
	}
}

// String returns the identifier used by PHP getAlgorithm, such as "sha1".
func (a Algorithm) String() string { return string(a) }
