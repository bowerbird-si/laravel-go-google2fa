package google2fa

import (
	"strconv"
	"strings"
)

func rawURLEncode(value string) string {
	const hex = "0123456789ABCDEF"
	var out strings.Builder
	for i := 0; i < len(value); i++ {
		b := value[i]
		switch {
		case b >= 'A' && b <= 'Z', b >= 'a' && b <= 'z', b >= '0' && b <= '9',
			b == '-', b == '.', b == '_', b == '~':
			out.WriteByte(b)
		default:
			out.WriteByte('%')
			out.WriteByte(hex[b>>4])
			out.WriteByte(hex[b&15])
		}
	}
	return out.String()
}

func checkQRLabel(label, field string) error {
	for i := 0; i < len(label); i++ {
		if label[i] < 0x20 || label[i] == 0x7f {
			return &Error{Kind: ErrInvalidQRParameter, Field: field}
		}
	}
	return nil
}

// GetQRCodeURL builds the provisioning URI for PHP getQRCodeUrl. For example,
// GetQRCodeURL("Example", "account", secret) returns an otpauth://totp/Example:account URI.
// The URI contains the shared secret and should be handled as a credential.
func (g *Google2FA) GetQRCodeURL(company, holder, secret string) (string, error) {
	if err := checkQRLabel(company, "company"); err != nil {
		return "", err
	}
	if err := checkQRLabel(holder, "holder"); err != nil {
		return "", err
	}
	secret = g.resolveSecret(secret)
	if _, err := scanBase32(secret, g.EnforceGoogleAuthenticatorCompatibility(), false); err != nil {
		return "", err
	}

	issuer := rawURLEncode(company)
	label := "otpauth://totp/" + issuer + ":" + rawURLEncode(holder) + "?secret="
	params := "&issuer=" + issuer + "&algorithm=" + g.Algorithm().OTPAuthName() +
		"&digits=" + strconv.Itoa(g.OTPLength()) + "&period=" + strconv.FormatUint(g.KeyRegeneration(), 10)

	var uri strings.Builder
	uri.Grow(len(label) + len(secret) + len(params))
	uri.WriteString(label)
	for i := 0; i < len(secret); i++ {
		uri.WriteByte(asciiUppercase(secret[i]))
	}
	uri.WriteString(params)
	return uri.String(), nil
}
