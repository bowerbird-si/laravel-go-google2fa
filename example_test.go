package google2fa_test

import (
	"fmt"
	"strings"
	"time"

	"github.com/bowerbird-si/laravel-go-google2fa"
)

func Example() {
	engine, err := google2fa.New(google2fa.WithWindow(0))
	if err != nil {
		panic(err)
	}
	secret, err := engine.GenerateDefaultSecretKey()
	if err != nil {
		panic(err)
	}
	uri, err := engine.GetQRCodeURL("Example", "Account", secret)
	if err != nil {
		panic(err)
	}
	fmt.Println("Provisioning URI:", strings.HasPrefix(uri, "otpauth://totp/Example:Account?"))

	// In an application the authenticator app supplies the code.
	now := time.Unix(1_700_000_000, 0)
	code, err := engine.OATHTOTPAt(secret, now)
	if err != nil {
		panic(err)
	}
	matched, ok, err := engine.VerifyKeyNewerAt(secret, code, nil, nil, now)
	if err != nil {
		panic(err)
	}
	fmt.Println("Accepted:", ok)

	// Persist matched atomically with the credential before granting access.
	_, ok, err = engine.VerifyKeyNewerAt(secret, code, &matched, nil, now)
	if err != nil {
		panic(err)
	}
	fmt.Println("Replay accepted:", ok)

	// Output:
	// Provisioning URI: true
	// Accepted: true
	// Replay accepted: false
}
