package laravelgoogle2fa

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/http"
	"reflect"

	"go.laravel.com/auth"
)

const (
	// SessionAuthPassed is PHP's session key suffix for successful approval.
	SessionAuthPassed = "auth_passed"
	// SessionAuthTime is PHP's session key suffix for approval time in Unix seconds.
	SessionAuthTime = "auth_time"
	// SessionOTPTimestamp is PHP's session key suffix for the last accepted TOTP step.
	SessionOTPTimestamp = "otp_timestamp"
	// SessionAuthBinding is the session key suffix binding approval to the account and credential.
	SessionAuthBinding = "auth_binding"
)

// OTPStatus is PHP's OTP_EMPTY, OTP_VALID or OTP_INVALID outcome.
type OTPStatus string

const (
	// OTPStatusEmpty is PHP's OTP_EMPTY, for an absent or empty code.
	OTPStatusEmpty OTPStatus = "empty"
	// OTPStatusValid is PHP's OTP_VALID, for an accepted code.
	OTPStatusValid OTPStatus = "valid"
	// OTPStatusInvalid is PHP's OTP_INVALID, for a rejected code.
	OTPStatusInvalid OTPStatus = "invalid"
)

var (
	// ErrEmptyOneTimePassword is PHP's missing-code exception. Check it with
	// errors.Is after calling RequireOneTimePassword with ThrowExceptions enabled.
	ErrEmptyOneTimePassword = errors.New("one-time password cannot be empty")

	// ErrUninitializedService is returned when an Authenticator is backed by a
	// nil or zero-value Service that was not constructed via NewService.
	ErrUninitializedService = errors.New("laravelgoogle2fa: service must be constructed with NewService")

	// ErrNilSession is returned when a stateful Authenticator has a nil
	// TwoFactorSession store.
	ErrNilSession = errors.New("laravelgoogle2fa: stateful authenticator requires a non-nil session store")

	// ErrEmptySubject is returned when an enrolled user has an empty auth
	// identifier, preventing a unique session binding.
	ErrEmptySubject = errors.New("laravelgoogle2fa: authenticated user subject must not be empty")

	// ErrCorruptSessionCounter is returned when a stored replay counter cannot
	// be parsed as an exact uint64.
	ErrCorruptSessionCounter = errors.New("laravelgoogle2fa: stored replay counter is unreadable")
)

// HasTwoFactorSecret replaces PHP's dynamic otp_secret_column lookup. Implement
// Google2FASecret on the user model, returning "" for an unenrolled account.
type HasTwoFactorSecret interface {
	// Google2FASecret returns the user's stored Base32 secret.
	Google2FASecret() string
}

// TwoFactorUser is a Laravel user with PHP's otp_secret_column equivalent.
// Use this user type in Middleware[User].
type TwoFactorUser interface {
	auth.Authenticatable
	HasTwoFactorSecret
}

// UserSubject returns Laravel's canonical string ID for the user. For manual
// approvals, pass UserSubject(user) to Login to match Middleware's binding.
func UserSubject(user auth.Authenticatable) string { return user.AuthIdentifier() }

func isNilUser(user TwoFactorUser) bool {
	if user == nil {
		return true
	}
	v := reflect.ValueOf(user)
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan:
		return v.IsNil()
	default:
		return false
	}
}

func computeAuthBinding(subject string, rawSecret []byte) string {
	h := sha256.New()
	h.Write([]byte("laravel-go-google2fa:auth-binding:v1\x00"))
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(subject)))
	h.Write(length[:])
	h.Write([]byte(subject))
	binary.BigEndian.PutUint64(length[:], uint64(len(rawSecret)))
	h.Write(length[:])
	h.Write(rawSecret)
	var buffer [sha256.Size]byte
	digest := h.Sum(buffer[:0])
	defer clear(digest)
	return hex.EncodeToString(digest)
}

// Authenticator is a request-scoped equivalent of PHP's Support\Authenticator.
// Make one per request with Boot or BootStateless.
type Authenticator struct {
	service   *Service
	session   TwoFactorSession
	stateless bool
}

// Boot creates a session-backed authenticator like PHP's boot($request).
func Boot(svc *Service, store TwoFactorSession) *Authenticator {
	return &Authenticator{service: svc, session: store}
}

// BootStateless creates an authenticator like PHP's bootStateless($request).
// An optional store is ignored while stateless mode is active.
func BootStateless(svc *Service, stores ...TwoFactorSession) *Authenticator {
	var store TwoFactorSession = NoopSessionStore{}
	if len(stores) > 0 {
		store = stores[0]
	}
	return Boot(svc, store).SetStateless(true)
}

func isNilSession(store TwoFactorSession) bool {
	if store == nil {
		return true
	}
	v := reflect.ValueOf(store)
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan:
		if v.IsNil() {
			return true
		}
	}
	if ls, ok := store.(*LaravelSessionStore); ok && ls.session == nil {
		return true
	}
	return false
}

func (a *Authenticator) validate() error {
	if a == nil || !a.service.isInitialized() {
		return ErrUninitializedService
	}
	if !a.stateless && isNilSession(a.session) {
		return ErrNilSession
	}
	return nil
}

// SetStateless switches session handling on or off, like PHP's setStateless.
func (a *Authenticator) SetStateless(stateless bool) *Authenticator {
	a.stateless = stateless
	return a
}

// IsStateless reports whether session approval is ignored.
func (a *Authenticator) IsStateless() bool { return a != nil && a.stateless }

// IsActivated reports whether the user enrolled, like PHP's isActivated.
// For example, IsActivated(user.Google2FASecret()) reports enrollment.
func IsActivated(userSecret string) bool { return userSecret != "" }

// IsActivated reports enrollment, like PHP's isActivated.
func (*Authenticator) IsActivated(userSecret string) bool { return IsActivated(userSecret) }

// SessionKey returns a namespaced key, for example google2fa.auth_time.
func (a *Authenticator) SessionKey(subKey string) string {
	prefix := DefaultSessionVar
	if a != nil && a.service != nil && a.service.config.SessionVar != "" {
		prefix = a.service.config.SessionVar
	}
	if subKey == "" {
		return prefix
	}
	return prefix + "." + subKey
}

// BindingFor validates the subject and secret and computes an account- and
// key-bound digest for use with PHP's session approval flag.
func (a *Authenticator) BindingFor(subject, userSecret string) (string, error) {
	if err := a.validate(); err != nil {
		return "", err
	}
	if subject == "" {
		return "", ErrEmptySubject
	}
	raw, err := a.service.engine.Base32Decode(userSecret)
	if err != nil {
		return "", err
	}
	defer clear(raw)
	return computeAuthBinding(subject, raw), nil
}

func (a *Authenticator) bindingOrLogout(subject, userSecret string) (string, error) {
	binding, err := a.BindingFor(subject, userSecret)
	if err != nil {
		a.Logout()
	}
	return binding, err
}

// Login records a successful 2FA approval like PHP's login(). For example,
// pass UserSubject(user), user.Google2FASecret(), and the current Unix seconds.
func (a *Authenticator) Login(subject, userSecret string, now uint64) error {
	binding, err := a.bindingOrLogout(subject, userSecret)
	if err != nil {
		return err
	}
	if !a.stateless {
		a.discardMismatchedBinding(binding)
		a.loginBound(binding, now)
	}
	return nil
}

func (a *Authenticator) loginBound(binding string, now uint64) {
	a.session.PutString(a.SessionKey(SessionAuthBinding), binding)
	a.session.PutUint64(a.SessionKey(SessionAuthTime), now)
	a.session.PutBool(a.SessionKey(SessionAuthPassed), true)
}

func (a *Authenticator) discardMismatchedBinding(binding string) {
	if stored, ok := a.session.GetString(a.SessionKey(SessionAuthBinding)); ok &&
		subtle.ConstantTimeCompare([]byte(stored), []byte(binding)) != 1 {
		a.Logout()
	}
}

// expireApproval clears cached session approval while preserving the
// credential binding and accepted replay counter for the same credential.
func (a *Authenticator) expireApproval() {
	if a == nil || a.stateless || isNilSession(a.session) {
		return
	}
	a.session.Forget(a.SessionKey(SessionAuthPassed))
	a.session.Forget(a.SessionKey(SessionAuthTime))
}

// Logout clears all PHP OTP session state, including the account binding and
// replay counter.
func (a *Authenticator) Logout() {
	if a == nil || a.stateless || isNilSession(a.session) {
		return
	}
	a.session.Forget(a.SessionKey(SessionAuthPassed))
	a.session.Forget(a.SessionKey(SessionAuthTime))
	a.session.Forget(a.SessionKey(SessionOTPTimestamp))
	a.session.Forget(a.SessionKey(SessionAuthBinding))
}

// LoginViaRemember records a bound login when an application elects to trust
// remember-me authentication, like PHP's LoginViaRemember listener.
func (a *Authenticator) LoginViaRemember(viaRemember bool, subject, userSecret string, now uint64) (bool, error) {
	if err := a.validate(); err != nil {
		return false, err
	}
	if !IsActivated(userSecret) {
		a.Logout()
		return false, nil
	}
	if !viaRemember {
		return false, nil
	}
	if err := a.Login(subject, userSecret, now); err != nil {
		return false, err
	}
	return true, nil
}

// LoginViaRememberUser uses UserSubject and the model's secret for the same
// binding as Middleware. A nil or typed-nil user clears any stale approval.
func (a *Authenticator) LoginViaRememberUser(viaRemember bool, user TwoFactorUser, now uint64) (bool, error) {
	if err := a.validate(); err != nil {
		return false, err
	}
	if isNilUser(user) {
		a.Logout()
		return false, nil
	}
	return a.LoginViaRemember(viaRemember, UserSubject(user), user.Google2FASecret(), now)
}

// PasswordExpired checks PHP's passwordExpired rule in whole minutes and
// expires stale approval while retaining the credential-bound replay counter.
// Finite approval requires a stored timestamp.
func (a *Authenticator) PasswordExpired(now uint64) bool {
	if err := a.validate(); err != nil {
		return true
	}
	if a.stateless {
		return false
	}
	timeKey := a.SessionKey(SessionAuthTime)
	if lifetime := a.service.config.Lifetime; lifetime != 0 {
		last, ok := a.session.GetUint64(timeKey)
		if !ok || (max(now, last)-min(now, last))/60 > lifetime {
			a.expireApproval()
			return true
		}
	}
	if a.service.config.KeepAlive {
		a.session.PutUint64(timeKey, now)
	}
	return false
}

// TwoFactorAuthStillValid checks for unexpired approval bound to the current
// user and secret, like PHP's twoFactorAuthStillValid.
func (a *Authenticator) TwoFactorAuthStillValid(subject, userSecret string, now uint64) (bool, error) {
	binding, err := a.bindingOrLogout(subject, userSecret)
	if err != nil {
		return false, err
	}
	return a.twoFactorAuthStillValidFor(binding, now), nil
}

func (a *Authenticator) twoFactorAuthStillValidFor(binding string, now uint64) bool {
	if a.stateless {
		return false
	}
	passed, _ := a.session.GetBool(a.SessionKey(SessionAuthPassed))
	if !passed {
		return false
	}
	stored, ok := a.session.GetString(a.SessionKey(SessionAuthBinding))
	if !ok || subtle.ConstantTimeCompare([]byte(stored), []byte(binding)) != 1 {
		a.Logout()
		return false
	}
	return !a.PasswordExpired(now)
}

// CanPassWithoutCheckingOTP implements PHP's bypass rules for unenrolled users,
// disabled enforcement, or unexpired bound approval.
func (a *Authenticator) CanPassWithoutCheckingOTP(subject, userSecret string, now uint64) (bool, error) {
	if err := a.validate(); err != nil {
		return false, err
	}
	if !IsActivated(userSecret) {
		a.Logout()
		return true, nil
	}
	if !a.service.config.Enabled {
		return true, nil
	}
	return a.TwoFactorAuthStillValid(subject, userSecret, now)
}

func (a *Authenticator) tracksCounter() bool {
	return !a.stateless && a.service.config.ForbidOldPasswords
}

// VerifyGoogle2FA verifies a candidate against the current session replay
// counter, like PHP's verifyGoogle2FA. Use CheckOTP to record the result.
func (a *Authenticator) VerifyGoogle2FA(secret, otp string, now uint64) (uint64, bool, error) {
	if err := a.validate(); err != nil {
		return 0, false, err
	}
	var old *uint64
	if a.tracksCounter() {
		key := a.SessionKey(SessionOTPTimestamp)
		if reader, ok := a.session.(counterReader); ok {
			counter, present, valid := reader.readCounter(key)
			if present {
				if !valid {
					return 0, false, ErrCorruptSessionCounter
				}
				old = &counter
			}
		} else if counter, ok := a.session.GetUint64(key); ok {
			old = &counter
		}
	}
	return a.service.engine.VerifyAtCounter(secret, otp, nil, now/a.service.config.KeyRegeneration, old)
}

// RequireOneTimePassword is PHP's getOneTimePassword behavior, returning
// ErrEmptyOneTimePassword when otp is empty and ThrowExceptions is enabled.
func (a *Authenticator) RequireOneTimePassword(otp string) (string, error) {
	if err := a.validate(); err != nil {
		return "", err
	}
	if otp == "" && a.service.config.ThrowExceptions {
		return "", ErrEmptyOneTimePassword
	}
	return otp, nil
}

// CheckOTP evaluates an OTP and records a bound approval like PHP's checkOTP.
// An empty code returns OTPStatusEmpty for the caller's challenge response.
func (a *Authenticator) CheckOTP(subject, userSecret, otp string, now uint64) (OTPStatus, error) {
	binding, err := a.bindingOrLogout(subject, userSecret)
	if err != nil {
		return OTPStatusInvalid, err
	}
	return a.checkOTPFor(binding, userSecret, otp, now)
}

func (a *Authenticator) checkOTPFor(binding, userSecret, otp string, now uint64) (OTPStatus, error) {
	if !a.stateless {
		a.discardMismatchedBinding(binding)
	}
	if otp == "" {
		return OTPStatusEmpty, nil
	}

	step, valid, err := a.VerifyGoogle2FA(userSecret, otp, now)
	if err != nil || !valid {
		return OTPStatusInvalid, err
	}
	if a.tracksCounter() && !a.session.AdvanceUint64IfGreater(a.SessionKey(SessionOTPTimestamp), step) {
		return OTPStatusInvalid, nil
	}
	if !a.stateless {
		a.loginBound(binding, now)
	}
	return OTPStatusValid, nil
}

// IsAuthenticated implements PHP's isAuthenticated, consulting cached approval
// before evaluating the supplied OTP.
func (a *Authenticator) IsAuthenticated(subject, userSecret, otp string, now uint64) (bool, error) {
	pass, err := a.CanPassWithoutCheckingOTP(subject, userSecret, now)
	if pass || err != nil {
		return pass, err
	}
	status, err := a.CheckOTP(subject, userSecret, otp, now)
	return status == OTPStatusValid, err
}

// MakeChallengeStatus implements PHP's makeStatusCode. For example, an empty
// OTP on POST yields 400, and a challenge on GET yields 200.
func MakeChallengeStatus(isGet bool, status OTPStatus) int {
	switch {
	case isGet || status == OTPStatusValid:
		return http.StatusOK
	case status == OTPStatusEmpty:
		return http.StatusBadRequest
	default:
		return http.StatusUnprocessableEntity
	}
}

// MakeChallengeStatus maps the OTP outcome like PHP's makeStatusCode.
func (*Authenticator) MakeChallengeStatus(isGet bool, status OTPStatus) int {
	return MakeChallengeStatus(isGet, status)
}

// ErrorMessageForStatus selects a PHP challenge message for an HTTP status.
func (a *Authenticator) ErrorMessageForStatus(status int) string {
	if a == nil || a.service == nil {
		return DefaultErrorMessages().ForStatus(status)
	}
	return a.service.config.ErrorMessages.ForStatus(status)
}
