package laravelgoogle2fa

import (
	"math"
	"strconv"
	"sync"

	"go.laravel.com/session"
)

// maxExactFloat64 is the largest integer (2^53) representable without loss of
// precision in an IEEE-754 float64 JSON number.
const maxExactFloat64 = float64(uint64(1) << 53)

// TwoFactorSession is the storage used by PHP's session-backed authenticator.
// For example, wrap a Laravel session with NewLaravelSessionStore(r.Session()).
type TwoFactorSession interface {
	// GetBool reads an approval flag and reports whether it is present.
	GetBool(key string) (bool, bool)
	// PutBool stores an approval flag.
	PutBool(key string, value bool)
	// GetUint64 reads a timestamp or counter and reports whether it is present.
	GetUint64(key string) (uint64, bool)
	// PutUint64 stores a timestamp or counter.
	PutUint64(key string, value uint64)
	// GetString reads a binding and reports whether it is present.
	GetString(key string) (string, bool)
	// PutString stores a binding.
	PutString(key, value string)
	// AdvanceUint64IfGreater atomically stores value if the key is absent or
	// the current value is lower. It reports whether it stored value.
	AdvanceUint64IfGreater(key string, value uint64) bool
	// Forget removes the value at key.
	Forget(key string)
}

// counterReader lets built-in stores distinguish an absent counter from a
// corrupted or unreadable stored value so verification fails closed.
type counterReader interface {
	readCounter(key string) (value uint64, present, valid bool)
}

var (
	_ TwoFactorSession = (*LaravelSessionStore)(nil)
	_ TwoFactorSession = (*MemorySessionStore)(nil)
	_ TwoFactorSession = NoopSessionStore{}
	_ counterReader    = (*LaravelSessionStore)(nil)
	_ counterReader    = (*MemorySessionStore)(nil)

	// Serializes counter updates even when wrappers share a session handle.
	sessionCounterMu sync.Mutex
)

func parseSessionUint64(raw any) (uint64, bool) {
	switch v := raw.(type) {
	case string:
		value, err := strconv.ParseUint(v, 10, 64)
		return value, err == nil
	case uint64:
		return v, true
	case int64:
		if v < 0 {
			return 0, false
		}
		return uint64(v), true
	case int:
		if v < 0 {
			return 0, false
		}
		return uint64(v), true
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v >= maxExactFloat64 || math.Trunc(v) != v {
			return 0, false
		}
		return uint64(v), true
	default:
		return 0, false
	}
}

// LaravelSessionStore adapts Laravel session storage to PHP's OTP session
// keys. Atomic advancement applies to a shared session handle in one process.
// Laravel loads independent session snapshots for separate HTTP requests.
type LaravelSessionStore struct {
	session *session.Session
}

// NewLaravelSessionStore wraps a session, for example r.Session().
func NewLaravelSessionStore(s *session.Session) *LaravelSessionStore {
	return &LaravelSessionStore{session: s}
}

// GetBool reads an approval flag from the Laravel session.
func (s *LaravelSessionStore) GetBool(key string) (bool, bool) {
	return s.session.Value[bool](key)
}

// PutBool stores an approval flag in the Laravel session.
func (s *LaravelSessionStore) PutBool(key string, value bool) { s.session.Put(key, value) }

// GetUint64 reads an exact decimal timestamp or counter from the Laravel session.
// Legacy JSON integer numbers up to 2^53 are also accepted; malformed or
// imprecise values report false.
func (s *LaravelSessionStore) GetUint64(key string) (uint64, bool) {
	sessionCounterMu.Lock()
	defer sessionCounterMu.Unlock()
	value, present, valid := s.readCounterLocked(key)
	return value, present && valid
}

func (s *LaravelSessionStore) readCounter(key string) (uint64, bool, bool) {
	sessionCounterMu.Lock()
	defer sessionCounterMu.Unlock()
	return s.readCounterLocked(key)
}

func (s *LaravelSessionStore) readCounterLocked(key string) (uint64, bool, bool) {
	if s == nil || s.session == nil {
		return 0, true, false
	}
	if !s.session.Exists(key) {
		return 0, false, false
	}
	value, ok := parseSessionUint64(s.session.Get(key))
	return value, true, ok
}

// PutUint64 stores a timestamp or counter as a decimal string. Laravel's
// session JSON round trip decodes numeric values through float64.
func (s *LaravelSessionStore) PutUint64(key string, value uint64) {
	sessionCounterMu.Lock()
	defer sessionCounterMu.Unlock()
	s.session.Put(key, strconv.FormatUint(value, 10))
}

// GetString reads a binding or encoded counter from the Laravel session.
func (s *LaravelSessionStore) GetString(key string) (string, bool) {
	return s.session.Value[string](key)
}

// PutString stores a binding or encoded counter in the Laravel session.
func (s *LaravelSessionStore) PutString(key, value string) { s.session.Put(key, value) }

// AdvanceUint64IfGreater updates a replay counter atomically on this session handle.
// If key is present with an unreadable, overflowing, or imprecise value, it
// fails closed and returns false without overwriting the entry.
func (s *LaravelSessionStore) AdvanceUint64IfGreater(key string, value uint64) bool {
	if s == nil || s.session == nil {
		return false
	}
	sessionCounterMu.Lock()
	defer sessionCounterMu.Unlock()
	if old, present, valid := s.readCounterLocked(key); present {
		if !valid || old >= value {
			return false
		}
	}
	s.session.Put(key, strconv.FormatUint(value, 10))
	return true
}

// Forget deletes an OTP session key.
func (s *LaravelSessionStore) Forget(key string) {
	sessionCounterMu.Lock()
	defer sessionCounterMu.Unlock()
	s.session.Forget(key)
}

// MemorySessionStore is a concurrent in-memory equivalent of PHP's OTP
// session storage. Use new(MemorySessionStore) for tests or standalone use.
type MemorySessionStore struct {
	mu     sync.Mutex
	values map[string]any
}

func (s *MemorySessionStore) get(key string) any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.values[key]
}

func (s *MemorySessionStore) put(key string, value any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.values == nil {
		s.values = make(map[string]any)
	}
	s.values[key] = value
}

// GetBool reads an approval flag.
func (s *MemorySessionStore) GetBool(key string) (bool, bool) {
	value, ok := s.get(key).(bool)
	return value, ok
}

// PutBool stores an approval flag.
func (s *MemorySessionStore) PutBool(key string, value bool) { s.put(key, value) }

// GetUint64 reads a timestamp or counter.
func (s *MemorySessionStore) GetUint64(key string) (uint64, bool) {
	value, ok := s.get(key).(uint64)
	return value, ok
}

func (s *MemorySessionStore) readCounter(key string) (uint64, bool, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, exists := s.values[key]
	if !exists {
		return 0, false, false
	}
	value, ok := raw.(uint64)
	return value, true, ok
}

// PutUint64 stores a timestamp or counter.
func (s *MemorySessionStore) PutUint64(key string, value uint64) { s.put(key, value) }

// GetString reads a binding.
func (s *MemorySessionStore) GetString(key string) (string, bool) {
	value, ok := s.get(key).(string)
	return value, ok
}

// PutString stores a binding.
func (s *MemorySessionStore) PutString(key, value string) { s.put(key, value) }

// AdvanceUint64IfGreater atomically advances a replay counter. If key is
// already present with a non-uint64 value, it fails closed and returns false.
func (s *MemorySessionStore) AdvanceUint64IfGreater(key string, value uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if raw, exists := s.values[key]; exists {
		old, ok := raw.(uint64)
		if !ok || old >= value {
			return false
		}
	}
	if s.values == nil {
		s.values = make(map[string]any)
	}
	s.values[key] = value
	return true
}

// Forget deletes an OTP session key.
func (s *MemorySessionStore) Forget(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.values, key)
}

// NoopSessionStore discards OTP session state, like PHP's stateless
// authenticator. BootStateless(svc) uses it automatically.
type NoopSessionStore struct{}

// GetBool reports an absent approval flag.
func (NoopSessionStore) GetBool(string) (bool, bool) { return false, false }

// PutBool discards an approval flag.
func (NoopSessionStore) PutBool(string, bool) {}

// GetUint64 reports an absent timestamp or counter.
func (NoopSessionStore) GetUint64(string) (uint64, bool) { return 0, false }

// PutUint64 discards a timestamp or counter.
func (NoopSessionStore) PutUint64(string, uint64) {}

// GetString reports an absent binding.
func (NoopSessionStore) GetString(string) (string, bool) { return "", false }

// PutString discards a binding.
func (NoopSessionStore) PutString(string, string) {}

// AdvanceUint64IfGreater reports that there is no persisted update.
func (NoopSessionStore) AdvanceUint64IfGreater(string, uint64) bool { return false }

// Forget discards a deletion.
func (NoopSessionStore) Forget(string) {}
