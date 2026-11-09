package sentry

import (
	"sync"
	"time"
)

type CircuitState string

const (
	StateClosed   CircuitState = "CLOSED"    // Normal operation
	StateOpen     CircuitState = "OPEN"      // Tripped - all writes suspended
	StateHalfOpen CircuitState = "HALF_OPEN" // Canary / recovery probing
)

// CircuitBreaker provides fast automated trip mechanics to isolate anomalous sessions or hosts.
type CircuitBreaker struct {
	mu            sync.RWMutex
	state         CircuitState
	trippedAt     time.Time
	tripReason    string
	trippedBy     string
	tripLatencyMs float64
	revokedTokens map[string]time.Time
}

func NewCircuitBreaker() *CircuitBreaker {
	return &CircuitBreaker{
		state:         StateClosed,
		revokedTokens: make(map[string]time.Time),
	}
}

// IsOpen returns true if circuit is currently tripped.
func (cb *CircuitBreaker) IsOpen() bool {
	cb.mu.RLock()
	defer cb.mu.RUnlock()
	return cb.state == StateOpen
}

// State returns current circuit state string.
func (cb *CircuitBreaker) State() CircuitState {
	cb.mu.RLock()
	defer cb.mu.RUnlock()
	return cb.state
}

// Trip isolates writes immediately and revokes the offending session.
func (cb *CircuitBreaker) Trip(reason, sessionID string, latencyMs float64) {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	cb.state = StateOpen
	cb.trippedAt = time.Now()
	cb.tripReason = reason
	cb.trippedBy = sessionID
	cb.tripLatencyMs = latencyMs

	if sessionID != "" {
		cb.revokedTokens[sessionID] = time.Now()
	}
}

// Reset restores normal operation.
func (cb *CircuitBreaker) Reset() {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	cb.state = StateClosed
	cb.tripReason = ""
	cb.trippedBy = ""
	cb.tripLatencyMs = 0
}

// RevokeSession adds a specific session to the isolation blocklist.
func (cb *CircuitBreaker) RevokeSession(sessionID string) {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	cb.revokedTokens[sessionID] = time.Now()
}

// IsSessionRevoked checks whether a session token has been terminated.
func (cb *CircuitBreaker) IsSessionRevoked(sessionID string) bool {
	cb.mu.RLock()
	defer cb.mu.RUnlock()
	_, found := cb.revokedTokens[sessionID]
	return found
}

// RevokedCount returns number of terminated sessions.
func (cb *CircuitBreaker) RevokedCount() int {
	cb.mu.RLock()
	defer cb.mu.RUnlock()
	return len(cb.revokedTokens)
}

// TripDetails returns metadata about the most recent trip event.
func (cb *CircuitBreaker) TripDetails() (bool, string, *time.Time, float64) {
	cb.mu.RLock()
	defer cb.mu.RUnlock()

	if cb.state == StateOpen {
		ts := cb.trippedAt
		return true, cb.tripReason, &ts, cb.tripLatencyMs
	}
	return false, "", nil, 0
}
