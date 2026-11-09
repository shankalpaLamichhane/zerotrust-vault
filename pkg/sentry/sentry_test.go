package sentry

import (
	"crypto/rand"
	"testing"
	"time"

	"github.com/zerotrust-vault/vault/pkg/models"
)

func TestShannonEntropy_PlaintextVsEncrypted(t *testing.T) {
	// 1. Benign plaintext municipal deed
	plainDeed := []byte(`{"parcel_id":"DEED-2026-TX-1002","grantor":"Travis County Records Office","grantee":"Shankalpa Real Estate Holdings LLC","conveyance_amount":450000.00,"legal_description":"Lot 14 Block B Rollingwood Section 2 Subdivision Travis County Texas"}`)
	plainEntropy := ComputeShannonEntropy(plainDeed)

	if plainEntropy < 3.0 || plainEntropy > 5.5 {
		t.Fatalf("Expected plaintext municipal record entropy between 3.0 and 5.5, got %.3f", plainEntropy)
	}

	// 2. High-entropy pseudo-random bytes (simulating AES-256 ciphertext from ransomware)
	cipherPayload := make([]byte, 512)
	_, _ = rand.Read(cipherPayload)
	cipherEntropy := ComputeShannonEntropy(cipherPayload)

	if cipherEntropy < 7.4 {
		t.Fatalf("Expected encrypted ransomware ciphertext entropy >= 7.4, got %.3f", cipherEntropy)
	}
}

func TestThreatSentry_AutomatedCircuitBreakerContainment(t *testing.T) {
	cfg := DefaultSentryConfig()
	cfg.EntropyThreshold = 7.20
	sentry := NewThreatSentry(cfg)

	// Step 1: Benign transaction passes without tripping circuit
	benignEvent := &models.MutationEvent{
		EntityID: "DEED-BENIGN-01",
		Payload:  `{"grantor":"John Doe","grantee":"Jane Smith","amount":320000}`,
	}
	ent, err := sentry.Inspect(benignEvent, "session-clerk-01")
	if err != nil {
		t.Fatalf("Benign event should not fail: %v", err)
	}
	if sentry.CircuitBreaker().IsOpen() {
		t.Fatalf("Circuit breaker should not be tripped on benign record")
	}
	if ent >= 7.20 {
		t.Fatalf("Benign entropy too high: %.2f", ent)
	}

	// Step 2: Infiltrate with simulated ransomware ciphertext
	pseudoCipher := make([]byte, 1024)
	_, _ = rand.Read(pseudoCipher)
	maliciousEvent := &models.MutationEvent{
		EntityID: "DEED-COMPROMISED-02",
		Payload:  string(pseudoCipher),
	}

	start := time.Now()
	_, err = sentry.Inspect(maliciousEvent, "attacker-compromised-session")
	containmentDuration := time.Since(start)

	if err == nil {
		t.Fatalf("Sentry should have intercepted high-entropy payload!")
	}

	// Verify circuit breaker tripped
	if !sentry.CircuitBreaker().IsOpen() {
		t.Fatalf("Circuit breaker MUST be open after ransomware payload!")
	}

	// Check containment latency (< 50ms)
	if containmentDuration > 50*time.Millisecond {
		t.Fatalf("Containment latency too high: %v (target < 50ms)", containmentDuration)
	}

	// Check session revoked
	if !sentry.CircuitBreaker().IsSessionRevoked("attacker-compromised-session") {
		t.Fatalf("Offending session should be revoked")
	}

	// Step 3: Reset circuit breaker
	sentry.CircuitBreaker().Reset()
	if sentry.CircuitBreaker().IsOpen() {
		t.Fatalf("Circuit breaker should be closed after reset")
	}
}
