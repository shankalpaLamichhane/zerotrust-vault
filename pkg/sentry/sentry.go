package sentry

import (
	"crypto/rand"
	"fmt"
	"sync"
	"time"

	"github.com/zerotrust-vault/vault/pkg/models"
)

type SentryConfig struct {
	EntropyThreshold       float64
	VelocityBurstThreshold int
	VelocityWindow         time.Duration
}

func DefaultSentryConfig() SentryConfig {
	return SentryConfig{
		EntropyThreshold:       7.20, // Malformed or encrypted ciphertext anomalies exceed 7.4
		VelocityBurstThreshold: 100,  // Max 100 ops/sec per session
		VelocityWindow:         1 * time.Second,
	}
}

// ThreatSentry continuously audits incoming transaction telemetry and acts as an anomaly circuit breaker.
type ThreatSentry struct {
	cfg            SentryConfig
	circuitBreaker *CircuitBreaker

	mu             sync.RWMutex
	recentAlerts   []models.SentryAlert
	maxAlerts      int

	// Entropy metrics
	entropyMu      sync.RWMutex
	totalInspected uint64
	entropySum     float64
	maxEntropy     float64

	// Velocity tracking (sessionID -> timestamps)
	velocityMu     sync.Mutex
	sessionOps     map[string][]time.Time

	// Subscribers for live telemetry & alerts
	subscriberMu   sync.RWMutex
	subscribers    []chan models.SentryAlert
}

func NewThreatSentry(cfg SentryConfig) *ThreatSentry {
	if cfg.EntropyThreshold <= 0 {
		cfg = DefaultSentryConfig()
	}

	return &ThreatSentry{
		cfg:            cfg,
		circuitBreaker: NewCircuitBreaker(),
		recentAlerts:   make([]models.SentryAlert, 0, 100),
		maxAlerts:      100,
		sessionOps:     make(map[string][]time.Time),
		subscribers:    make([]chan models.SentryAlert, 0),
	}
}

// Inspect analyzes a mutation event in real time and enforces automated threat containment.
func (s *ThreatSentry) Inspect(event *models.MutationEvent, sessionID string) (float64, error) {
	start := time.Now()

	// 1. Compute Shannon Entropy
	payloadBytes := []byte(event.Payload)
	entropy := ComputeShannonEntropy(payloadBytes)
	event.Entropy = entropy

	s.recordEntropy(entropy)

	// 2. Velocity evaluation
	isBurst := s.checkVelocityAnomaly(sessionID)

	// 3. Payload Entropy & Anomaly Evaluation
	category, isCorrupted := ClassifyEntropy(entropy, s.cfg.EntropyThreshold)

	if isCorrupted || isBurst {
		elapsed := time.Since(start)
		responseMs := float64(elapsed.Microseconds()) / 1000.0

		reason := fmt.Sprintf("High-entropy malformed/corrupted payload detected (H=%.3f >= %.2f)", entropy, s.cfg.EntropyThreshold)
		threatLevel := "CRITICAL_CIPHERTEXT_ANOMALY"
		if isBurst && !isCorrupted {
			reason = fmt.Sprintf("Anomalous write velocity burst from session %s", sessionID)
			threatLevel = "ANOMALOUS_VELOCITY"
		}

		// Instant Automated Containment (< 50ms)
		s.circuitBreaker.Trip(reason, sessionID, responseMs)

		alert := models.SentryAlert{
			AlertID:      fmt.Sprintf("ALERT-%s", generateShortID()),
			Timestamp:    time.Now(),
			ThreatLevel:  threatLevel,
			SessionID:    sessionID,
			EntityID:     event.EntityID,
			Entropy:      entropy,
			Threshold:    s.cfg.EntropyThreshold,
			ActionTaken:  "CIRCUIT_BREAKER_TRIPPED:SESSION_REVOKED",
			ResponseMs:   responseMs,
			SampleDigest: getDigest(payloadBytes, 32),
		}

		s.recordAlert(alert)
		s.notifyAlert(alert)

		return entropy, fmt.Errorf("replication guard intercepted anomaly: %s (action: isolated in %.2fms)", reason, responseMs)
	}

	if category == ThreatSuspicious {
		// Log warning without tripping circuit breaker
		alert := models.SentryAlert{
			AlertID:      fmt.Sprintf("ALERT-%s", generateShortID()),
			Timestamp:    time.Now(),
			ThreatLevel:  "WARNING_ELEVATED_ENTROPY",
			SessionID:    sessionID,
			EntityID:     event.EntityID,
			Entropy:      entropy,
			Threshold:    s.cfg.EntropyThreshold,
			ActionTaken:  "TELEMETRY_LOGGED",
			ResponseMs:   float64(time.Since(start).Microseconds()) / 1000.0,
			SampleDigest: getDigest(payloadBytes, 32),
		}
		s.recordAlert(alert)
		s.notifyAlert(alert)
	}

	return entropy, nil
}

func (s *ThreatSentry) checkVelocityAnomaly(sessionID string) bool {
	if sessionID == "" {
		return false
	}
	s.velocityMu.Lock()
	defer s.velocityMu.Unlock()

	now := time.Now()
	cutoff := now.Add(-s.cfg.VelocityWindow)

	timestamps := s.sessionOps[sessionID]
	var filtered []time.Time
	for _, t := range timestamps {
		if t.After(cutoff) {
			filtered = append(filtered, t)
		}
	}
	filtered = append(filtered, now)
	s.sessionOps[sessionID] = filtered

	return len(filtered) > s.cfg.VelocityBurstThreshold
}

func (s *ThreatSentry) recordEntropy(e float64) {
	s.entropyMu.Lock()
	defer s.entropyMu.Unlock()

	s.totalInspected++
	s.entropySum += e
	if e > s.maxEntropy {
		s.maxEntropy = e
	}
}

func (s *ThreatSentry) recordAlert(alert models.SentryAlert) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.recentAlerts) >= s.maxAlerts {
		s.recentAlerts = s.recentAlerts[1:]
	}
	s.recentAlerts = append(s.recentAlerts, alert)
}

func (s *ThreatSentry) notifyAlert(alert models.SentryAlert) {
	s.subscriberMu.RLock()
	defer s.subscriberMu.RUnlock()

	for _, ch := range s.subscribers {
		select {
		case ch <- alert:
		default:
		}
	}
}

func (s *ThreatSentry) SubscribeAlerts() chan models.SentryAlert {
	s.subscriberMu.Lock()
	defer s.subscriberMu.Unlock()

	ch := make(chan models.SentryAlert, 50)
	s.subscribers = append(s.subscribers, ch)
	return ch
}

func (s *ThreatSentry) CircuitBreaker() *CircuitBreaker {
	return s.circuitBreaker
}

func (s *ThreatSentry) EntropyStats() (mean, max float64) {
	s.entropyMu.RLock()
	defer s.entropyMu.RUnlock()

	if s.totalInspected == 0 {
		return 0, 0
	}
	return s.entropySum / float64(s.totalInspected), s.maxEntropy
}

func (s *ThreatSentry) RecentAlerts() []models.SentryAlert {
	s.mu.RLock()
	defer s.mu.RUnlock()

	res := make([]models.SentryAlert, len(s.recentAlerts))
	copy(res, s.recentAlerts)
	return res
}

func getDigest(data []byte, maxLen int) string {
	if len(data) <= maxLen {
		return string(data)
	}
	return string(data[:maxLen]) + "..."
}

func generateShortID() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%x", b)
}
