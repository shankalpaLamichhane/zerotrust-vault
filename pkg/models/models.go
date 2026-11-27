package models

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"
)

// RecordType defines the category of municipal / public sector records.
type RecordType string

const (
	RecordTypeDeed           RecordType = "DEED"
	RecordTypeCourtDocket    RecordType = "COURT_DOCKET"
	RecordTypeTaxAssessment  RecordType = "TAX_ASSESSMENT"
	RecordTypeVitalRecord    RecordType = "VITAL_RECORD"
	RecordTypeAdministrative RecordType = "ADMINISTRATIVE"
)

// OperationType defines the CDC mutation operation.
type OperationType string

const (
	OpInsert OperationType = "INSERT"
	OpUpdate OperationType = "UPDATE"
	OpDelete OperationType = "DELETE"
)

// MutationEvent represents a database mutation captured at the WAL level via CDC.
type MutationEvent struct {
	EventID        string        `json:"event_id"`
	SequenceID     uint64        `json:"sequence_id"`
	PartitionKey   string        `json:"partition_key"`
	OpType         OperationType `json:"op_type"`
	EntityID       string        `json:"entity_id"`
	EntityType     RecordType    `json:"entity_type"`
	Jurisdiction   string        `json:"jurisdiction"`
	Payload        string        `json:"payload"`
	Entropy        float64       `json:"entropy"`
	Timestamp      time.Time     `json:"timestamp"`
	ProducerID     string        `json:"producer_id"`
	IdempotencyKey string        `json:"idempotency_key"`
}

// Block represents an immutable node in the SHA-256 cryptographic audit chain.
type Block struct {
	Index              uint64        `json:"index"`
	Timestamp          int64         `json:"timestamp"` // Unix nano
	PrevHash           string        `json:"prev_hash"`
	Hash               string        `json:"hash"`
	Event              MutationEvent `json:"event"`
	Entropy            float64       `json:"entropy"`
	Nonce              uint64        `json:"nonce"`
	WORMStatus         string        `json:"worm_status"` // SEALED_COMPLIANCE_MODE
	RetentionExpiresAt time.Time     `json:"retention_expires_at"`
}

// ComputeHash calculates the canonical SHA-256 cryptographic digest of a block.
// Hash(n) = SHA-256(Index || Timestamp || PrevHash || EventID || EntityID || Payload || Nonce)
func (b *Block) ComputeHash() string {
	raw := fmt.Sprintf("%d:%d:%s:%s:%s:%s:%d",
		b.Index,
		b.Timestamp,
		b.PrevHash,
		b.Event.EventID,
		b.Event.EntityID,
		b.Event.Payload,
		b.Nonce,
	)
	h := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(h[:])
}

// AuditResult encapsulates the verification report of a hash chain audit.
type AuditResult struct {
	Verified        bool          `json:"verified"`
	TotalBlocks     int           `json:"total_blocks"`
	AuditedAt       time.Time     `json:"audited_at"`
	BrokenAtIndex   int           `json:"broken_at_index"`
	CorruptedBlock  *Block        `json:"corrupted_block,omitempty"`
	ExpectedHash    string        `json:"expected_hash,omitempty"`
	ActualHash      string        `json:"actual_hash,omitempty"`
	ErrorMessage    string        `json:"error_message,omitempty"`
	AuditDuration   time.Duration `json:"audit_duration"`
	AuditDurationMs float64       `json:"audit_duration_ms"`
	TamperedEntity  string        `json:"tampered_entity,omitempty"`
}

// SentryAlert records a threat anomaly intercepted by the replication guard.
type SentryAlert struct {
	AlertID      string    `json:"alert_id"`
	Timestamp    time.Time `json:"timestamp"`
	ThreatLevel  string    `json:"threat_level"` // WARNING, CRITICAL_CORRUPTION, ANOMALOUS_VELOCITY
	SessionID    string    `json:"session_id"`
	EntityID     string    `json:"entity_id"`
	Entropy      float64   `json:"entropy"`
	Threshold    float64   `json:"threshold"`
	ActionTaken  string    `json:"action_taken"` // CIRCUIT_BREAKER_TRIPPED, PRIVILEGES_REVOKED
	ResponseMs   float64   `json:"response_ms"`
	SampleDigest string    `json:"sample_digest"`
}

// Telemetry provides real-time system metrics for MCP agents and monitoring dashboards.
type Telemetry struct {
	ThroughputWritesPerSec float64       `json:"throughput_writes_per_sec"`
	TotalIngestedEvents    uint64        `json:"total_ingested_events"`
	TotalLedgerBlocks      uint64        `json:"total_ledger_blocks"`
	P50LatencyMs           float64       `json:"p50_latency_ms"`
	P95LatencyMs           float64       `json:"p95_latency_ms"`
	P99LatencyMs           float64       `json:"p99_latency_ms"`
	MeanEntropy            float64       `json:"mean_entropy"`
	MaxEntropy             float64       `json:"max_entropy"`
	CircuitBreakerTripped  bool          `json:"circuit_breaker_tripped"`
	CircuitBreakerReason   string        `json:"circuit_breaker_reason"`
	CircuitBreakerTime     *time.Time    `json:"circuit_breaker_time,omitempty"`
	ActiveSessionsRevoked  int           `json:"active_sessions_revoked"`
	AuditStatus            string        `json:"audit_status"` // CLEAN, TAMPER_DETECTED
	LastTamperTimestamp    *time.Time    `json:"last_tamper_timestamp,omitempty"`
	LastReplayTimestamp    *time.Time    `json:"last_replay_timestamp,omitempty"`
	RecentAlerts           []SentryAlert `json:"recent_alerts"`
}

// ReplayRecoveryReport provides metrics on state reconstruction.
type ReplayRecoveryReport struct {
	ReplayedRecords   int           `json:"replayed_records"`
	ReplayDuration    time.Duration `json:"replay_duration"`
	ReplayDurationMs  float64       `json:"replay_duration_ms"`
	TargetTimestamp   time.Time     `json:"target_timestamp"`
	RestoredChecksum  string        `json:"restored_checksum"`
	RPOAchievedSec    float64       `json:"rpo_achieved_sec"` // 0.0s
	RTOEstimatedMin   float64       `json:"rto_estimated_min"`
	VerificationMatch bool          `json:"verification_match"`
}
