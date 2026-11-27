package test

import (
	"crypto/rand"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zerotrust-vault/vault/pkg/ingest"
	"github.com/zerotrust-vault/vault/pkg/ledger"
	"github.com/zerotrust-vault/vault/pkg/models"
	"github.com/zerotrust-vault/vault/pkg/recovery"
	"github.com/zerotrust-vault/vault/pkg/sentry"
	"github.com/zerotrust-vault/vault/pkg/storage"
)

func TestEndToEndPipeline_FullLifecycle(t *testing.T) {
	// 1. Setup Architecture Stack
	wormStore := storage.NewMemoryWORMStore()
	cryptoLedger, err := ledger.NewCryptographicLedger(wormStore)
	if err != nil {
		t.Fatalf("Failed to initialize ledger: %v", err)
	}

	threatSentry := sentry.NewThreatSentry(sentry.DefaultSentryConfig())

	var appendedCount int64
	consumer := func(ev *models.MutationEvent) error {
		_, appendErr := cryptoLedger.Append(*ev)
		if appendErr == nil {
			atomic.AddInt64(&appendedCount, 1)
		}
		return appendErr
	}

	cdcEngine := ingest.NewCDCIngestionEngine(ingest.DefaultConfig(), consumer, func() bool {
		return threatSentry.CircuitBreaker().IsOpen()
	})
	defer cdcEngine.Close()

	recEngine := recovery.NewReplayRecoveryEngine(cryptoLedger)

	// 2. Ingest 25 Benign Municipal Deeds
	for i := 1; i <= 25; i++ {
		ev := &models.MutationEvent{
			EntityID:     fmt.Sprintf("DEED-2026-TX-%04d", i),
			EntityType:   models.RecordTypeDeed,
			Jurisdiction: "Travis County, TX",
			OpType:       models.OpInsert,
			Payload:      fmt.Sprintf(`{"grantor":"Austin Municipal Co %d","grantee":"Owner %d","amount":%d}`, i, i, 400000+i*2000),
		}

		ent, inspectErr := threatSentry.Inspect(ev, "session-clerk-01")
		if inspectErr != nil {
			t.Fatalf("Unexpected inspection rejection on benign record: %v", inspectErr)
		}
		if ent >= 7.2 {
			t.Fatalf("Benign entropy too high: %.2f", ent)
		}

		if ingestErr := cdcEngine.Ingest(ev); ingestErr != nil {
			t.Fatalf("Ingestion failed: %v", ingestErr)
		}
	}

	// Wait for async consumer
	time.Sleep(150 * time.Millisecond)

	if atomic.LoadInt64(&appendedCount) != 25 {
		t.Fatalf("Expected 25 appended blocks, got %d", appendedCount)
	}

	// 3. Verify Ledger Audit
	audit1 := cryptoLedger.Audit()
	if !audit1.Verified {
		t.Fatalf("Expected audit to pass, failed: %s", audit1.ErrorMessage)
	}
	if audit1.TotalBlocks != 26 { // 25 + 1 Genesis
		t.Fatalf("Expected 26 blocks (including genesis), got %d", audit1.TotalBlocks)
	}

	// 4. Simulate Silent Corruption Infiltration & Verify Automated Containment (< 50ms)
	highEntropyCipher := make([]byte, 1024)
	_, _ = rand.Read(highEntropyCipher)

	maliciousEv := &models.MutationEvent{
		EntityID:     "DEED-CORRUPTED-VICTIM",
		EntityType:   models.RecordTypeDeed,
		Jurisdiction: "Travis County, TX",
		OpType:       models.OpUpdate,
		Payload:      string(highEntropyCipher),
	}

	startContainment := time.Now()
	_, sentryErr := threatSentry.Inspect(maliciousEv, "rogue-compromised-agent")
	containmentTime := time.Since(startContainment)

	if sentryErr == nil {
		t.Fatalf("Sentry failed to intercept high-entropy corrupted payload!")
	}
	if !threatSentry.CircuitBreaker().IsOpen() {
		t.Fatalf("Circuit breaker MUST be tripped after attack")
	}
	if containmentTime > 50*time.Millisecond {
		t.Fatalf("Containment took too long: %v (target < 50ms)", containmentTime)
	}

	// Subsequent write should be blocked by circuit breaker
	blockedEv := &models.MutationEvent{
		EntityID: "DEED-AFTER-TRIP",
		Payload:  `{"test":"blocked"}`,
	}
	if err := cdcEngine.Ingest(blockedEv); err != ingest.ErrCircuitBreakerOpen {
		t.Fatalf("Expected ErrCircuitBreakerOpen, got %v", err)
	}

	// 5. Test Malicious Historical Tampering Detection
	threatSentry.CircuitBreaker().Reset()
	tamperErr := cryptoLedger.TamperBlock(10, `{"grantor":"ILLEGAL_ADVERSARY_TRANSFER"}`)
	if tamperErr != nil {
		t.Fatalf("TamperBlock failed: %v", tamperErr)
	}

	tamperAudit := cryptoLedger.Audit()
	if tamperAudit.Verified {
		t.Fatalf("Tamper audit MUST fail after block #10 was mutated!")
	}
	if tamperAudit.BrokenAtIndex != 10 {
		t.Fatalf("Expected broken block #10, got #%d", tamperAudit.BrokenAtIndex)
	}

	// 6. Test Instant Disaster Recovery State Replay (RPO = 0)
	cleanState, report, recErr := recEngine.ReplayToPointInTime(time.Time{}, 0)
	if recErr != nil {
		t.Fatalf("Replay recovery failed: %v", recErr)
	}

	if report.RPOAchievedSec != 0.0 {
		t.Fatalf("Expected RPO = 0.0s, got %.2f", report.RPOAchievedSec)
	}
	if cleanState.Count() != 25 {
		t.Fatalf("Expected 25 restored entities, got %d", cleanState.Count())
	}
}
