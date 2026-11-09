package test

import (
	"crypto/rand"
	"fmt"
	"testing"
	"time"

	"github.com/zerotrust-vault/vault/pkg/ingest"
	"github.com/zerotrust-vault/vault/pkg/ledger"
	"github.com/zerotrust-vault/vault/pkg/models"
	"github.com/zerotrust-vault/vault/pkg/recovery"
	"github.com/zerotrust-vault/vault/pkg/sentry"
	"github.com/zerotrust-vault/vault/pkg/storage"
)

func BenchmarkCDCIngestion(b *testing.B) {
	cfg := ingest.DefaultConfig()
	cfg.BufferCapacity = b.N + 1000
	engine := ingest.NewCDCIngestionEngine(cfg, nil, nil)
	defer engine.Close()

	ev := &models.MutationEvent{
		EntityID:   "DEED-BENCH-01",
		EntityType: models.RecordTypeDeed,
		Payload:    `{"grantor":"Austin Municipal Co","grantee":"Travis County Public Trust","amount":850000.00}`,
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ev.IdempotencyKey = fmt.Sprintf("bench-key-%d", i)
		_ = engine.Ingest(ev)
	}
}

func BenchmarkShannonEntropyCalculation(b *testing.B) {
	samplePayload := []byte(`{"parcel_id":"DEED-2026-TX-0891","grantor":"Austin Municipal Holdings","grantee":"Travis County Public Trust","amount":850000.00,"legal_desc":"Rollingwood Section 2 Subdivision"}`)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = sentry.ComputeShannonEntropy(samplePayload)
	}
}

func BenchmarkCryptographicHashChaining(b *testing.B) {
	store := storage.NewMemoryWORMStore()
	l, _ := ledger.NewCryptographicLedger(store)

	ev := models.MutationEvent{
		EventID:    "EV-BENCH-01",
		EntityID:   "DEED-2026-TX-BENCH",
		EntityType: models.RecordTypeDeed,
		Payload:    `{"grantor":"Austin Municipal Co","grantee":"Travis County Public Trust","amount":850000.00}`,
		Entropy:    3.78,
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ev.SequenceID = uint64(i + 1)
		_, _ = l.Append(ev)
	}
}

func BenchmarkAuditVerification_1000Blocks(b *testing.B) {
	store := storage.NewMemoryWORMStore()
	l, _ := ledger.NewCryptographicLedger(store)

	// Pre-populate 1000 blocks
	for i := 1; i <= 1000; i++ {
		ev := models.MutationEvent{
			EventID:    fmt.Sprintf("EV-%04d", i),
			SequenceID: uint64(i),
			EntityID:   fmt.Sprintf("DEED-2026-%04d", i),
			EntityType: models.RecordTypeDeed,
			Payload:    fmt.Sprintf(`{"parcel":"PRCL-%d","val":350000}`, i),
			Entropy:    3.65,
		}
		_, _ = l.Append(ev)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res := l.Audit()
		if !res.Verified {
			b.Fatalf("Audit failed during benchmark")
		}
	}
}

func BenchmarkDisasterRecoveryReplay_1000Blocks(b *testing.B) {
	store := storage.NewMemoryWORMStore()
	l, _ := ledger.NewCryptographicLedger(store)

	for i := 1; i <= 1000; i++ {
		ev := models.MutationEvent{
			EventID:    fmt.Sprintf("EV-%04d", i),
			SequenceID: uint64(i),
			EntityID:   fmt.Sprintf("DOCKET-2026-%04d", i),
			EntityType: models.RecordTypeCourtDocket,
			Payload:    fmt.Sprintf(`{"case_id":"26-CR-%d","hearing":"set"}`, i),
			Entropy:    3.55,
		}
		_, _ = l.Append(ev)
	}

	recEngine := recovery.NewReplayRecoveryEngine(l)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _, err := recEngine.ReplayToPointInTime(time.Time{}, 0)
		if err != nil {
			b.Fatalf("Replay failed during benchmark: %v", err)
		}
	}
}

func BenchmarkThreatSentryRansomwareInspection(b *testing.B) {
	s := sentry.NewThreatSentry(sentry.DefaultSentryConfig())

	cipherPayload := make([]byte, 1024)
	_, _ = rand.Read(cipherPayload)

	ev := &models.MutationEvent{
		EntityID: "DEED-ATTACK-01",
		Payload:  string(cipherPayload),
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		// Reset circuit breaker so it can be evaluated repeatedly in benchmark
		s.CircuitBreaker().Reset()
		_, _ = s.Inspect(ev, fmt.Sprintf("session-%d", i))
	}
}
