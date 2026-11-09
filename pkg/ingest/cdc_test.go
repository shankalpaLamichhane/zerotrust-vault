package ingest

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zerotrust-vault/vault/pkg/models"
)

func TestCDCIngestion_FIFOOrderingPerPartition(t *testing.T) {
	var consumedCount int64
	consumedEvents := make(map[string][]uint64)
	var mu sync.Mutex

	cfg := DefaultConfig()
	cfg.NumPartitions = 4
	cfg.BufferCapacity = 5000

	engine := NewCDCIngestionEngine(cfg, func(ev *models.MutationEvent) error {
		mu.Lock()
		consumedEvents[ev.EntityID] = append(consumedEvents[ev.EntityID], ev.SequenceID)
		mu.Unlock()
		atomic.AddInt64(&consumedCount, 1)
		return nil
	}, func() bool { return false })
	defer engine.Close()

	totalEvents := 100
	for i := 0; i < totalEvents; i++ {
		entityID := fmt.Sprintf("DEED-2026-%02d", i%5)
		ev := &models.MutationEvent{
			EntityID:   entityID,
			EntityType: models.RecordTypeDeed,
			OpType:     models.OpInsert,
			Payload:    fmt.Sprintf(`{"parcel":"%s","val":%d}`, entityID, i),
		}
		if err := engine.Ingest(ev); err != nil {
			t.Fatalf("Ingest failed: %v", err)
		}
	}

	// Wait for processing
	time.Sleep(200 * time.Millisecond)

	mu.Lock()
	defer mu.Unlock()

	// Verify sequence monotonicity per entity
	for entityID, seqs := range consumedEvents {
		for i := 1; i < len(seqs); i++ {
			if seqs[i] <= seqs[i-1] {
				t.Fatalf("FIFO violated for entity %s: %d followed by %d", entityID, seqs[i-1], seqs[i])
			}
		}
	}

	if atomic.LoadInt64(&consumedCount) != int64(totalEvents) {
		t.Fatalf("Expected %d events, got %d", totalEvents, consumedCount)
	}
}

func TestCDCIngestion_IdempotencyDeduplication(t *testing.T) {
	var consumedCount int64
	cfg := DefaultConfig()

	engine := NewCDCIngestionEngine(cfg, func(ev *models.MutationEvent) error {
		atomic.AddInt64(&consumedCount, 1)
		return nil
	}, func() bool { return false })
	defer engine.Close()

	ev1 := &models.MutationEvent{
		EntityID:       "CASE-2026-99",
		EntityType:     models.RecordTypeCourtDocket,
		OpType:         models.OpInsert,
		Payload:        `{"action":"hearing"}`,
		IdempotencyKey: "unique-key-100",
	}

	if err := engine.Ingest(ev1); err != nil {
		t.Fatalf("First ingest failed: %v", err)
	}

	// Resend duplicate with same idempotency key
	evDuplicate := &models.MutationEvent{
		EntityID:       "CASE-2026-99",
		EntityType:     models.RecordTypeCourtDocket,
		OpType:         models.OpInsert,
		Payload:        `{"action":"hearing"}`,
		IdempotencyKey: "unique-key-100",
	}

	err := engine.Ingest(evDuplicate)
	if err != ErrDuplicateMutation {
		t.Fatalf("Expected ErrDuplicateMutation, got %v", err)
	}
}

func TestCDCIngestion_CircuitBreakerSuspension(t *testing.T) {
	circuitOpen := true
	cfg := DefaultConfig()

	engine := NewCDCIngestionEngine(cfg, func(ev *models.MutationEvent) error {
		return nil
	}, func() bool { return circuitOpen })
	defer engine.Close()

	ev := &models.MutationEvent{
		EntityID:   "TAX-2026-11",
		EntityType: models.RecordTypeTaxAssessment,
		Payload:    `{"assessment":500000}`,
	}

	err := engine.Ingest(ev)
	if err != ErrCircuitBreakerOpen {
		t.Fatalf("Expected ErrCircuitBreakerOpen, got %v", err)
	}
}
