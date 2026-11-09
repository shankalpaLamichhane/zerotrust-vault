package recovery

import (
	"fmt"
	"testing"
	"time"

	"github.com/zerotrust-vault/vault/pkg/ledger"
	"github.com/zerotrust-vault/vault/pkg/models"
	"github.com/zerotrust-vault/vault/pkg/storage"
)

func TestReplayRecovery_ReconstructCleanState(t *testing.T) {
	store := storage.NewMemoryWORMStore()
	l, err := ledger.NewCryptographicLedger(store)
	if err != nil {
		t.Fatalf("Failed to init ledger: %v", err)
	}

	totalRecords := 100
	for i := 1; i <= totalRecords; i++ {
		ev := models.MutationEvent{
			EventID:    fmt.Sprintf("EV-%04d", i),
			SequenceID: uint64(i),
			EntityID:   fmt.Sprintf("DEED-2026-%03d", i),
			EntityType: models.RecordTypeDeed,
			OpType:     models.OpInsert,
			Payload:    fmt.Sprintf(`{"parcel":"P-%d","owner":"Citizen %d"}`, i, i),
			Entropy:    3.6,
		}
		_, err := l.Append(ev)
		if err != nil {
			t.Fatalf("Append failed: %v", err)
		}
	}

	engine := NewReplayRecoveryEngine(l)

	// Replay all records
	state, report, err := engine.ReplayToPointInTime(time.Time{}, 0)
	if err != nil {
		t.Fatalf("Replay failed: %v", err)
	}

	if report.ReplayedRecords != totalRecords {
		t.Fatalf("Expected %d replayed records, got %d", totalRecords, report.ReplayedRecords)
	}
	if state.Count() != totalRecords {
		t.Fatalf("Expected state store count %d, got %d", totalRecords, state.Count())
	}
	if report.RPOAchievedSec != 0.0 {
		t.Fatalf("Expected RPO = 0.0s, got %.2f", report.RPOAchievedSec)
	}
	if report.RestoredChecksum == "" {
		t.Fatalf("Expected non-empty checksum")
	}

	// Verify specific entity
	record, found := state.Get("DEED-2026-050")
	if !found {
		t.Fatalf("Entity DEED-2026-050 missing from restored state")
	}
	if record.EntityID != "DEED-2026-050" {
		t.Fatalf("Mismatch in restored entity: %+v", record)
	}
}

func TestReplayRecovery_PointInTimeCutoff(t *testing.T) {
	store := storage.NewMemoryWORMStore()
	l, _ := ledger.NewCryptographicLedger(store)

	for i := 1; i <= 20; i++ {
		_, _ = l.Append(models.MutationEvent{
			EventID:    fmt.Sprintf("EV-%04d", i),
			SequenceID: uint64(i),
			EntityID:   fmt.Sprintf("DOCKET-%03d", i),
			EntityType: models.RecordTypeCourtDocket,
			OpType:     models.OpInsert,
			Payload:    fmt.Sprintf(`{"case":"26-CR-%d"}`, i),
			Entropy:    3.5,
		})
	}

	engine := NewReplayRecoveryEngine(l)

	// Replay only up to block index 10
	state, report, err := engine.ReplayToPointInTime(time.Time{}, 10)
	if err != nil {
		t.Fatalf("Replay failed: %v", err)
	}

	if report.ReplayedRecords != 10 {
		t.Fatalf("Expected 10 replayed records, got %d", report.ReplayedRecords)
	}
	if state.Count() != 10 {
		t.Fatalf("Expected state count 10, got %d", state.Count())
	}

	// Verify block 11 was NOT restored
	_, found := state.Get("DOCKET-011")
	if found {
		t.Fatalf("DOCKET-011 should not be present in restored state with cutoff 10")
	}
}
