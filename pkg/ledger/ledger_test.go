package ledger

import (
	"fmt"
	"testing"

	"github.com/zerotrust-vault/vault/pkg/models"
	"github.com/zerotrust-vault/vault/pkg/storage"
)

func TestCryptographicLedger_AppendAndVerify(t *testing.T) {
	store := storage.NewMemoryWORMStore()
	l, err := NewCryptographicLedger(store)
	if err != nil {
		t.Fatalf("Failed to init ledger: %v", err)
	}

	total := 50
	for i := 1; i <= total; i++ {
		ev := models.MutationEvent{
			EventID:      fmt.Sprintf("EV-%03d", i),
			SequenceID:   uint64(i),
			PartitionKey: fmt.Sprintf("DEED-%02d", i%5),
			OpType:       models.OpInsert,
			EntityID:     fmt.Sprintf("DEED-%02d", i%5),
			EntityType:   models.RecordTypeDeed,
			Jurisdiction: "Travis County, TX",
			Payload:      fmt.Sprintf(`{"grantor":"Owner %d","grantee":"Buyer %d","price":%d}`, i, i, 250000+i*1000),
			Entropy:      3.75,
		}
		b, err := l.Append(ev)
		if err != nil {
			t.Fatalf("Failed to append block %d: %v", i, err)
		}
		if b.Index != uint64(i) {
			t.Fatalf("Expected index %d, got %d", i, b.Index)
		}
	}

	if l.TotalBlocks() != total+1 { // +1 for genesis
		t.Fatalf("Expected %d blocks, got %d", total+1, l.TotalBlocks())
	}

	audit := l.Audit()
	if !audit.Verified {
		t.Fatalf("Expected audit to pass, failed with error: %s", audit.ErrorMessage)
	}
	if audit.TotalBlocks != total+1 {
		t.Fatalf("Expected %d blocks audited, got %d", total+1, audit.TotalBlocks)
	}
}

func TestCryptographicLedger_TamperDetection(t *testing.T) {
	store := storage.NewMemoryWORMStore()
	l, err := NewCryptographicLedger(store)
	if err != nil {
		t.Fatalf("Failed to init ledger: %v", err)
	}

	// Append 10 valid blocks
	for i := 1; i <= 10; i++ {
		_, _ = l.Append(models.MutationEvent{
			EventID:    fmt.Sprintf("EV-%03d", i),
			SequenceID: uint64(i),
			EntityID:   fmt.Sprintf("DEED-2026-%02d", i),
			EntityType: models.RecordTypeDeed,
			Payload:    fmt.Sprintf(`{"deed":"original-val-%d"}`, i),
			Entropy:    3.5,
		})
	}

	// Verify clean state
	initialAudit := l.Audit()
	if !initialAudit.Verified {
		t.Fatalf("Initial audit should be clean")
	}

	// Tamper with block index 4
	tamperedIndex := uint64(4)
	err = l.TamperBlock(tamperedIndex, `{"deed":"TAMPERED_FRAUDULENT_TRANSFER"}`)
	if err != nil {
		t.Fatalf("TamperBlock failed: %v", err)
	}

	// Re-audit: MUST detect tamper at index 4
	tamperAudit := l.Audit()
	if tamperAudit.Verified {
		t.Fatalf("Auditor failed to detect fraudulent modification!")
	}
	if tamperAudit.BrokenAtIndex != int(tamperedIndex) {
		t.Fatalf("Expected broken block at index %d, got %d", tamperedIndex, tamperAudit.BrokenAtIndex)
	}
	if tamperAudit.CorruptedBlock == nil {
		t.Fatalf("Expected corrupted block details to be populated")
	}

	// Restore legitimate payload
	_ = l.RestoreBlock(tamperedIndex, fmt.Sprintf(`{"deed":"original-val-%d"}`, tamperedIndex))
	restoredAudit := l.Audit()
	if !restoredAudit.Verified {
		t.Fatalf("Restored block audit failed: %s", restoredAudit.ErrorMessage)
	}
}
