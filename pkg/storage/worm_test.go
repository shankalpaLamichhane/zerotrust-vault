package storage

import (
	"testing"
	"time"
)

func TestWORMStore_ImmutabilityCompliance(t *testing.T) {
	store := NewMemoryWORMStore()

	key := "DEED-2026-0001"
	payload := []byte(`{"grantor":"Alice","grantee":"Bob","val":350000}`)

	// First write succeeds
	if err := store.Put(key, payload, 1*time.Hour); err != nil {
		t.Fatalf("Expected initial write to succeed, got %v", err)
	}

	// Attempt overwrite within retention period must fail
	err := store.Put(key, []byte(`{"grantor":"Malicious","grantee":"Attacker"}`), 1*time.Hour)
	if err == nil {
		t.Fatalf("Expected overwrite error on WORM locked object, got nil")
	}

	// Verify original payload remains intact
	rec, err := store.Get(key)
	if err != nil {
		t.Fatalf("Failed to fetch record: %v", err)
	}
	if string(rec.Data) != string(payload) {
		t.Fatalf("Data was modified despite WORM lock!")
	}
}

func TestWORMStore_InjectTamper(t *testing.T) {
	store := NewMemoryWORMStore()
	key := "COURT-DOCKET-42"
	initial := []byte(`{"case":"State v Smith","status":"PENDING"}`)

	if err := store.Put(key, initial, 1*time.Hour); err != nil {
		t.Fatalf("Failed to put: %v", err)
	}

	tampered := []byte(`{"case":"State v Smith","status":"DISMISSED_TAMPERED"}`)
	if err := store.InjectTamper(key, tampered); err != nil {
		t.Fatalf("Failed to inject tamper: %v", err)
	}

	rec, _ := store.Get(key)
	if string(rec.Data) != string(tampered) {
		t.Fatalf("Tamper injection did not modify data as expected")
	}
}
