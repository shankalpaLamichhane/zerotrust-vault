package storage

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

var (
	ErrObjectLocked    = errors.New("WORM compliance mode active: object cannot be overwritten or mutated")
	ErrObjectNotFound  = errors.New("object not found in immutable store")
	ErrRetentionActive = errors.New("statutory retention period active: object deletion rejected")
)

// WORMRecord represents an immutable payload stored with S3 Object Lock compliance semantics.
type WORMRecord struct {
	Key                string
	Data               []byte
	CreatedAt          time.Time
	RetentionExpiresAt time.Time
	VersionID          string
	ComplianceSealed   bool
}

// ImmutableStorage defines the interface for WORM-compliant storage.
type ImmutableStorage interface {
	Put(key string, data []byte, retention time.Duration) error
	Get(key string) (*WORMRecord, error)
	List() []*WORMRecord
	Len() int
	// InjectTamper simulates out-of-band disk/DB corruption for security audit validation
	InjectTamper(key string, dirtyData []byte) error
}

// MemoryWORMStore implements an in-memory WORM compliance store with retention policies.
type MemoryWORMStore struct {
	mu      sync.RWMutex
	records map[string]*WORMRecord
	order   []string
}

func NewMemoryWORMStore() *MemoryWORMStore {
	return &MemoryWORMStore{
		records: make(map[string]*WORMRecord),
		order:   make([]string, 0),
	}
}

// Put writes an object in WORM compliance mode. Overwrites are strictly prohibited.
func (s *MemoryWORMStore) Put(key string, data []byte, retention time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	existing, found := s.records[key]
	if found {
		if existing.ComplianceSealed && time.Now().Before(existing.RetentionExpiresAt) {
			return fmt.Errorf("%w: key=%s, retention_expires=%v", ErrObjectLocked, key, existing.RetentionExpiresAt)
		}
	}

	copied := make([]byte, len(data))
	copy(copied, data)

	expires := time.Now().Add(retention)
	if retention <= 0 {
		expires = time.Now().Add(365 * 24 * time.Hour) // Default 1 year retention
	}

	record := &WORMRecord{
		Key:                key,
		Data:               copied,
		CreatedAt:          time.Now(),
		RetentionExpiresAt: expires,
		VersionID:          fmt.Sprintf("ver-%d", time.Now().UnixNano()),
		ComplianceSealed:   true,
	}

	s.records[key] = record
	s.order = append(s.order, key)
	return nil
}

// Get retrieves an object from immutable storage.
func (s *MemoryWORMStore) Get(key string) (*WORMRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	record, found := s.records[key]
	if !found {
		return nil, ErrObjectNotFound
	}
	return record, nil
}

// List returns all stored records in insertion order.
func (s *MemoryWORMStore) List() []*WORMRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()

	res := make([]*WORMRecord, 0, len(s.order))
	for _, key := range s.order {
		if rec, ok := s.records[key]; ok {
			res = append(res, rec)
		}
	}
	return res
}

func (s *MemoryWORMStore) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.records)
}

// InjectTamper simulates a rogue adversary directly tampering with stored data out-of-band.
// Used for testing and demonstrating the cryptographic hash-chain audit detection.
func (s *MemoryWORMStore) InjectTamper(key string, dirtyData []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, found := s.records[key]
	if !found {
		return ErrObjectNotFound
	}

	copied := make([]byte, len(dirtyData))
	copy(copied, dirtyData)
	rec.Data = copied
	return nil
}
