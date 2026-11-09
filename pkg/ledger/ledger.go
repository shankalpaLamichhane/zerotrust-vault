package ledger

import (
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/zerotrust-vault/vault/pkg/models"
	"github.com/zerotrust-vault/vault/pkg/storage"
)

var (
	ErrEmptyLedger     = errors.New("ledger contains no blocks")
	ErrBlockNotFound   = errors.New("block index out of bounds")
	ErrTamperDetected  = errors.New("cryptographic hash verification failed: block tampering detected")
	ErrInvalidPrevHash = errors.New("broken hash link: prev_hash does not match previous block hash")
)

const (
	GenesisPrevHash = "0000000000000000000000000000000000000000000000000000000000000000"
	GenesisPayload  = "ZEROTRUST_VAULT_GENESIS_ROOT_ESTABLISHED"
)

// CryptographicLedger coordinates the append-only SHA-256 hash chain and immutable storage.
type CryptographicLedger struct {
	mu           sync.RWMutex
	store        storage.ImmutableStorage
	blocks       []*models.Block
	genesisBlock *models.Block

	// Background auditor
	auditor *ChainAuditor

	// Notification listeners for new blocks or tamper alerts
	subscribersMu sync.RWMutex
	subscribers   []chan *models.Block
}

func NewCryptographicLedger(store storage.ImmutableStorage) (*CryptographicLedger, error) {
	if store == nil {
		store = storage.NewMemoryWORMStore()
	}

	l := &CryptographicLedger{
		store:       store,
		blocks:      make([]*models.Block, 0),
		subscribers: make([]chan *models.Block, 0),
	}

	// Initialize Genesis Block
	genesis := &models.Block{
		Index:     0,
		Timestamp: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).UnixNano(),
		PrevHash:  GenesisPrevHash,
		Event: models.MutationEvent{
			EventID:      "GENESIS-ROOT",
			SequenceID:   0,
			PartitionKey: "ROOT",
			OpType:       models.OpInsert,
			EntityID:     "VAULT-GENESIS",
			EntityType:   models.RecordTypeAdministrative,
			Jurisdiction: "FEDERAL_STANDARD",
			Payload:      GenesisPayload,
			Timestamp:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
			ProducerID:   "CORE-GENESIS-AUTHORITY",
		},
		Entropy:            3.91,
		Nonce:              42069,
		WORMStatus:         "SEALED_COMPLIANCE_MODE",
		RetentionExpiresAt: time.Now().Add(100 * 365 * 24 * time.Hour),
	}
	genesis.Hash = genesis.ComputeHash()

	l.genesisBlock = genesis
	l.blocks = append(l.blocks, genesis)

	// Persist Genesis to WORM store
	genData, err := json.Marshal(genesis)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal genesis block: %w", err)
	}
	if err := store.Put("block:0", genData, 100*365*24*time.Hour); err != nil {
		return nil, fmt.Errorf("failed to store genesis block: %w", err)
	}

	l.auditor = NewChainAuditor(l)
	return l, nil
}

// Append creates a new cryptographic block linked to the latest block hash and commits to WORM store.
func (l *CryptographicLedger) Append(event models.MutationEvent) (*models.Block, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	lastBlock := l.blocks[len(l.blocks)-1]
	newIndex := uint64(len(l.blocks))

	block := &models.Block{
		Index:              newIndex,
		Timestamp:          time.Now().UnixNano(),
		PrevHash:           lastBlock.Hash,
		Event:              event,
		Entropy:            event.Entropy,
		Nonce:              uint64(time.Now().UnixNano() % 1000000),
		WORMStatus:         "SEALED_COMPLIANCE_MODE",
		RetentionExpiresAt: time.Now().Add(10 * 365 * 24 * time.Hour), // 10 years statutory retention
	}
	block.Hash = block.ComputeHash()

	// Persist to WORM Storage
	blockBytes, err := json.Marshal(block)
	if err != nil {
		return nil, fmt.Errorf("failed to serialize block: %w", err)
	}

	key := fmt.Sprintf("block:%d", block.Index)
	if err := l.store.Put(key, blockBytes, 10*365*24*time.Hour); err != nil {
		return nil, fmt.Errorf("WORM commit failed: %w", err)
	}

	l.blocks = append(l.blocks, block)

	// Notify subscribers (UI, SSE, MCP streams)
	l.notifySubscribers(block)

	return block, nil
}

// GetBlock returns a block by index.
func (l *CryptographicLedger) GetBlock(index uint64) (*models.Block, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()

	if index >= uint64(len(l.blocks)) {
		return nil, ErrBlockNotFound
	}
	return l.blocks[index], nil
}

// GetAllBlocks returns a slice copy of all blocks in memory.
func (l *CryptographicLedger) GetAllBlocks() []*models.Block {
	l.mu.RLock()
	defer l.mu.RUnlock()

	res := make([]*models.Block, len(l.blocks))
	copy(res, l.blocks)
	return res
}

// LatestBlock returns the most recent block in the chain.
func (l *CryptographicLedger) LatestBlock() *models.Block {
	l.mu.RLock()
	defer l.mu.RUnlock()

	return l.blocks[len(l.blocks)-1]
}

// TotalBlocks returns total number of blocks.
func (l *CryptographicLedger) TotalBlocks() int {
	l.mu.RLock()
	defer l.mu.RUnlock()

	return len(l.blocks)
}

// Audit runs an audit on the current chain.
func (l *CryptographicLedger) Audit() models.AuditResult {
	return l.auditor.VerifyIntegrity()
}

// StartBackgroundAuditor kicks off continuous hash-chain reconciliation.
func (l *CryptographicLedger) StartBackgroundAuditor(interval time.Duration, onTamper func(models.AuditResult)) {
	l.auditor.StartContinuousAudit(interval, onTamper)
}

// StopBackgroundAuditor stops continuous audit.
func (l *CryptographicLedger) StopBackgroundAuditor() {
	l.auditor.Stop()
}

// TamperBlock simulates a malicious database alteration out-of-band for security testing.
// It directly mutates the payload of a past block in memory and store without updating hashes.
func (l *CryptographicLedger) TamperBlock(index uint64, tamperedPayload string) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if index == 0 {
		return errors.New("cannot tamper genesis root")
	}
	if index >= uint64(len(l.blocks)) {
		return ErrBlockNotFound
	}

	target := l.blocks[index]
	target.Event.Payload = tamperedPayload

	// Also modify the underlying store to simulate raw database alteration
	dirtyBytes, err := json.Marshal(target)
	if err == nil {
		key := fmt.Sprintf("block:%d", target.Index)
		_ = l.store.InjectTamper(key, dirtyBytes)
	}

	return nil
}

// RestoreBlock restores a tampered block back to its legitimate state using pre-computed hash match.
func (l *CryptographicLedger) RestoreBlock(index uint64, originalPayload string) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if index >= uint64(len(l.blocks)) {
		return ErrBlockNotFound
	}

	target := l.blocks[index]
	target.Event.Payload = originalPayload

	cleanBytes, _ := json.Marshal(target)
	key := fmt.Sprintf("block:%d", target.Index)
	_ = l.store.InjectTamper(key, cleanBytes)
	return nil
}

// Subscribe returns a channel that receives newly appended blocks.
func (l *CryptographicLedger) Subscribe() chan *models.Block {
	l.subscribersMu.Lock()
	defer l.subscribersMu.Unlock()

	ch := make(chan *models.Block, 200)
	l.subscribers = append(l.subscribers, ch)
	return ch
}

func (l *CryptographicLedger) notifySubscribers(block *models.Block) {
	l.subscribersMu.RLock()
	defer l.subscribersMu.RUnlock()

	for _, ch := range l.subscribers {
		select {
		case ch <- block:
		default:
		}
	}
}
