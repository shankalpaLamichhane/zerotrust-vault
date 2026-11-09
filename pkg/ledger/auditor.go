package ledger

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/zerotrust-vault/vault/pkg/models"
)

// ChainAuditor verifies that every link in the cryptographic chain is uncorrupted.
type ChainAuditor struct {
	ledger   *CryptographicLedger
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	running  bool
	statusMu sync.RWMutex
	lastRes  models.AuditResult
}

func NewChainAuditor(ledger *CryptographicLedger) *ChainAuditor {
	return &ChainAuditor{
		ledger: ledger,
		lastRes: models.AuditResult{
			Verified:    true,
			TotalBlocks: 1,
			AuditedAt:   time.Now(),
		},
	}
}

// VerifyIntegrity traverses the hash chain from index 0 to N and verifies every SHA-256 digest.
func (a *ChainAuditor) VerifyIntegrity() models.AuditResult {
	start := time.Now()

	a.ledger.mu.RLock()
	blocks := make([]*models.Block, len(a.ledger.blocks))
	copy(blocks, a.ledger.blocks)
	a.ledger.mu.RUnlock()

	n := len(blocks)
	res := models.AuditResult{
		Verified:      true,
		TotalBlocks:   n,
		AuditedAt:     time.Now(),
		BrokenAtIndex: -1,
	}

	if n == 0 {
		res.Verified = false
		res.ErrorMessage = "ledger is empty: missing genesis root"
		res.AuditDuration = time.Since(start)
		res.AuditDurationMs = float64(res.AuditDuration.Microseconds()) / 1000.0
		return res
	}

	// 1. Check Genesis Block
	genesis := blocks[0]
	if genesis.PrevHash != GenesisPrevHash {
		res.Verified = false
		res.BrokenAtIndex = 0
		res.CorruptedBlock = genesis
		res.ExpectedHash = GenesisPrevHash
		res.ActualHash = genesis.PrevHash
		res.ErrorMessage = "genesis block prev_hash corrupted"
		res.AuditDuration = time.Since(start)
		res.AuditDurationMs = float64(res.AuditDuration.Microseconds()) / 1000.0
		return res
	}

	computedGenHash := genesis.ComputeHash()
	if genesis.Hash != computedGenHash {
		res.Verified = false
		res.BrokenAtIndex = 0
		res.CorruptedBlock = genesis
		res.ExpectedHash = computedGenHash
		res.ActualHash = genesis.Hash
		res.ErrorMessage = "genesis block payload or hash mismatch"
		res.AuditDuration = time.Since(start)
		res.AuditDurationMs = float64(res.AuditDuration.Microseconds()) / 1000.0
		return res
	}

	// 2. Traverse Chain Links
	for i := 1; i < n; i++ {
		curr := blocks[i]
		prev := blocks[i-1]

		// Verify pointer to previous block
		if curr.PrevHash != prev.Hash {
			res.Verified = false
			res.BrokenAtIndex = i
			res.CorruptedBlock = curr
			res.ExpectedHash = prev.Hash
			res.ActualHash = curr.PrevHash
			res.ErrorMessage = fmt.Sprintf("chain discontinuity at block %d: prev_hash points to invalid parent", i)
			res.AuditDuration = time.Since(start)
			res.AuditDurationMs = float64(res.AuditDuration.Microseconds()) / 1000.0
			a.setLastResult(res)
			return res
		}

		// Recompute block digest from actual content
		computedCurrHash := curr.ComputeHash()
		if curr.Hash != computedCurrHash {
			res.Verified = false
			res.BrokenAtIndex = i
			res.CorruptedBlock = curr
			res.ExpectedHash = computedCurrHash
			res.ActualHash = curr.Hash
			res.ErrorMessage = fmt.Sprintf("cryptographic tamper detected at block %d (Entity: %s): payload altered out-of-band", i, curr.Event.EntityID)
			res.AuditDuration = time.Since(start)
			res.AuditDurationMs = float64(res.AuditDuration.Microseconds()) / 1000.0
			a.setLastResult(res)
			return res
		}
	}

	res.AuditDuration = time.Since(start)
	res.AuditDurationMs = float64(res.AuditDuration.Microseconds()) / 1000.0
	a.setLastResult(res)
	return res
}

func (a *ChainAuditor) setLastResult(res models.AuditResult) {
	a.statusMu.Lock()
	defer a.statusMu.Unlock()
	a.lastRes = res
}

func (a *ChainAuditor) LastResult() models.AuditResult {
	a.statusMu.RLock()
	defer a.statusMu.RUnlock()
	return a.lastRes
}

// StartContinuousAudit initiates periodic background audit verification.
func (a *ChainAuditor) StartContinuousAudit(interval time.Duration, onTamper func(models.AuditResult)) {
	a.statusMu.Lock()
	if a.running {
		a.statusMu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.ctx = ctx
	a.cancel = cancel
	a.running = true
	a.statusMu.Unlock()

	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		for {
			select {
			case <-a.ctx.Done():
				return
			case <-ticker.C:
				res := a.VerifyIntegrity()
				if !res.Verified && onTamper != nil {
					onTamper(res)
				}
			}
		}
	}()
}

func (a *ChainAuditor) Stop() {
	a.statusMu.Lock()
	defer a.statusMu.Unlock()

	if !a.running {
		return
	}
	a.cancel()
	a.running = false
	a.wg.Wait()
}
