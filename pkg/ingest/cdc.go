package ingest

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"hash/fnv"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zerotrust-vault/vault/pkg/models"
)

var (
	ErrBufferFull          = errors.New("ingestion buffer capacity reached: backpressure triggered")
	ErrDuplicateMutation   = errors.New("duplicate mutation detected: idempotency check failed")
	ErrCircuitBreakerOpen  = errors.New("circuit breaker is tripped: writes temporarily suspended for threat containment")
	ErrInvalidPartitionKey = errors.New("invalid partition key: cannot route mutation")
)

// Partitioner maps entity keys deterministically to partition IDs.
type Partitioner struct {
	numPartitions int
}

func NewPartitioner(numPartitions int) *Partitioner {
	if numPartitions <= 0 {
		numPartitions = 8
	}
	return &Partitioner{numPartitions: numPartitions}
}

func (p *Partitioner) PartitionFor(key string) int {
	h := fnv.New32a()
	h.Write([]byte(key))
	return int(h.Sum32() % uint32(p.numPartitions))
}

// IngestionPipelineConfig tunes queue depth and idempotency retention.
type Config struct {
	NumPartitions       int
	BufferCapacity      int
	BatchSize           int
	FlushInterval       time.Duration
	IdempotencyCacheTTL time.Duration
}

func DefaultConfig() Config {
	return Config{
		NumPartitions:       8,
		BufferCapacity:      10000,
		BatchSize:           100,
		FlushInterval:       50 * time.Millisecond,
		IdempotencyCacheTTL: 10 * time.Minute,
	}
}

// CDCIngestionEngine coordinates zero-loss ingestion from WAL streams.
type CDCIngestionEngine struct {
	cfg         Config
	partitioner *Partitioner

	// Monotonic sequence counter
	sequenceCounter uint64

	// Idempotency tracking (ProducerID + SequenceID / IdempotencyKey)
	idempotencyMu    sync.RWMutex
	seenKeys         map[string]time.Time
	seenSequences    map[string]uint64

	// Ingestion channels per partition
	partitionQueues  []chan *models.MutationEvent
	globalBuffer     chan *models.MutationEvent

	// Downstream consumer callback
	consumerCallback func(event *models.MutationEvent) error

	// Metrics
	totalIngested    uint64
	latencyMu        sync.Mutex
	recentLatencies  []time.Duration
	maxLatencyWindow int

	// Circuit breaker status function
	isCircuitOpen    func() bool

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func NewCDCIngestionEngine(cfg Config, consumer func(event *models.MutationEvent) error, isCircuitOpen func() bool) *CDCIngestionEngine {
	if cfg.BufferCapacity <= 0 {
		cfg = DefaultConfig()
	}
	ctx, cancel := context.WithCancel(context.Background())

	queues := make([]chan *models.MutationEvent, cfg.NumPartitions)
	for i := 0; i < cfg.NumPartitions; i++ {
		queues[i] = make(chan *models.MutationEvent, cfg.BufferCapacity/cfg.NumPartitions+100)
	}

	engine := &CDCIngestionEngine{
		cfg:              cfg,
		partitioner:      NewPartitioner(cfg.NumPartitions),
		seenKeys:         make(map[string]time.Time),
		seenSequences:    make(map[string]uint64),
		partitionQueues:  queues,
		globalBuffer:     make(chan *models.MutationEvent, cfg.BufferCapacity),
		consumerCallback: consumer,
		recentLatencies:  make([]time.Duration, 0, 1000),
		maxLatencyWindow: 1000,
		isCircuitOpen:    isCircuitOpen,
		ctx:              ctx,
		cancel:           cancel,
	}

	engine.startWorkers()
	return engine
}

func (e *CDCIngestionEngine) startWorkers() {
	// Worker per partition guarantees strict FIFO order per partition key
	for i := 0; i < e.cfg.NumPartitions; i++ {
		partID := i
		e.wg.Add(1)
		go func(pID int) {
			defer e.wg.Done()
			for {
				select {
				case <-e.ctx.Done():
					return
				case event, ok := <-e.partitionQueues[pID]:
					if !ok {
						return
					}
					e.processEvent(event)
				}
			}
		}(partID)
	}

	// Housekeeping routine for idempotency cache expiry
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		ticker := time.NewTicker(1 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-e.ctx.Done():
				return
			case <-ticker.C:
				e.cleanupIdempotencyCache()
			}
		}
	}()
}

// Ingest intercepts and queues a database mutation.
func (e *CDCIngestionEngine) Ingest(event *models.MutationEvent) error {
	start := time.Now()

	if e.isCircuitOpen != nil && e.isCircuitOpen() {
		return ErrCircuitBreakerOpen
	}

	if event.EntityID == "" {
		return ErrInvalidPartitionKey
	}

	// Generate EventID if empty
	if event.EventID == "" {
		event.EventID = generateUUID()
	}

	// Set partition key
	if event.PartitionKey == "" {
		event.PartitionKey = event.EntityID
	}

	// Check Idempotency
	if err := e.verifyIdempotency(event); err != nil {
		return err
	}

	// Assign monotonic sequence ID
	event.SequenceID = atomic.AddUint64(&e.sequenceCounter, 1)
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now()
	}

	// Route to partition queue
	partition := e.partitioner.PartitionFor(event.PartitionKey)
	queue := e.partitionQueues[partition]

	select {
	case queue <- event:
		atomic.AddUint64(&e.totalIngested, 1)
		e.recordLatency(time.Since(start))
		return nil
	default:
		return ErrBufferFull
	}
}

func (e *CDCIngestionEngine) processEvent(event *models.MutationEvent) {
	if e.consumerCallback != nil {
		_ = e.consumerCallback(event)
	}
}

func (e *CDCIngestionEngine) verifyIdempotency(event *models.MutationEvent) error {
	e.idempotencyMu.Lock()
	defer e.idempotencyMu.Unlock()

	// If client provided idempotency key, ensure not seen
	if event.IdempotencyKey != "" {
		if _, exists := e.seenKeys[event.IdempotencyKey]; exists {
			return ErrDuplicateMutation
		}
		e.seenKeys[event.IdempotencyKey] = time.Now()
	}

	// Check producer sequence
	if event.ProducerID != "" && event.SequenceID > 0 {
		lastSeq, found := e.seenSequences[event.ProducerID]
		if found && event.SequenceID <= lastSeq {
			return ErrDuplicateMutation
		}
		e.seenSequences[event.ProducerID] = event.SequenceID
	}

	return nil
}

func (e *CDCIngestionEngine) cleanupIdempotencyCache() {
	e.idempotencyMu.Lock()
	defer e.idempotencyMu.Unlock()

	cutoff := time.Now().Add(-e.cfg.IdempotencyCacheTTL)
	for key, ts := range e.seenKeys {
		if ts.Before(cutoff) {
			delete(e.seenKeys, key)
		}
	}
}

func (e *CDCIngestionEngine) recordLatency(d time.Duration) {
	e.latencyMu.Lock()
	defer e.latencyMu.Unlock()

	if len(e.recentLatencies) >= e.maxLatencyWindow {
		e.recentLatencies = e.recentLatencies[1:]
	}
	e.recentLatencies = append(e.recentLatencies, d)
}

// LatencyPercentiles computes p50, p95, and p99 in milliseconds.
func (e *CDCIngestionEngine) LatencyPercentiles() (p50, p95, p99 float64) {
	e.latencyMu.Lock()
	defer e.latencyMu.Unlock()

	n := len(e.recentLatencies)
	if n == 0 {
		return 0, 0, 0
	}

	sorted := make([]time.Duration, n)
	copy(sorted, e.recentLatencies)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })

	p50Val := sorted[n*50/100]
	p95Val := sorted[n*95/100]
	p99Val := sorted[n*99/100]

	return float64(p50Val.Microseconds()) / 1000.0,
		float64(p95Val.Microseconds()) / 1000.0,
		float64(p99Val.Microseconds()) / 1000.0
}

func (e *CDCIngestionEngine) TotalIngested() uint64 {
	return atomic.LoadUint64(&e.totalIngested)
}

func (e *CDCIngestionEngine) Close() {
	e.cancel()
	for _, q := range e.partitionQueues {
		close(q)
	}
	e.wg.Wait()
}

func generateUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
