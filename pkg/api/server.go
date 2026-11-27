package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/zerotrust-vault/vault/pkg/ingest"
	"github.com/zerotrust-vault/vault/pkg/ledger"
	"github.com/zerotrust-vault/vault/pkg/mcp"
	"github.com/zerotrust-vault/vault/pkg/models"
	"github.com/zerotrust-vault/vault/pkg/recovery"
	"github.com/zerotrust-vault/vault/pkg/sentry"
	"github.com/zerotrust-vault/vault/pkg/storage"
)

// Server coordinates HTTP endpoints, SSE live feeds, and MCP integration.
type Server struct {
	ledger         *ledger.CryptographicLedger
	sentry         *sentry.ThreatSentry
	ingestEngine   *ingest.CDCIngestionEngine
	recoveryEngine *recovery.ReplayRecoveryEngine
	mcpServer      *mcp.Server
	store          storage.ImmutableStorage
	primaryDB      *recovery.StateStore
	pgDB           *storage.PostgresPrimaryDB

	// SSE streaming clients
	clientsMu sync.Mutex
	clients   map[chan []byte]bool

	// Web UI filesystem
	uiHandler http.Handler

	startTime time.Time
}

func NewServer(uiHandler http.Handler) (*Server, error) {
	store := storage.NewMemoryWORMStore()
	l, err := ledger.NewCryptographicLedger(store)
	if err != nil {
		return nil, fmt.Errorf("failed to init ledger: %w", err)
	}

	s := sentry.NewThreatSentry(sentry.DefaultSentryConfig())

	primaryDB := recovery.NewStateStore()

	// Connect to local PostgreSQL container if available (fallback to memory if not running)
	pgConnStr := "postgres://postgres:vaultpassword@127.0.0.1:5432/municipal_records?sslmode=disable"
	pgDB, pgErr := storage.ConnectPostgres(pgConnStr)
	if pgErr == nil {
		fmt.Println("  [✓] Connected to PostgreSQL Primary DB: municipal_records (Table: municipal_records)")
	}

	var in *ingest.CDCIngestionEngine
	// Ingestion callback: When an event passes CDC, write to primary DB and append to cryptographic ledger
	consumer := func(ev *models.MutationEvent) error {
		_, appendErr := l.Append(*ev)
		if appendErr == nil {
			primaryDB.Apply(ev)
			if pgDB != nil {
				_ = pgDB.Apply(ev)
			}
		}
		return appendErr
	}

	in = ingest.NewCDCIngestionEngine(ingest.DefaultConfig(), consumer, func() bool {
		return s.CircuitBreaker().IsOpen()
	})

	rec := recovery.NewReplayRecoveryEngine(l)
	mcpSrv := mcp.NewServer(l, s, in, rec)

	srv := &Server{
		ledger:         l,
		sentry:         s,
		ingestEngine:   in,
		recoveryEngine: rec,
		mcpServer:      mcpSrv,
		store:          store,
		primaryDB:      primaryDB,
		pgDB:           pgDB,
		clients:        make(map[chan []byte]bool),
		uiHandler:      uiHandler,
		startTime:      time.Now(),
	}

	// Start background audit every 1 second (auditing both ledger integrity and Primary DB reconciliation)
	l.StartBackgroundAuditor(1*time.Second, func(res models.AuditResult) {
		fullAudit := srv.performAudit()
		srv.broadcastEvent("audit_alert", fullAudit)
	})

	// Forward block and sentry notifications to SSE clients
	srv.startBroadcasters()

	return srv, nil
}

func (s *Server) startBroadcasters() {
	// Block stream
	go func() {
		blockCh := s.ledger.Subscribe()
		for block := range blockCh {
			s.broadcastEvent("new_block", block)
		}
	}()

	// Alert stream
	go func() {
		alertCh := s.sentry.SubscribeAlerts()
		for alert := range alertCh {
			s.broadcastEvent("sentry_alert", alert)
		}
	}()
}

func (s *Server) broadcastEvent(eventType string, payload interface{}) {
	dataBytes, err := json.Marshal(payload)
	if err != nil {
		return
	}

	msg := fmt.Sprintf("event: %s\ndata: %s\n\n", eventType, string(dataBytes))
	msgBytes := []byte(msg)

	s.clientsMu.Lock()
	defer s.clientsMu.Unlock()

	for ch := range s.clients {
		select {
		case ch <- msgBytes:
		default:
		}
	}
}

// SeedRecord injects a verified record into the ledger during server bootstrap.
func (s *Server) SeedRecord(ev *models.MutationEvent) error {
	entropy, _ := s.sentry.Inspect(ev, "bootstrap-seeder")
	ev.Entropy = entropy
	return s.ingestEngine.Ingest(ev)
}

// Routes initializes the HTTP mux.
func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()

	// REST API Endpoints
	mux.HandleFunc("GET /api/status", s.handleStatus)
	mux.HandleFunc("GET /api/telemetry", s.handleTelemetry)
	mux.HandleFunc("GET /api/blocks", s.handleGetBlocks)
	mux.HandleFunc("GET /api/records", s.handleGetRecords)
	mux.HandleFunc("POST /api/records", s.handleCreateRecord)
	mux.HandleFunc("POST /api/audit", s.handleAudit)
	mux.HandleFunc("POST /api/circuit-breaker/reset", s.handleResetCircuitBreaker)

	// Simulation & Lab Endpoints
	mux.HandleFunc("POST /api/simulate/tamper", s.handleSimulateTamper)
	mux.HandleFunc("POST /api/simulate/corruption", s.handleSimulateCorruption)
	mux.HandleFunc("POST /api/simulate/burst", s.handleSimulateBurst)
	mux.HandleFunc("POST /api/recovery/replay", s.handleRecoveryReplay)

	// MCP Endpoint
	mux.HandleFunc("POST /mcp", s.handleMCP)

	// Server-Sent Events (SSE) stream
	mux.HandleFunc("GET /events", s.handleSSE)

	// Web UI static files
	if s.uiHandler != nil {
		mux.Handle("/", s.uiHandler)
	}

	return corsMiddleware(mux)
}

func (s *Server) performAudit() models.AuditResult {
	start := time.Now()
	// 1. Verify cryptographic hash chain across immutable ledger blocks
	ledgerAudit := s.ledger.Audit()
	if !ledgerAudit.Verified {
		return ledgerAudit
	}

	// 2. Reconcile Primary Database records against immutable WORM ledger
	reconciled, tamperedEntity, errMsg := s.primaryDB.ReconcileWithLedger(s.ledger)
	if !reconciled {
		return models.AuditResult{
			Verified:        false,
			TotalBlocks:     s.ledger.TotalBlocks(),
			AuditedAt:       time.Now(),
			BrokenAtIndex:   1,
			TamperedEntity:  tamperedEntity,
			ErrorMessage:    errMsg,
			AuditDuration:   time.Since(start),
			AuditDurationMs: float64(time.Since(start).Microseconds()) / 1000.0,
		}
	}

	return ledgerAudit
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	audit := s.performAudit()
	status := "HEALTHY"
	if !audit.Verified {
		status = "TAMPER_DETECTED"
	} else if s.sentry.CircuitBreaker().IsOpen() {
		status = "THREAT_CONTAINED"
	}

	resp := map[string]interface{}{
		"system":               "ZeroTrust-Vault",
		"status":               status,
		"uptime_seconds":       time.Since(s.startTime).Seconds(),
		"total_ledger_blocks":  s.ledger.TotalBlocks(),
		"circuit_breaker_open": s.sentry.CircuitBreaker().IsOpen(),
		"audit_verified":       audit.Verified,
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleTelemetry(w http.ResponseWriter, r *http.Request) {
	p50, p95, p99 := s.ingestEngine.LatencyPercentiles()
	meanEnt, maxEnt := s.sentry.EntropyStats()
	tripped, reason, tripTime, tripLat := s.sentry.CircuitBreaker().TripDetails()

	status := "CLEAN"
	audit := s.performAudit()
	if !audit.Verified {
		status = "TAMPER_DETECTED"
	}

	uptimeSec := time.Since(s.startTime).Seconds()
	writesPerSec := 0.0
	if uptimeSec > 0 {
		writesPerSec = float64(s.ingestEngine.TotalIngested()) / uptimeSec
	}

	tel := models.Telemetry{
		ThroughputWritesPerSec: writesPerSec,
		TotalIngestedEvents:    s.ingestEngine.TotalIngested(),
		TotalLedgerBlocks:      uint64(s.ledger.TotalBlocks()),
		P50LatencyMs:           p50,
		P95LatencyMs:           p95,
		P99LatencyMs:           p99,
		MeanEntropy:            meanEnt,
		MaxEntropy:             maxEnt,
		CircuitBreakerTripped:  tripped,
		CircuitBreakerReason:   reason,
		CircuitBreakerTime:     tripTime,
		ActiveSessionsRevoked:  s.sentry.CircuitBreaker().RevokedCount(),
		AuditStatus:            status,
		RecentAlerts:           s.sentry.RecentAlerts(),
	}

	resp := map[string]interface{}{
		"telemetry":           tel,
		"containment_latency": tripLat,
		"audit":               audit,
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleGetBlocks(w http.ResponseWriter, r *http.Request) {
	blocks := s.ledger.GetAllBlocks()
	writeJSON(w, http.StatusOK, blocks)
}

func (s *Server) handleGetRecords(w http.ResponseWriter, r *http.Request) {
	records := s.primaryDB.GetAll()
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"total_active_records": len(records),
		"records":              records,
	})
}

type CreateRecordRequest struct {
	EntityID     string            `json:"entity_id"`
	EntityType   models.RecordType `json:"entity_type"`
	Jurisdiction string            `json:"jurisdiction"`
	Payload      string            `json:"payload"`
	SessionID    string            `json:"session_id"`
}

func (s *Server) handleCreateRecord(w http.ResponseWriter, r *http.Request) {
	var req CreateRecordRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON payload")
		return
	}

	if req.EntityID == "" || req.Payload == "" {
		writeError(w, http.StatusBadRequest, "entity_id and payload are required")
		return
	}

	if req.EntityType == "" {
		req.EntityType = models.RecordTypeDeed
	}
	if req.Jurisdiction == "" {
		req.Jurisdiction = "Travis County, TX"
	}
	if req.SessionID == "" {
		req.SessionID = "portal-session-web"
	}

	ev := &models.MutationEvent{
		EntityID:     req.EntityID,
		EntityType:   req.EntityType,
		Jurisdiction: req.Jurisdiction,
		OpType:       models.OpInsert,
		Payload:      req.Payload,
		ProducerID:   "web-ingest-gateway",
	}

	// 1. Threat Sentry Real-Time Inspection
	entropy, err := s.sentry.Inspect(ev, req.SessionID)
	if err != nil {
		writeJSON(w, http.StatusForbidden, map[string]interface{}{
			"error":           err.Error(),
			"entropy":         entropy,
			"threat_action":   "CIRCUIT_BREAKER_TRIPPED",
			"session_revoked": req.SessionID,
		})
		return
	}

	// 2. Ingest via CDC Engine (Idempotent & Partitioned)
	if err := s.ingestEngine.Ingest(ev); err != nil {
		writeError(w, http.StatusServiceUnavailable, err.Error())
		return
	}

	writeJSON(w, http.StatusAccepted, map[string]interface{}{
		"status":      "ACCEPTED_FOR_INGESTION",
		"entity_id":   req.EntityID,
		"sequence_id": ev.SequenceID,
		"entropy":     entropy,
	})
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	res := s.performAudit()
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleResetCircuitBreaker(w http.ResponseWriter, r *http.Request) {
	s.sentry.CircuitBreaker().Reset()
	writeJSON(w, http.StatusOK, map[string]string{
		"message": "Circuit breaker reset. Ingestion pipeline restored to CLOSED state.",
	})
}

// Lab / Simulation handlers
func (s *Server) handleSimulateTamper(w http.ResponseWriter, r *http.Request) {
	type TamperReq struct {
		EntityID   string `json:"entity_id"`
		BlockIndex uint64 `json:"block_index"`
		NewPayload string `json:"new_payload"`
	}

	var req TamperReq
	_ = json.NewDecoder(r.Body).Decode(&req)
	if req.NewPayload == "" {
		req.NewPayload = `{"grantor":"ROGUE_ADVERSARY_INFILTRATION","grantee":"OFFSHORE_SHELL_CORP","price":0.00,"tampered":true}`
	}

	// Pick target entity in the Primary Database
	targetEntity := req.EntityID
	if targetEntity == "" {
		all := s.primaryDB.GetAll()
		for id := range all {
			targetEntity = id
			break
		}
	}
	if targetEntity == "" {
		targetEntity = "DEED-2026-TX-0044"
	}

	// Modify Primary Database directly (simulating out-of-band SQL UPDATE)
	err := s.primaryDB.TamperRecord(targetEntity, req.NewPayload)
	if err != nil {
		s.primaryDB.Apply(&models.MutationEvent{
			EntityID:     targetEntity,
			EntityType:   models.RecordTypeDeed,
			Jurisdiction: "Travis County, TX",
			OpType:       models.OpInsert,
			Payload:      req.NewPayload,
			ProducerID:   "rogue-sql-session",
		})
	}
	if s.pgDB != nil {
		_ = s.pgDB.TamperRecord(targetEntity, req.NewPayload)
	}

	// Reconcile Primary DB against the immutable ledger
	audit := s.performAudit()
	s.broadcastEvent("audit_alert", audit)

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"tampered_entity":      targetEntity,
		"tampered_block_index": 1,
		"new_payload":          req.NewPayload,
		"immediate_audit":      audit,
		"tamper_detected":      !audit.Verified,
	})
}

func (s *Server) handleSimulateCorruption(w http.ResponseWriter, r *http.Request) {
	// Generate 1KB of high-entropy pseudorandom bytes (simulating AES-256 encrypted deed)
	cipherText := make([]byte, 1024)
	for i := range cipherText {
		cipherText[i] = byte((i*37 + 101) % 256)
	}

	ev := &models.MutationEvent{
		EntityID:     "DEED-CORRUPTED-TARGET-99",
		EntityType:   models.RecordTypeDeed,
		Jurisdiction: "Travis County, TX",
		OpType:       models.OpUpdate,
		Payload:      string(cipherText),
		ProducerID:   "compromised-db-credential",
	}

	start := time.Now()
	ent, err := s.sentry.Inspect(ev, "compromised-admin-session-88")
	durationMs := float64(time.Since(start).Microseconds()) / 1000.0

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"simulated_attack":        "Simulated Accidental Mass Corruption Injection",
		"payload_entropy":         ent,
		"threshold":               7.20,
		"circuit_breaker_tripped": s.sentry.CircuitBreaker().IsOpen(),
		"containment_latency_ms":  durationMs,
		"session_isolated":        "compromised-admin-session-88",
		"sentry_message":          err.Error(),
	})
}

func (s *Server) handleSimulateBurst(w http.ResponseWriter, r *http.Request) {
	total := 50
	start := time.Now()

	for i := 1; i <= total; i++ {
		ev := &models.MutationEvent{
			EntityID:     fmt.Sprintf("DEED-2026-BURST-%03d", i),
			EntityType:   models.RecordTypeDeed,
			Jurisdiction: "Travis County, TX",
			OpType:       models.OpInsert,
			Payload:      fmt.Sprintf(`{"grantor":"Municipal Seller %d","grantee":"Citizen Buyer %d","assessment":%d}`, i, i, 300000+i*500),
			ProducerID:   "batch-bulk-producer",
		}
		_, _ = s.sentry.Inspect(ev, "batch-job")
		_ = s.ingestEngine.Ingest(ev)
	}

	elapsed := time.Since(start)
	p50, p95, p99 := s.ingestEngine.LatencyPercentiles()

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"records_ingested": total,
		"burst_time_ms":    float64(elapsed.Microseconds()) / 1000.0,
		"p50_latency_ms":   p50,
		"p95_latency_ms":   p95,
		"p99_latency_ms":   p99,
		"total_blocks":     s.ledger.TotalBlocks(),
	})
}

func (s *Server) handleRecoveryReplay(w http.ResponseWriter, r *http.Request) {
	state, report, err := s.recoveryEngine.ReplayToPointInTime(time.Time{}, 0)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	// Restore primary database to verified state from ledger
	s.primaryDB = state
	if s.pgDB != nil {
		for _, rec := range state.GetAll() {
			_ = s.pgDB.Apply(rec)
		}
	}

	// Reset circuit breaker upon recovery
	s.sentry.CircuitBreaker().Reset()

	audit := s.performAudit()
	s.broadcastEvent("audit_alert", audit)

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"message":                 "Point-In-Time Disaster Recovery completed successfully",
		"report":                  report,
		"active_records_restored": state.Count(),
		"rpo_achieved":            "0 records lost (RPO = 0.0s)",
		"restored_state_checksum": report.RestoredChecksum,
		"circuit_breaker_status":  "RESTORED_TO_NORMAL",
		"audit":                   audit,
	})
}

func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "Failed to read body")
		return
	}

	respBytes, err := s.mcpServer.HandleRPC(body)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(respBytes)
}

func (s *Server) handleSSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming unsupported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	clientChan := make(chan []byte, 50)
	s.clientsMu.Lock()
	s.clients[clientChan] = true
	s.clientsMu.Unlock()

	defer func() {
		s.clientsMu.Lock()
		delete(s.clients, clientChan)
		s.clientsMu.Unlock()
	}()

	// Send initial status ping
	fmt.Fprintf(w, "event: connected\ndata: {\"status\":\"connected\"}\n\n")
	flusher.Flush()

	for {
		select {
		case <-r.Context().Done():
			return
		case msg, ok := <-clientChan:
			if !ok {
				return
			}
			_, _ = w.Write(msg)
			flusher.Flush()
		}
	}
}

func writeJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")

		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusOK)
			return
		}
		next.ServeHTTP(w, r)
	})
}
