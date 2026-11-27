package mcp

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/zerotrust-vault/vault/pkg/ingest"
	"github.com/zerotrust-vault/vault/pkg/ledger"
	"github.com/zerotrust-vault/vault/pkg/models"
	"github.com/zerotrust-vault/vault/pkg/recovery"
	"github.com/zerotrust-vault/vault/pkg/sentry"
)

// Server implements Model Context Protocol (MCP) server for programmatic replication auditing and recovery control.
type Server struct {
	ledger         *ledger.CryptographicLedger
	sentry         *sentry.ThreatSentry
	ingestEngine   *ingest.CDCIngestionEngine
	recoveryEngine *recovery.ReplayRecoveryEngine
}

func NewServer(l *ledger.CryptographicLedger, s *sentry.ThreatSentry, in *ingest.CDCIngestionEngine, r *recovery.ReplayRecoveryEngine) *Server {
	return &Server{
		ledger:         l,
		sentry:         s,
		ingestEngine:   in,
		recoveryEngine: r,
	}
}

// AvailableTools returns the registered MCP tools.
func (s *Server) AvailableTools() []Tool {
	return []Tool{
		{
			Name:        "vault_audit_ledger",
			Description: "Executes a cryptographic SHA-256 hash-chain audit across the append-only ledger to detect unauthorized tampering.",
			InputSchema: InputSchema{
				Type: "object",
			},
		},
		{
			Name:        "vault_get_telemetry",
			Description: "Retrieves real-time query velocity, p50/p95/p99 ingestion latencies, Shannon entropy statistics, and circuit breaker status.",
			InputSchema: InputSchema{
				Type: "object",
			},
		},
		{
			Name:        "vault_inspect_entropy",
			Description: "Calculates Shannon entropy on text data and classifies threat probability (detects payload corruption and data malformation signatures).",
			InputSchema: InputSchema{
				Type: "object",
				Properties: map[string]PropertyDef{
					"payload": {
						Type:        "string",
						Description: "The raw transaction payload to analyze for high-entropy corruption patterns.",
					},
				},
				Required: []string{"payload"},
			},
		},
		{
			Name:        "vault_trip_circuit_breaker",
			Description: "Immediately trips the automated circuit breaker to isolate the database node and suspend incoming writes.",
			InputSchema: InputSchema{
				Type: "object",
				Properties: map[string]PropertyDef{
					"reason": {
						Type:        "string",
						Description: "Security justification for the automated containment action.",
					},
					"session_id": {
						Type:        "string",
						Description: "Optional session ID to revoke.",
					},
				},
				Required: []string{"reason"},
			},
		},
		{
			Name:        "vault_reset_circuit_breaker",
			Description: "Resets the circuit breaker and restores normal transaction ingestion after threat containment.",
			InputSchema: InputSchema{
				Type: "object",
			},
		},
		{
			Name:        "vault_replay_recovery",
			Description: "Initiates event-sourced disaster recovery, replaying immutable WORM logs from genesis to reconstruct an uncorrupted database state with RPO=0.",
			InputSchema: InputSchema{
				Type: "object",
				Properties: map[string]PropertyDef{
					"max_index": {
						Type:        "number",
						Description: "Optional cutoff block index for point-in-time state recovery.",
					},
				},
			},
		},
	}
}

// HandleRPC processes a single JSON-RPC 2.0 request.
func (s *Server) HandleRPC(reqBytes []byte) ([]byte, error) {
	var req Request
	if err := json.Unmarshal(reqBytes, &req); err != nil {
		resp := Response{
			JSONRPC: "2.0",
			Error:   &RPCError{Code: -32700, Message: "Parse error"},
		}
		return json.Marshal(resp)
	}

	switch req.Method {
	case "initialize":
		res := map[string]interface{}{
			"protocolVersion": "2024-11-05",
			"serverInfo": map[string]string{
				"name":    "zerotrust-vault-mcp-controller",
				"version": "1.0.0",
			},
			"capabilities": map[string]interface{}{
				"tools": map[string]bool{"listChanged": false},
			},
		}
		return json.Marshal(Response{JSONRPC: "2.0", ID: req.ID, Result: res})

	case "tools/list":
		res := map[string]interface{}{
			"tools": s.AvailableTools(),
		}
		return json.Marshal(Response{JSONRPC: "2.0", ID: req.ID, Result: res})

	case "tools/call":
		var params CallToolParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return json.Marshal(Response{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &RPCError{Code: -32602, Message: "Invalid params"},
			})
		}
		result, isErr := s.executeTool(params.Name, params.Arguments)
		toolRes := ToolCallResult{
			Content: []ToolContent{
				{Type: "text", Text: result},
			},
			IsError: isErr,
		}
		return json.Marshal(Response{JSONRPC: "2.0", ID: req.ID, Result: toolRes})

	default:
		return json.Marshal(Response{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &RPCError{Code: -32601, Message: fmt.Sprintf("Method '%s' not found", req.Method)},
		})
	}
}

func (s *Server) executeTool(toolName string, args map[string]interface{}) (string, bool) {
	switch toolName {
	case "vault_audit_ledger":
		audit := s.ledger.Audit()
		b, _ := json.MarshalIndent(audit, "", "  ")
		return string(b), !audit.Verified

	case "vault_get_telemetry":
		p50, p95, p99 := s.ingestEngine.LatencyPercentiles()
		meanEnt, maxEnt := s.sentry.EntropyStats()
		tripped, reason, tripTime, _ := s.sentry.CircuitBreaker().TripDetails()

		status := "CLEAN"
		if !s.ledger.Audit().Verified {
			status = "TAMPER_DETECTED"
		}

		tel := models.Telemetry{
			TotalIngestedEvents:   s.ingestEngine.TotalIngested(),
			TotalLedgerBlocks:     uint64(s.ledger.TotalBlocks()),
			P50LatencyMs:          p50,
			P95LatencyMs:          p95,
			P99LatencyMs:          p99,
			MeanEntropy:           meanEnt,
			MaxEntropy:            maxEnt,
			CircuitBreakerTripped: tripped,
			CircuitBreakerReason:  reason,
			CircuitBreakerTime:    tripTime,
			ActiveSessionsRevoked: s.sentry.CircuitBreaker().RevokedCount(),
			AuditStatus:           status,
			RecentAlerts:          s.sentry.RecentAlerts(),
		}
		b, _ := json.MarshalIndent(tel, "", "  ")
		return string(b), false

	case "vault_inspect_entropy":
		payload, ok := args["payload"].(string)
		if !ok || payload == "" {
			return "Missing required string parameter: payload", true
		}
		entropy := sentry.ComputeShannonEntropy([]byte(payload))
		category, isCorrupted := sentry.ClassifyEntropy(entropy, 7.2)
		res := map[string]interface{}{
			"payload_length": len(payload),
			"entropy":        entropy,
			"category":       category,
			"is_corrupted":   isCorrupted,
		}
		b, _ := json.MarshalIndent(res, "", "  ")
		return string(b), false

	case "vault_trip_circuit_breaker":
		reason, _ := args["reason"].(string)
		if reason == "" {
			reason = "Manual invocation via MCP controller tool"
		}
		sessionID, _ := args["session_id"].(string)
		s.sentry.CircuitBreaker().Trip(reason, sessionID, 0.5)
		return fmt.Sprintf("Circuit breaker successfully TRIPPED. Incoming transactions suspended. Reason: %s", reason), false

	case "vault_reset_circuit_breaker":
		s.sentry.CircuitBreaker().Reset()
		return "Circuit breaker successfully RESET. Transaction ingestion resumed.", false

	case "vault_replay_recovery":
		var maxIdx uint64
		if rawIdx, ok := args["max_index"].(float64); ok {
			maxIdx = uint64(rawIdx)
		}
		state, report, err := s.recoveryEngine.ReplayToPointInTime(time.Time{}, maxIdx)
		if err != nil {
			return fmt.Sprintf("Replay recovery failed: %v", err), true
		}
		res := map[string]interface{}{
			"report":         report,
			"active_records": state.Count(),
			"checksum":       report.RestoredChecksum,
		}
		b, _ := json.MarshalIndent(res, "", "  ")
		return string(b), false

	default:
		return fmt.Sprintf("Unknown tool: %s", toolName), true
	}
}
