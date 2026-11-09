package mcp

import (
	"encoding/json"
	"testing"

	"github.com/zerotrust-vault/vault/pkg/ingest"
	"github.com/zerotrust-vault/vault/pkg/ledger"
	"github.com/zerotrust-vault/vault/pkg/recovery"
	"github.com/zerotrust-vault/vault/pkg/sentry"
	"github.com/zerotrust-vault/vault/pkg/storage"
)

func setupTestMCPServer() *Server {
	store := storage.NewMemoryWORMStore()
	l, _ := ledger.NewCryptographicLedger(store)
	s := sentry.NewThreatSentry(sentry.DefaultSentryConfig())
	in := ingest.NewCDCIngestionEngine(ingest.DefaultConfig(), nil, nil)
	r := recovery.NewReplayRecoveryEngine(l)
	return NewServer(l, s, in, r)
}

func TestMCPServer_ToolsList(t *testing.T) {
	srv := setupTestMCPServer()

	req := Request{
		JSONRPC: "2.0",
		ID:      1,
		Method:  "tools/list",
	}
	reqBytes, _ := json.Marshal(req)

	respBytes, err := srv.HandleRPC(reqBytes)
	if err != nil {
		t.Fatalf("HandleRPC returned error: %v", err)
	}

	var resp Response
	if err := json.Unmarshal(respBytes, &resp); err != nil {
		t.Fatalf("Failed to parse response: %v", err)
	}

	resMap, ok := resp.Result.(map[string]interface{})
	if !ok {
		t.Fatalf("Expected result map in response")
	}

	tools, ok := resMap["tools"].([]interface{})
	if !ok || len(tools) < 5 {
		t.Fatalf("Expected at least 5 tools in MCP list, got %d", len(tools))
	}
}

func TestMCPServer_CallEntropyTool(t *testing.T) {
	srv := setupTestMCPServer()

	callParams := CallToolParams{
		Name: "vault_inspect_entropy",
		Arguments: map[string]interface{}{
			"payload": "Travis County Property Deed Grantor John Grantee Jane",
		},
	}
	paramBytes, _ := json.Marshal(callParams)

	req := Request{
		JSONRPC: "2.0",
		ID:      2,
		Method:  "tools/call",
		Params:  paramBytes,
	}
	reqBytes, _ := json.Marshal(req)

	respBytes, _ := srv.HandleRPC(reqBytes)
	var resp Response
	_ = json.Unmarshal(respBytes, &resp)

	if resp.Error != nil {
		t.Fatalf("Tool call failed with error: %v", resp.Error)
	}
}

func TestMCPServer_TripAndResetCircuitBreaker(t *testing.T) {
	srv := setupTestMCPServer()

	// 1. Trip circuit breaker via MCP
	callParams := CallToolParams{
		Name: "vault_trip_circuit_breaker",
		Arguments: map[string]interface{}{
			"reason": "Anomalous bulk query pattern",
		},
	}
	paramBytes, _ := json.Marshal(callParams)
	req := Request{JSONRPC: "2.0", ID: 3, Method: "tools/call", Params: paramBytes}
	reqBytes, _ := json.Marshal(req)

	srv.HandleRPC(reqBytes)
	if !srv.sentry.CircuitBreaker().IsOpen() {
		t.Fatalf("Circuit breaker should be OPEN after MCP trip")
	}

	// 2. Reset circuit breaker via MCP
	resetParams := CallToolParams{
		Name:      "vault_reset_circuit_breaker",
		Arguments: map[string]interface{}{},
	}
	resetParamBytes, _ := json.Marshal(resetParams)
	reqReset := Request{JSONRPC: "2.0", ID: 4, Method: "tools/call", Params: resetParamBytes}
	reqResetBytes, _ := json.Marshal(reqReset)

	srv.HandleRPC(reqResetBytes)
	if srv.sentry.CircuitBreaker().IsOpen() {
		t.Fatalf("Circuit breaker should be CLOSED after MCP reset")
	}
}
