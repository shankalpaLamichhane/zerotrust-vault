# ADR-003: Model Context Protocol (MCP) for Telemetry-Driven Automated Mitigation

## Status
Accepted

## Context
Small and mid-sized municipal jurisdictions (cities and counties under 100,000 residents) lack the multi-million dollar annual budgets required to maintain 24/7 Security Operations Centers (SOC). Consequently, credential-compromise attacks and ransomware intrusions frequently persist undetected for weeks.

To automate incident detection and containment without vendor lock-in or proprietary cloud SIEM dependencies, ZeroTrust-Vault integrates runtime query and entropy telemetry with automated anomaly circuit breakers and management RPCs.

## Decision
ZeroTrust-Vault adopts the open **Model Context Protocol (MCP)** specification via JSON-RPC 2.0 to expose runtime database metrics, anomaly detection heuristics, and automated containment primitives:

1. **Telemetry Instrumentation:** Exposes real-time Shannon entropy scores, query velocities, and hash-chain audit states through standard MCP endpoints (`POST /mcp` and stdio).
2. **Shannon Entropy Heuristic:** Evaluates payload character distribution to identify prospective ransomware mass-encryption:
   $$\mathcal{H}(X) = -\sum_{i=1}^{n} P(x_i) \log_2 P(x_i)$$
   Plaintext public sector records fall within $3.0 \le \mathcal{H} \le 5.2$ bits/byte, whereas strongly encrypted ciphertext (AES-CBC/GCM, ChaCha20) exceeds $7.2$ bits/byte.
3. **Automated MCP Containment Tools:**
   * `vault_audit_ledger`: Traverses and verifies SHA-256 chains.
   * `vault_inspect_entropy`: Validates text entropy against ransomware baselines.
   * `vault_trip_circuit_breaker`: Isolates compromised sessions and suspends writes in $< 50$ ms.
   * `vault_replay_recovery`: Initiates automated point-in-time state reconstruction from immutable WORM logs.

## Consequences
* **Positive:** Enables automated agents and controllers to audit data replication integrity 24/7; reduces threat containment response from hours/days to under 50 milliseconds; open standard compliant with universal LLM clients.
* **Negative:** Requires rigorous threshold calibration to prevent false-positive trips on legitimate compressed documents (e.g., PDF attachments).
