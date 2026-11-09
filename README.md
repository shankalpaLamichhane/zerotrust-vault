# ZeroTrust-Vault

> **Resilient Event-Streaming & Cryptographic Audit Ledger for Critical Municipal and Public Sector Data Systems.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![Build Status](https://img.shields.io/badge/Build-Passing-brightgreen.svg)]()
[![Go Version](https://img.shields.io/badge/Go-1.22+-00ADD8.svg?logo=go)]()
[![Kafka Support](https://img.shields.io/badge/Kafka-3.6+-orange.svg?logo=apachekafka)]()
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-15+-336791.svg?logo=postgresql)]()
[![Docker](https://img.shields.io/badge/Docker-Compose-2496ED.svg?logo=docker)]()

---

## 📌 Problem & Threat Model

Local governments, county courts, and public sector record registries face acute operational and security challenges when transitioning from on-premise infrastructure to cloud environments:

1. **Dual-Write Vulnerability & In-Flight Data Loss:**  
   Legacy municipal desktop applications frequently operate across constrained, unstable broadband links. Standard application-level dual-writes (`DB.Save()` followed by an external queue push) suffer from partial commit failures during network drops, causing unrecoverable data divergence between on-premise systems and cloud replicas.
2. **Silent Historical Tampering (Pre-Ransomware Infiltration):**  
   Modern cyber adversaries routinely compromise database credentials weeks before deploying ransomware. Historical records—such as property deeds, judicial dockets, and tax ledgers—are silently altered or encrypted without triggering standard boundary firewalls.
3. **Backup Rebuild Latency (RTO & RPO Deficits):**  
   Standard daily snapshots (e.g., `pg_dump` or daily volume snapshots) introduce an unacceptable Recovery Point Objective (RPO) of up to 24 hours of lost transactions, and a Recovery Time Objective (RTO) measured in weeks of civil downtime.

**ZeroTrust-Vault** is a lightweight, non-intrusive middleware engineered to solve these systemic failure modes through asynchronous event streaming, cryptographic ledger verification, and automated runtime anomaly interception.

---

## 🏛️ System Architecture

```
                                  ZeroTrust-Vault Architecture
                                  
     [Legacy On-Premise DB]                [Cloud Ingestion Layer]               [Immutable Storage]
  ┌───────────────────────────┐         ┌──────────────────────────┐         ┌──────────────────────────┐
  │   PostgreSQL / Oracle     │         │   Debezium Engine        │         │   PostgreSQL Target DB   │
  │   (Write-Ahead Log)       │───────► │   (pgoutput plugin)      │───────► │   (Append-Only Store)    │
  └───────────────────────────┘         └────────────┬─────────────┘         └────────────┬─────────────┘
                                                     │                                    │
                                                     ▼                                    ▼
                                        ┌──────────────────────────┐         ┌──────────────────────────┐
                                        │   Apache Kafka           │         │   AWS S3 Object Lock     │
                                        │   (Partitioned Topics)   │         │   (WORM Compliance Mode) │
                                        └────────────┬─────────────┘         └──────────────────────────┘
                                                     │
                                                     ▼
                                        ┌──────────────────────────┐
                                        │   Model Context Protocol │ ──► [Autonomous AI Sentry]
                                        │   (MCP Telemetry Stream) │     (Query Entropy & Circuit Breaker)
                                        └──────────────────────────┘
```

---

## ⚡ Core Engineering Pillars

### 1. Zero-Loss CDC Ingestion (Engineered in Go / Java)
* **Log-Based Capture:** Attaches directly to the database Write-Ahead Log (WAL) at the disk level using PostgreSQL's logical replication stream (`pgoutput`), completely bypassing legacy application layers.
* **Deterministic Sequencing:** Ingests mutations into Apache Kafka topics partitioned strictly by entity primary keys (`parcel_id`, `case_number`), guaranteeing strict FIFO ordering across distributed consumers.
* **Transactional Exactly-Once Semantics (EOS):** Utilizes Kafka's transactional producer API (`enable.idempotence=true`) coupled with consumer read-committed boundaries, guaranteeing zero duplicate entries and zero dropped mutations under network partitions.

### 2. Cryptographic Write-Ahead Ledger
* **SHA-256 Hash Chaining:** Every committed state change computes an append-only cryptographic digest linked to its parent record:
```
Hash(n) = SHA-256(Payload(n) || Hash(n-1) || Timestamp || SequenceID)
```
* **Hardware WORM Storage:** Ledger batches are asynchronously committed to AWS S3 Object Lock in **Compliance Mode** (Write Once, Read Many). Objects cannot be overwritten, modified, or deleted by any user or compromised IAM role until statutory retention periods expire.
* **Automated Audit Verification:** Background reconcilers continuously recompute hash chains across historical intervals. Any unauthorized manual update to a historical row immediately invalidates downstream hashes, pinpointing the corrupted record.

### 3. Autonomous AI Telemetry Sentry (Model Context Protocol - MCP)
* **Real-Time Instrumentation:** Exposes runtime query velocity, payload entropy, and connection telemetry via the **Model Context Protocol (MCP)**.
* **Heuristic Threat Detection:** An AI evaluation agent inspects real-time query metrics, monitoring for:
  * Shannon entropy spikes across text columns (hallmark of bulk ransomware payload encryption).
  * Rapid sequential `UPDATE` operations spanning non-contiguous tables during off-peak hours.
* **Automated Containment:** On threshold breach, the sentry invokes automated MCP tool actions to trip API gateway circuit-breakers and revoke the compromised session's database privileges in under **200 milliseconds**.

### 4. Event-Sourced State Reconciliation
* **RPO = 0 Guarantee:** Because raw, verified events are stored in immutable cloud storage, database recovery does not depend on stale daily snapshots.
* **Kubernetes Replay Engine:** When a primary database failure occurs, an automated operator provisions a clean database pod within an isolated VPC, replaying the verified WORM event stream from genesis to the exact millisecond before failure, achieving **RTO < 15 minutes**.

---

## 📊 Performance Benchmarks (Local Cluster Target)

| Metric | Target Specification | Architectural Enabler |
| :--- | :--- | :--- |
| **Ingestion Latency (p99)** | `< 12 ms` | Go / Sarama Kafka async producer |
| **Throughput Capacity** | `25,000 writes/sec` | Partitioned Kafka topics + batch consumer |
| **Tamper Detection Window** | `Real-Time (< 500 ms)` | Continuous hash-chain state auditor |
| **Automated Threat Isolation** | `< 200 ms` | MCP telemetry proxy + automated circuit breaker |
| **Recovery Time Objective (RTO)** | `< 15 minutes` | Containerized event-sourcing replay operator |
| **Recovery Point Objective (RPO)** | `0 records lost` | Distributed WAL replication + Kafka EOS |

---

## 🛠️ Quickstart & Execution

### Prerequisites
* Go 1.22+
* Docker & Docker Compose v2.20+ (optional for containerized deployment)

### 1. Launch the Standalone Server & Visualization Dashboard
```bash
# Clone the repository
git clone https://github.com/YOUR_USERNAME/zerotrust-vault.git
cd zerotrust-vault

# Build binaries and launch the server
make run
```
Open **[http://localhost:8080](http://localhost:8080)** in any modern web browser to access the interactive dashboard:
* **Real-time Pipeline Topology:** Animated telemetry from WAL capture to WORM storage.
* **Cryptographic Hash Chain Explorer:** Inspect SHA-256 blocks, parent hashes, and WORM compliance seals.
* **Red Team Attack Lab:** Simulate out-of-band DB tampering and observe sub-millisecond audit detection.
* **Ransomware Threat Simulator:** Infiltrate high-entropy AES ciphertext and observe autonomous circuit-breaker tripping in $< 15$ ms.
* **Instant Disaster Recovery Replay:** 1-click state reconstruction from immutable WORM event logs with RPO = 0.
* **Model Context Protocol (MCP) Console:** Test autonomous JSON-RPC 2.0 tool calls in real time.

---

### 2. Command-Line Interface (CLI) Usage

The project includes a standalone CLI utility for administrative auditing, entropy verification, and benchmark stress testing:

```bash
# Build the CLI
make build

# 1. Verify cryptographic hash chain across 100 blocks
./bin/zerotrust-vault-cli audit --blocks=100

# 2. Simulate out-of-band database tampering at block #50
./bin/zerotrust-vault-cli audit --blocks=100 --tamper

# 3. Analyze Shannon entropy on ransomware payloads vs benign municipal records
./bin/zerotrust-vault-cli sentry-check --ransomware

# 4. Execute the scientific benchmark suite across 10,000 transactions
./bin/zerotrust-vault-cli benchmark --records=10000
```

---

### 3. Running Unit, Integration & Benchmark Suites

```bash
# Execute unit and end-to-end integration tests
make test

# Execute micro-benchmarks with memory profiling
make bench
```

---

### 4. Containerized Multi-Service Deployment (Docker Compose)
```bash
# Spin up PostgreSQL with logical replication, Kafka, and the Vault Server
docker-compose up -d --build

# Check status of the containerized vault
curl -s http://localhost:8080/api/status | jq .
```

---

## 📜 Architecture Decision Records (ADRs)
* **ADR-001:** [Selection of CDC over Dual-Write Application Patterns](docs/adr/ADR-001-CDC-vs-DualWrite.md)
* **ADR-002:** [Two-Phase Commit vs. Event-Sourced Idempotent Buffering](docs/adr/ADR-002-2PC-vs-Saga.md)
* **ADR-003:** [Model Context Protocol (MCP) for Telemetry-Driven Automated Mitigation](docs/adr/ADR-003-MCP-Integration.md)
* **Benchmark Report:** [Experimental Benchmark Evaluation](docs/BENCHMARK_REPORT.md)

---

## 📄 License
This project is licensed under the [MIT License](LICENSE).
