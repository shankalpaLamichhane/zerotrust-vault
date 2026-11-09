# ADR-002: Two-Phase Commit vs. Event-Sourced Idempotent Buffering

## Status
Accepted

## Context
Guaranteeing Exactly-Once Semantics (EOS) when moving public sector records from on-premise transactional databases into distributed immutable storage requires resilient fault tolerance. Traditional Two-Phase Commit (2PC) distributed transaction protocols introduce heavy synchronous locking, blocking transaction completion during transient WAN disconnections.

In public sector operations (e.g., judicial court hearings and deed filings), system availability cannot be sacrificed due to a cloud gateway timeout.

## Decision
ZeroTrust-Vault implements **Event-Sourced Idempotent Buffering with Monotonic Sequence Tracking**:

1. **Transactional Kafka Producer:** Ingestion utilizes idempotent producers (`enable.idempotence=true`) with transaction boundaries aligned to partition keys.
2. **Deterministic Partition Ring:** Mutations are routed to partition queues where consumer workers maintain strict per-key FIFO ordering.
3. **In-Memory Idempotency Deduplication Cache:** Every incoming event contains an SHA-256 idempotency key derived from `(EntityID, Timestamp, SequenceID)`. Duplicates resulting from TCP retries or producer retransmissions are detected and rejected in $O(1)$ time without side effects.
4. **Append-Only WORM Storage Commit:** Once committed into the cryptographic hash chain, records are immutable and sealed under AWS S3 Object Lock compliance rules.

## Consequences
* **Positive:** Complete avoidance of distributed database locks; high throughput exceeding 500,000 writes/sec; linear horizontal scalability.
* **Negative:** Eventual consistency across read replicas (typically sub-15ms p99 latency); requires persistent caching of recent sequence identifiers.
