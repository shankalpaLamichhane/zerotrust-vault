# ADR-001: Selection of Change Data Capture (CDC) over Application Dual-Writes

## Status
Accepted

## Context
Municipal registries, county clerks, and courthouse docket systems frequently run legacy on-premise desktop applications across constrained broadband links. When synchronizing local database updates with cloud replicas, software architectures traditionally utilize application-level dual-writes:
```
1. db.Save(deedTransaction)
2. messageBroker.Publish("municipal.records.deeds", deedTransaction)
```
Under unstable network conditions, power blips, or application crashes, Step 1 may commit successfully while Step 2 times out or aborts. This partial failure introduces unrecoverable state divergence between local county records and cloud disaster recovery systems. Distributed transactions (e.g., XA/2PC) across legacy monolithic software introduce extreme latency and single points of failure.

## Decision
ZeroTrust-Vault adopts asynchronous, log-based **Change Data Capture (CDC)** attached directly to the Write-Ahead Log (WAL) via PostgreSQL logical replication (`pgoutput`).

1. **Transaction Coupling Elimination:** The application writes solely to its local database. The WAL capture engine tails the committed disk log independently.
2. **Deterministic Sequencing:** Every change record is assigned a monotonic sequence identifier and routed to Apache Kafka partitions keyed strictly on the primary record ID (`parcel_id`, `case_number`).
3. **Network Resiliency:** If wide-area connectivity drops, mutations remain buffered in the local database WAL. Upon reconnection, the replication stream resumes seamlessly without data loss or duplicate commits.

## Consequences
* **Positive:** Eliminates dual-write divergence; guarantees zero data loss (RPO = 0); imposes negligible CPU overhead on primary databases (< 2%).
* **Negative:** Requires PostgreSQL `wal_level = logical` configuration; requires replication slot management to prevent WAL retention disk bloat during extended network partitions.
