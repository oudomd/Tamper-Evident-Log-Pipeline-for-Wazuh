# Threat Model: Tamper-Evident Log Pipeline

## Overview
This document describes the threat model for the tamper-evident log pipeline integrated with Wazuh SIEM. The goal is to detect any deletion, modification, or reordering of logs at any stage: endpoint collection, transit, or SIEM storage.

## Actors

### Defender
- **Agent**: Runs on monitored endpoint, tails log files, builds hash chain, signs batches, sends to Wazuh
- **Verifier**: Runs on SIEM server, fetches batches from OpenSearch, verifies chain + signatures, injects alerts
- **Wazuh Indexer (OpenSearch)**: Stores batches as immutable documents

### Attacker
- **Capabilities**:
  - Root access on endpoint **AFTER** some point in time
  - Write access to SIEM index (OpenSearch)
  - Network interception/modification between agent and Wazuh
  - Can delete/modify/reorder logs on disk, in transit, or in OpenSearch
- **Limitations**:
  - **Cannot** forge Ed25519 signatures made before key compromise
  - **Cannot** break SHA-256 preimage resistance
  - **Cannot** predict future hash chain values

## Assets to Protect
1. **Log integrity**: Every log entry must be verifiable as unmodified
2. **Log completeness**: No entries can be deleted without detection
3. **Log ordering**: Entries must maintain their original sequence
4. **Attribution**: Each entry must be attributable to its source agent

## Threats & Mitigations

| Threat | Description | Detection Mechanism | Limitation |
|--------|-------------|---------------------|------------|
| **T1: Entry Modification** | Attacker modifies log line content | Hash chain verification: `h_i = SHA256(h_{i-1} \|\| canonical(entry_i))` | Detects any bit flip in entry |
| **T2: Middle Deletion** | Attacker deletes entries from middle of chain | Sequence gap detection (SEQ_GAP) + chain break (CHAIN_BREAK) | Requires at least one subsequent entry to be present |
| **T3: Tail Truncation** | Attacker deletes recent entries (truncates tail) | Heartbeat batches + truncation factor (K=3) | Only detects if heartbeat expected but missing; cannot detect truncation before first heartbeat |
| **T4: Reordering** | Attacker reorders entries | Sequence continuity check + hash chain (CHAIN_BREAK) | Detects any permutation |
| **T5: Duplication/Replay** | Attacker duplicates or replays old entries | Sequence duplicate detection (SEQ_DUPLICATE) | Detects exact duplicates |
| **T6: Insertion** | Attacker inserts fabricated entries | Hash chain + signature verification (HASH_MISMATCH, BAD_SIGNATURE) | Cannot forge valid chain link without prev_hash |
| **T7: Batch Dropping** | Attacker drops entire batches | Batch chain via `prev_batch_hash` (BATCH_GAP) | Detects missing batch IDs |
| **T8: Pre-collection Deletion** | Attacker deletes logs **before** agent reads them | **NOT DETECTABLE** | Fundamental limitation: agent can't verify what it never saw |
| **T9: Full Endpoint Compromise** | Attacker has root **before** agent starts | **NOT DETECTABLE** for future logs | Attacker can sign fake logs with compromised key |
| **T10: Key Theft** | Attacker steals Ed25519 private key | Key rotation + validity periods | Requires operational key management |

## Security Properties

### Verified by Design
1. **Chain Integrity**: Any modification to an entry breaks the hash chain from that point forward
2. **Sequence Integrity**: Gaps, duplicates, or reordering detected via sequence numbers
3. **Batch Integrity**: Dropped batches detected via `prev_batch_hash` chaining
4. **Authenticity**: Ed25519 signatures bind batches to agent's private key
5. **Freshness**: Timestamps in entries + heartbeat batches for truncation detection

### Not Guaranteed
1. **Pre-collection integrity**: Logs deleted before agent reads them
2. **Post-compromise integrity**: Logs created after key compromise
3. **Availability**: Attacker can block agent from sending (DoS)
4. **Confidentiality**: Logs are not encrypted (only integrity-protected)

## Cryptographic Design

### Hash Chain
- **Algorithm**: SHA-256
- **Genesis**: `h_0 = SHA256("tamperlog/genesis/v1\x00" || agent_id)`
- **Link**: `h_i = SHA256("tamperlog/entry/v1\x00" || fixed32(h_{i-1}) || u64(seq) || i64(timestamp_ns) || string(agent_id) || string(source) || bytes(raw))`
- **Domain Separation**: Unique prefixes for genesis, entry, batch, batch-genesis

### Batch Signing
- **Algorithm**: Ed25519 (FIPS 186-5)
- **Signed Data**: Canonical header encoding with domain separation `"tamperlog/batch/v1\x00"`
- **Header Fields**: kind, agent_id, key_id, batch_id, first_seq, last_seq, count, first_prev_hash, last_hash, prev_batch_hash, created_ns

### Batch Chaining
- **Batch Genesis**: `SHA256("tamperlog/batchgenesis/v1\x00" || agent_id)`
- **Link**: Each batch header includes `prev_batch_hash` = hash of previous batch header

### Canonical Encoding
- **Format**: Length-prefixed binary (big-endian u32/u64 lengths)
- **Why not JSON**: Unstable field ordering, HTML escaping, float/Unicode quirks
- **Verification**: Verifier re-derives canonical bytes from parsed fields

## Operational Assumptions

1. **Agent Deployment**: Agent binary and private key deployed securely before attacker gains root
2. **Key Management**: Private key stored at mode 0600; rotated periodically
3. **Verifier Deployment**: Verifier runs on separate trusted host with read access to OpenSearch
4. **Wazuh Integration**: Alert file monitored by Wazuh logcollector with custom decoder/rule
5. **Time Synchronization**: NTP-synced clocks on agent and verifier (±1s)

## Verification Failure Categories

The verifier distinguishes these failure types:

| Kind | Description | Example Cause |
|------|-------------|---------------|
| `HASH_MISMATCH` | Entry hash doesn't match recomputed | Bit flip in raw, timestamp, or source |
| `CHAIN_BREAK` | `prev_hash` link broken | Deleted/modified entry, reordering |
| `SEQ_GAP` | Missing sequence number | Middle deletion |
| `SEQ_DUPLICATE` | Duplicate sequence number | Replay attack |
| `BAD_SIGNATURE` | Ed25519 verification failed | Key mismatch, forged batch |
| `BATCH_GAP` | Missing batch in sequence | Batch dropped by attacker |
| `TRUNCATION` | No heartbeat received within K×interval | Tail truncation |
| `UNKNOWN_AGENT` | Agent/key not in allowlist | Rogue agent, key rotation gap |

## Open Questions / Future Work

1. **Key Rotation Protocol**: How to handle seamless key rotation without verification gaps
2. **Multi-Agent Verification**: Scaling verifier to thousands of agents
3. **Encrypted Logs**: Add confidentiality via AEAD (ChaCha20-Poly1305)
4. **External Anchoring**: Periodic anchoring to blockchain/transparency log for non-repudiation
5. **Wazuh Indexer Compromise**: Detection if attacker modifies OpenSearch directly (requires external audit log)

## References
- Design document: `design.md` (not yet created)
- Implementation plan: `PLAN.md` (not yet created)
- AGENTS.md: Development guidelines