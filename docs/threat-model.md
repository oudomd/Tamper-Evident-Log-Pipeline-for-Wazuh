# Threat Model

## Security objective

Provide cryptographic evidence of tampering after the agent has read a complete log line. The protected properties are integrity, completeness within the observed chain, ordering, and attribution to an agent signing key.

## Actors and trust boundaries

- **Endpoint agent**: trusted before key compromise. It reads logs and owns an Ed25519 private key.
- **Receiver**: trusted to durably archive exactly what it acknowledges and to enforce idempotency.
- **Verifier host**: trusted to hold the public-key allowlist, persistent high-water marks, and alert output.
- **Wazuh Manager/Logcollector**: receives archive and alert files for indexing and alerting.
- **OpenSearch/Wazuh Indexer**: stores Wazuh's copies. The current verifier does not directly query it.
- **Attacker**: may modify endpoint logs after collection, interrupt or alter network traffic, reuse batch IDs, or modify stored batches. The attacker is not assumed to break SHA-256 or forge Ed25519 signatures without the private key.

## Threats and controls

| Threat | Control | Result |
|---|---|---|
| Modify raw entry, source, timestamp, or sequence | Recompute canonical SHA-256 entry hash | `HASH_MISMATCH` |
| Break an entry's previous-hash link | Verify every link against the preceding entry | `CHAIN_BREAK` |
| Delete an entry inside a batch | Require exact contiguous sequence and count | `SEQ_GAP` |
| Repeat a sequence or stored batch ID | Cross-batch sequence checks and duplicate document checks | `SEQ_DUPLICATE` |
| Reorder entries | Sequence and previous-hash verification | `SEQ_GAP` / `CHAIN_BREAK` |
| Insert an unsigned or wrongly signed batch | Pinned Ed25519 public key verification | `BAD_SIGNATURE` / `UNKNOWN_AGENT` |
| Delete a batch in the middle | Consecutive batch IDs and `prev_batch_hash` | `BATCH_GAP` |
| Change the latest batch after it verified | Revalidate that batch on each cycle | Signature/hash/chain failure |
| Delete the latest previously verified batch | Compare archive against persistent high-water mark | `BATCH_GAP` |
| Truncate recent activity or stop the agent | Signed heartbeat/data freshness threshold | `TRUNCATION` |
| Replay an identical batch to the receiver | Idempotent acknowledgement without a duplicate append | Accepted replay, no duplicate storage |
| Reuse an agent/batch ID with different content | Receiver conflict check | HTTP `409 Conflict` |
| Splice entries from another agent | `agent_id` in genesis and every entry hash | Chain/signature failure |
| Modify data in transit | Ed25519 verification; optional TLS and bearer token | Rejection/alert |

## Agent crash and network behavior

The agent writes the source entry before processing and writes the exact signed batch before sending it. A restart replays that same payload rather than creating a different batch under an already used ID. The receiver's matching acknowledgement is required before the acknowledged state advances. A crash after the receiver stores a batch but before local cleanup therefore resolves as an idempotent retry, not a fork.

## What is not guaranteed

1. **Pre-collection integrity**: content deleted or altered before the agent reads it is invisible to the agent.
2. **Post-key-compromise authenticity**: a stolen private key permits valid fabricated future batches. Rotate keys and protect endpoint credentials.
3. **Verifier/receiver-host integrity**: an attacker who can alter the allowlist, signing inputs, verifier binary, or verifier state can suppress checks.
4. **Availability**: an attacker can still delete files, block traffic, or stop services; detection is not prevention.
5. **Confidentiality**: raw log content is base64-encoded, not encrypted. TLS protects transport only.
6. **OpenSearch-only comparison**: modifying only the Wazuh-indexed copy without changing the receiver archive is outside the current detection path. A direct indexer source/comparison is future work.
7. **Complete historical deletion**: the high-water mark directly pins the latest verified batch. Long-term external anchoring of every batch hash would provide stronger independent historical evidence.

## Operational requirements

- Private keys must be mode `0600`; public keys are pinned by `(agent_id, key_id)`.
- Use a unique key per agent and a new `key_id` during rotation.
- Use TLS and a strong receiver token outside an isolated lab.
- Synchronize agent and verifier clocks with NTP.
- Protect the archive, verifier state, and alert file with least-privilege filesystem permissions.
- Test custom decoder/rules with the installed Wazuh version using `wazuh-logtest`.
- Consider periodic external anchoring of `(agent_id, batch_id, batch_hash)` for stronger truncation and rollback evidence.
