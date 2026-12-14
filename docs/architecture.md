# Tamper-Evident Log Pipeline — Architecture

## Purpose

The project detects post-collection modification, deletion, reordering, replay, and truncation of security logs. It adds cryptographic evidence to existing Wazuh infrastructure rather than replacing Wazuh.

## Components

### Agent (`cmd/agent`)

Runs on each monitored endpoint:

1. Follows configured files and emits only complete lines.
2. Handles missing files, copytruncate, inode rotation, and oversized-line markers.
3. Journals each line and its file cursor before chaining it.
4. Computes a per-agent SHA-256 entry chain.
5. Creates and Ed25519-signs contiguous data batches and heartbeats.
6. Persists exact signed wire payloads before transmission.
7. Retries delivery and advances acknowledged state only after a matching receiver acknowledgement.

### Receiver (`cmd/receiver`)

Runs on the trusted SIEM host:

1. Accepts `POST /v1/batches` with an optional bearer token and an 8 MiB limit.
2. Strictly parses the versioned JSON wire format.
3. Computes the canonical batch-header hash.
4. Returns an existing acknowledgement for an identical retry.
5. Returns `409 Conflict` when an agent/batch ID is reused with different content.
6. Appends compact JSON to `batches.jsonl` and synchronizes it before acknowledging.

### Verifier (`cmd/verifier`)

Runs on the trusted SIEM host:

1. Reads the complete receiver archive each cycle.
2. Groups documents by agent and sorts them by batch ID.
3. Checks allowlisted keys and Ed25519 signatures before trusting header fields.
4. Recomputes every entry hash and checks sequence/link continuity.
5. Checks batch IDs, previous batch hashes, cross-batch sequence numbers, and chain heads.
6. Revalidates the latest previously verified batch and alerts if it disappears.
7. Detects stale signed batches using the heartbeat interval and truncation factor.
8. Atomically persists per-agent high-water marks.
9. Appends level-15 JSON alerts to `alerts.json`.

### Wazuh

Logcollector monitors both `batches.jsonl` and `alerts.json`. The supplied custom decoder maps nested `tamperlog` fields, and rules `100001`–`100009` produce critical alerts for each verification failure category.

## Data flow

```text
Monitored endpoint                         Trusted Wazuh Manager host
┌──────────────┐                           ┌─────────────────────────┐
│ Log files    │                           │ Receiver                │
│     │        │    POST /v1/batches       │  - idempotency          │
│     ▼        │ ────────────────────────▶ │  - durable archive      │
│ Agent        │ ◀──────────────────────── │  - signed batch ack     │
│  - tail      │       matching ack        └───────────┬─────────────┘
│  - spool     │                                       ▼
│  - chain     │                                batches.jsonl
│  - sign      │                                       │
└──────────────┘                         ┌─────────────┴─────────────┐
                                         ▼                           ▼
                                      Verifier                 Wazuh Logcollector
                                         │                           │
                                         ▼                           ▼
                                    alerts.json ───────────────▶ Wazuh rules/alerts
```

## Trust boundaries

- The signature, not TLS, is the log-authenticity trust anchor. TLS and bearer tokens protect the ingestion channel.
- The agent private key must remain on the endpoint; the verifier has only pinned public keys.
- The receiver archive, verifier state, allowlist, and alert file are trusted-host assets and require appropriate filesystem permissions.
- The current implementation verifies the receiver archive. It does not independently re-read and compare OpenSearch documents, so OpenSearch-only modifications are outside the current detection path.

## Storage formats

- **Agent journal**: pending source entries with sequence, timestamp, inode, and offset.
- **Agent batch spool**: exact signed JSON payloads awaiting acknowledgement.
- **Agent state**: last acknowledged entry/batch chain positions and durable file cursors.
- **Receiver archive**: one complete wire batch per JSON line.
- **Verifier state**: per-agent last verified batch ID/hash, entry sequence/hash, creation time, and verification time.
- **Alert file**: one nested `tamperlog` JSON object per verification failure.

See `docs/design.md` for canonical encoding and protocol details and `docs/threat-model.md` for security limitations.
