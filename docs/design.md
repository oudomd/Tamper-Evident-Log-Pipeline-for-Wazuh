# Tamper-Evident Log Pipeline: Design Specification (v1)

> **Implementation note:** The current binaries implement ingestion path A with a durable receiver archive. The verifier scans that archive and Wazuh Logcollector monitors it; direct OpenSearch querying/comparison is future work. Data-batch `created_ns` is the last entry timestamp so retries are byte-for-byte deterministic. Exact signed batch payloads are spooled before transmission and acknowledged before state advancement.

---

## 1. Goals and non-goals

**Goals.** Detect, with cryptographic evidence, any of the following after a log line was read by the agent: modification, deletion (middle or tail), reordering, duplication or replay, insertion of forged entries, and dropped batches. Detection must work for tampering on the endpoint (after signing), in transit, and in the SIEM index.

**Non-goals (document honestly in the report).**
- Logs deleted or altered *before* the agent reads them.
- An attacker who has stolen the signing key, or who controls the endpoint and signs fake logs going forward.
- Confidentiality of logs (transport uses TLS, but entries are not encrypted at rest).
- Preventing tampering. The system only makes it *evident*.

## 2. Terminology

| Term | Meaning |
|---|---|
| Entry | One log line plus metadata, chained to the previous entry |
| Chain | Per-agent sequence of entries linked by `prev_hash` |
| Batch | A contiguous run of entries (`first_seq..last_seq`) covered by one signed header |
| Heartbeat | A signed batch with `count = 0`, sent periodically so silence is detectable |
| Agent | Endpoint service (`cmd/agent`) |
| Verifier | SIEM-side service (`cmd/verifier`) |
| Receiver | HTTPS endpoint on the SIEM host that accepts batches (part of the verifier binary or a sibling) |

## 3. Cryptographic primitives

| Purpose | Primitive | Go package |
|---|---|---|
| Hashing | SHA-256 | `crypto/sha256` |
| Signatures | Ed25519 (pure, RFC 8032) | `crypto/ed25519` |
| Constant-time compare | | `crypto/subtle` |
| Randomness (key generation only) | | `crypto/rand` |

Why Ed25519: deterministic signatures (no nonce-reuse failure mode), small keys and signatures, fast verification, and a vetted stdlib implementation.
Why SHA-256: standard, collision-resistant, in stdlib. Hash chain security reduces to collision and second-preimage resistance.

## 4. Canonical encoding (the bytes that are hashed and signed)

Everything hashed or signed uses this encoding. **Never** hash `encoding/json` output.

Why not JSON: Go's encoder HTML-escapes `<`, `>`, `&`, orders struct fields by declaration, replaces invalid UTF-8 with U+FFFD, and has float quirks. Log lines routinely contain all of these. A length-prefixed binary format is unambiguous by construction (no delimiter injection) and trivial to implement identically in any language.

### 4.1 Primitives

| Name | Encoding |
|---|---|
| `u8` | 1 byte |
| `u64` | 8 bytes, big-endian |
| `i64` | 8 bytes, big-endian, two's complement |
| `fixed32` | exactly 32 raw bytes (hashes), no length prefix |
| `bytes` | `u32` big-endian length, then the raw bytes |
| `string` | `bytes` of the UTF-8 string |

Rules:
- Lengths must fit in `uint32`; the encoder returns an error (never silently truncates or wraps) if `len(x) > math.MaxUint32`.
- Fields are written in the fixed order given below. No optional fields, no reordering.
- Every structure begins with an ASCII **domain separation prefix** ending in `\x00`, so bytes valid for one purpose can never be reinterpreted for another.
- Timestamps are `i64` Unix nanoseconds UTC. No textual time formats are ever hashed.
- The raw log line is `bytes`, not `string`: logs may contain invalid UTF-8 and must round-trip exactly.

### 4.2 Domain prefixes

```
"tamperlog/genesis/v1\x00"       chain genesis
"tamperlog/entry/v1\x00"         entry hash
"tamperlog/batch/v1\x00"         batch header (hashed and signed)
"tamperlog/batchgenesis/v1\x00"  batch-chain genesis
```

## 5. Entry hash chain

```
h_0 = SHA256( "tamperlog/genesis/v1\x00" || string(agent_id) )

h_i = SHA256( "tamperlog/entry/v1\x00"
              || fixed32(h_{i-1})
              || u64(seq)            // starts at 1, increments by exactly 1
              || i64(timestamp_ns)
              || string(agent_id)
              || string(source)      // e.g. "/var/log/auth.log"
              || bytes(raw) )
```

Each entry stores `prev_hash = h_{i-1}` and `hash = h_i`. The verifier never trusts stored hashes: it recomputes `h_i` from fields and compares.

Binding `agent_id` into both genesis and every entry prevents splicing entries from another agent's chain.

### 5.1 Known-answer vector (generated from this spec with an independent implementation)

Inputs: `agent_id = "agent-01"`, `seq = 1`, `timestamp_ns = 1700000000000000000`, `source = "/var/log/auth.log"`, `raw = "Dec  8 10:00:01 host sshd[1]: Accepted publickey for alice"` (note two spaces after "Dec").

```
h_0 = c07b58d89fa14508feba15608bcf3b3984a7a0dd77bb16e8061bdb86cadc9805
```

The Go test must reproduce `h_1` exactly from the preimage below:

```
preimage = 74616d7065726c6f672f656e7472792f763100c07b58d89fa14508feba15608bcf3b3984a7a0dd77bb16e8061bdb86cadc9805000000000000000117979cfe362a0000000000086167656e742d3031000000112f7661722f6c6f672f617574682e6c6f670000003a4465632020382031303a30303a303120686f737420737368645b315d3a204163636570746564207075626c69636b657920666f7220616c696365

h_1      = 197afa34663072a11ad4882df19d48cf1fe264d4e083d2e16057be7e26e7363e

batch-chain genesis (agent-01)
         = 00d4283cb8036d1f6935900c81b137fd5a1dfd336b76bca375f4ccea7fe45a10
```

## 6. Batches and signatures

### 6.1 Batch header (canonical bytes = the signed bytes)

```
header_bytes =
    "tamperlog/batch/v1\x00"
 || u8(kind)                 // 0 = data, 1 = heartbeat
 || string(agent_id)
 || string(key_id)           // which public key verifies this (enables rotation)
 || u64(batch_id)            // starts at 1, increments by exactly 1
 || u64(first_seq)
 || u64(last_seq)
 || u64(count)
 || fixed32(first_prev_hash) // h_{first_seq - 1}
 || fixed32(last_hash)       // h_{last_seq}
 || fixed32(prev_batch_hash)
 || i64(created_ns)

signature  = Ed25519.Sign(priv, header_bytes)
batch_hash = SHA256(header_bytes)
```

- `prev_batch_hash` of batch 1 = `SHA256("tamperlog/batchgenesis/v1\x00" || string(agent_id))`.
- For batch n > 1, `prev_batch_hash = batch_hash` of batch n-1. This chains batches so a dropped batch is detectable even if all remaining batches individually verify.
- **Heartbeat**: `kind = 1`, `count = 0`, `first_seq = next_seq`, `last_seq = next_seq - 1` (valid because seq starts at 1), `first_prev_hash = last_hash = current chain head`. Heartbeats consume a `batch_id`, so a deleted heartbeat is also a `BATCH_GAP`.
- `created_ns` is signed, so an attacker cannot replay an old heartbeat to hide recent truncation.

Why the header alone is enough to authenticate all entries: `last_hash` transitively commits to every entry back to genesis, and `count` + `first_seq` + `last_seq` pin the range. Signing per entry would be slower and gives nothing extra.

### 6.2 Invariants a valid batch must satisfy

1. `count == last_seq - first_seq + 1` and `len(entries) == count` (heartbeat: `count == 0`, `entries` empty).
2. Entries have seq `first_seq, first_seq+1, ..., last_seq`, each exactly once.
3. `entries[0].prev_hash == first_prev_hash`.
4. For each entry: recomputed hash equals stored hash; `entries[i].prev_hash == entries[i-1].hash`.
5. Recomputed hash of the last entry equals `header.last_hash`.
6. Signature valid under the pinned public key for `(agent_id, key_id)`.

## 7. Wire format (JSON) and transport

JSON is used only for transport and storage. The verifier re-derives canonical bytes from parsed fields, never from the JSON text.

```json
POST /v1/batches
{
  "header": {
    "version": 1, "kind": 0,
    "agent_id": "agent-01", "key_id": "k1",
    "batch_id": 7, "first_seq": 601, "last_seq": 700, "count": 100,
    "first_prev_hash": "<hex64>", "last_hash": "<hex64>",
    "prev_batch_hash": "<hex64>", "created_ns": 1700000000000000000
  },
  "signature": "<base64>",
  "entries": [
    { "seq": 601, "timestamp_ns": 1700000000000000000,
      "source": "/var/log/auth.log",
      "raw_b64": "<base64 of raw bytes>",
      "prev_hash": "<hex64>", "hash": "<hex64>" }
  ]
}
```

- `raw` is **base64** on the wire so arbitrary bytes survive JSON. A human-readable `raw_text` copy may be added for Wazuh rules, but it is never used for verification.
- Hashes are lowercase hex; signatures standard base64. Parsers reject wrong lengths, uppercase hex, unknown `version`, and `json.Decoder.DisallowUnknownFields` is enabled.
- TLS 1.3 minimum (`tls.Config.MinVersion`), certificate verification always on, CA pinned to the lab CA. mTLS optional **[DECISION]**.
- **TLS is not the trust anchor.** The signature is. TLS only protects against casual in-transit tampering and eavesdropping.
- Server limits: `http.MaxBytesReader` (e.g. 8 MiB), per-request timeouts, max entries per batch (e.g. 1000).
- **Idempotency**: key is `(agent_id, batch_id)`. A resend with identical `batch_hash` returns `200` with the original ack; a *different* batch under the same key returns `409` and raises an alert (fork attempt or bug).
- Ack: `{ "batch_id": 7, "batch_hash": "<hex64>" }`. The agent deletes a spooled batch only after a matching ack.

## 8. Agent behavior and crash consistency

State persisted atomically (write temp file, `fsync`, `rename`, `fsync` dir) in a state file:

```
next_seq, chain_head_hash, next_batch_id, prev_batch_hash,
per-file: { path, inode, offset }
```

Ordering rules (prevent forks, gaps, and duplicates after a crash):
1. Read complete lines only (hold partial lines until `\n`).
2. Assign `seq` and compute hashes in a **single goroutine** that owns the chain head. **[DECISION]** one chain per agent (simple, global order, recommended) vs one chain per file (less contention, but needs a cross-file truncation story).
3. Write the signed batch to an on-disk **spool** and `fsync` *before* advancing file offsets and chain state.
4. Send from the spool; delete after ack.
5. On restart, resend any spooled batches first (idempotent), then resume tailing from persisted offsets.

Tailer must handle rotation (inode change), copytruncate (size shrink: log it as an observable event and chain a marker entry), and missing files.
Lines longer than `MaxLineBytes` (1 MiB) are replaced by a marker entry `[OVERSIZE n bytes sha256=<hex>]`, so the omission is itself chained and visible.
An attacker with root can edit the agent state file. The effect is a fork or gap, which the verifier detects (`SEQ_GAP`, `SEQ_DUPLICATE`, `CHAIN_BREAK`).

## 9. Verifier algorithm

Fail closed: any parse error, missing field, or unexpected condition is a failure, never a skip.

For each agent in the pinned allowlist, over the complete receiver archive in the current implementation (a bounded indexer window with `search_after` pagination remains a future scaling option):

```
1. Load entries and batch headers; group by agent_id.
2. UNKNOWN_AGENT   if agent_id or key_id not in allowlist.
3. For each header in batch_id order:
   a. Re-encode header_bytes from parsed fields; Ed25519.Verify.   -> BAD_SIGNATURE
   b. batch_id == previous + 1; prev_batch_hash == previous batch_hash.   -> BATCH_GAP
   c. first_seq == previous last_seq + 1 (and first_prev_hash == previous last_hash).
        seq mismatch -> SEQ_GAP; hash mismatch -> CHAIN_BREAK
4. For each data batch, fetch its entries by (agent_id, seq range):
   a. Missing seq in range -> SEQ_GAP. Same seq present more than once -> SEQ_DUPLICATE.
   b. Recompute each hash from canonical fields; != stored hash -> HASH_MISMATCH.
   c. entry.prev_hash != previous entry hash -> CHAIN_BREAK.
   d. Recomputed last hash != header.last_hash -> HASH_MISMATCH (scope=batch).
5. TRUNCATION if now - latest verified created_ns > heartbeat_interval * K  (K = 3 suggested).
6. Persist the high-water mark (agent_id, last verified batch_id, batch_hash) on the verifier host.
   Next run: if a previously verified batch is no longer retrievable -> BATCH_GAP (rollback).
```

Check order matters: signature is verified **before** the header's fields are used for any other decision.
Verify hashes with `subtle.ConstantTimeCompare`. Verify signatures only with `ed25519.Verify`.
Each failure is a typed `*VerifyError{Kind, AgentID, BatchID, Seq, Detail}`. Use `errors.As` in callers and tests.
Every failure produces one JSON alert line (see section 12) **and** a structured slog event.

### 9.1 Implemented ingestion path

The brief showed `Agent -> HTTPS POST -> Wazuh API -> OpenSearch`, but Wazuh's server API is not a generic log-ingest endpoint. The implementation uses **path A**:

- The Receiver writes each accepted batch as one JSON line to `batches.jsonl` and synchronizes it before acknowledgement.
- Wazuh `logcollector` monitors that archive and the verifier's `alerts.json` file.
- The verifier reads the receiver archive directly, groups it by agent, and sorts by batch ID.

This provides a supported, testable pipeline without inventing Wazuh API endpoints. It does **not** yet compare the OpenSearch-indexed copy independently. A future OpenSearch source must inspect real indexed documents and preserve every field needed to re-derive canonical bytes (`raw_b64`, `timestamp_ns`, `source`, `agent_id`, `seq`, hashes, header fields, and `signature`).

## 10. Detection matrix

| Attack | Where | Detected by | FailureKind | Notes |
|---|---|---|---|---|
| Modify one entry | Endpoint / transit / index | Recomputed hash differs from stored | `HASH_MISMATCH` | |
| Modify entry and recompute all later stored hashes | Index | Recomputed last hash differs from signed `last_hash` | `HASH_MISMATCH` (batch) | Attacker cannot re-sign without the key |
| Modify entry, recompute hashes, and edit header | Index | Signature fails | `BAD_SIGNATURE` | |
| Delete a middle entry | Any | Missing seq | `SEQ_GAP` | Also breaks the hash link |
| Delete the last entries of a batch | Any | `count` / `last_seq` mismatch | `SEQ_GAP` | |
| Delete a whole batch in the middle | Any | `batch_id` / `prev_batch_hash` mismatch | `BATCH_GAP` | |
| Delete the **newest** batches or entries | Any | Heartbeat staleness; high-water mark | `TRUNCATION` / `BATCH_GAP` | Chain alone cannot detect this. See section 11 |
| Kill the agent, then tamper | Endpoint | Heartbeats stop | `TRUNCATION` | Detects absence only |
| Swap entry order (change seq) | Any | Seq is hashed | `HASH_MISMATCH` | Verifier sorts by seq, so *storage order* is not security-relevant |
| Reorder entries inside a batch | Transit | Stored `prev_hash` linkage fails | `CHAIN_BREAK` | |
| Duplicate an entry | Index | Same seq twice | `SEQ_DUPLICATE` | Conflicting duplicates also indicate a fork |
| Insert a forged entry | Any | Hash, seq, or link fails | `HASH_MISMATCH` / `SEQ_DUPLICATE` / `CHAIN_BREAK` | |
| Replay an old batch | Transit / index | Receiver idempotency; verifier duplicate seq | `SEQ_DUPLICATE` | Receiver returns 409 on conflicting content |
| Splice entries or batches from another agent | Any | `agent_id` bound into hashes and header | `HASH_MISMATCH` / `BAD_SIGNATURE` | |
| Forge signature / wrong key | Any | `ed25519.Verify` fails | `BAD_SIGNATURE` | |
| Unknown agent or key | Any | Not in allowlist | `UNKNOWN_AGENT` | |

**Not detectable (state in the report):** lines removed before the agent read them; fabricated entries signed with a stolen key; tampering with the verifier host, its allowlist, or its high-water-mark file; denial of service against the verifier.

## 11. Tail truncation

A hash chain proves what is *present* is consistent. It cannot prove nothing was cut off the end. Mitigations, in order of strength:

1. **Signed heartbeats** (in this design): the verifier flags silence longer than `K * interval`. Residual risk: an attacker can delete entries logged since the last heartbeat before the next one is signed, *only if they also control the agent*. Keep the interval short (e.g. 10 s).
2. **Verifier high-water mark**: persisted on the SIEM host, so rolling back already-verified data is detected.
3. **External anchor (recommended extension)**: periodically send `(agent_id, batch_id, batch_hash)` to a second location the endpoint attacker cannot write (separate host, syslog, or a public timestamping service). **[DECISION]** whether this is in scope.

## 12. Key management

- One Ed25519 key pair per agent, generated with `ed25519.GenerateKey(crypto/rand)` by `cmd/agent keygen`.
- Private key: file mode `0600` owned by the agent user. The agent **refuses to start** otherwise.
- Verifier holds a pinned allowlist `{agent_id, key_id, public_key}` loaded from a root-owned config file. **[DECISION]** pinned (recommended) vs trust-on-first-use.
- Rotation: new `key_id`, both keys accepted for a window; a header's `key_id` selects the key. Old signatures remain valid forever.
- Keys never appear in logs, errors, `%v` output, or the repository. Lab keys for demos only.

## 13. Alert format for Wazuh

The verifier appends one JSON object per line to `/var/log/tamperlog/alerts.json` (opened with `O_APPEND|O_WRONLY|O_CREATE`, mode `0640`).

```json
{"tamperlog":{"event":"verification_failed","kind":"SEQ_GAP",
 "agent_id":"agent-01","batch_id":7,"seq":640,
 "detail":"expected seq 640, found 641","detected_ns":1700000100000000000,
 "rule_id":"100001","level":15}}
```

Provide `wazuh/decoders/tamper-evidence.xml` and `wazuh/rules/tamper-evidence.xml` (level 15, optional MITRE T1070 mapping) and verify with `/var/ossec/bin/wazuh-logtest`. Field names above must match the decoder; field names for any future indexer reader must come from real documents.

## 14. Observability

`log/slog` JSON handler. Required events (log hashes and IDs, never key material or full raw lines at info level):

`entry_chained`, `batch_signed`, `batch_spooled`, `http_sent`, `http_acked`, `http_received`, `batch_accepted`, `batch_rejected`, `signature_verified`, `signature_failed`, `verify_run_started`, `verify_run_finished`, `alert_injected`.

Common fields: `component`, `agent_id`, `batch_id`, `seq`, `hash` (hex), `duration_ms`, `err`.

## 15. Go type sketches

```go
// package canonical
type Encoder struct{ buf []byte }
func (e *Encoder) Prefix(domain string)
func (e *Encoder) U8(v uint8)
func (e *Encoder) U64(v uint64)
func (e *Encoder) I64(v int64)
func (e *Encoder) Fixed32(h [32]byte)
func (e *Encoder) Bytes(b []byte) error   // errors if len > MaxUint32
func (e *Encoder) String(s string) error
func (e *Encoder) Sum() []byte

// package chain
type Hash [32]byte

type Entry struct {
    AgentID     string
    Seq         uint64
    TimestampNs int64
    Source      string
    Raw         []byte
    PrevHash    Hash
    Hash        Hash
}

func Genesis(agentID string) Hash
func ComputeHash(prev Hash, e Entry) (Hash, error) // ignores e.PrevHash/e.Hash fields

// package batch
type Kind uint8
const (KindData Kind = 0; KindHeartbeat Kind = 1)

type Header struct {
    Kind          Kind
    AgentID       string
    KeyID         string
    BatchID       uint64
    FirstSeq      uint64
    LastSeq       uint64
    Count         uint64
    FirstPrevHash chain.Hash
    LastHash      chain.Hash
    PrevBatchHash chain.Hash
    CreatedNs     int64
}

func (h Header) CanonicalBytes() ([]byte, error)
func (h Header) Hash() (chain.Hash, error)

type Signed struct {
    Header    Header
    Signature []byte // 64 bytes
    Entries   []chain.Entry
}

// package verify
type FailureKind string
const (
    HashMismatch FailureKind = "HASH_MISMATCH"
    ChainBreak   FailureKind = "CHAIN_BREAK"
    SeqGap       FailureKind = "SEQ_GAP"
    SeqDuplicate FailureKind = "SEQ_DUPLICATE"
    BadSignature FailureKind = "BAD_SIGNATURE"
    BatchGap     FailureKind = "BATCH_GAP"
    Truncation   FailureKind = "TRUNCATION"
    UnknownAgent FailureKind = "UNKNOWN_AGENT"
)
type VerifyError struct {
    Kind    FailureKind
    AgentID string
    BatchID uint64
    Seq     uint64
    Detail  string
}
func (e *VerifyError) Error() string
```

## 16. Test requirements derived from this spec

- Known-answer: reproduce `h_0`, `h_1`, and batch genesis from section 5.1 exactly.
- Tamper tests: one per row of the section 10 matrix, asserting the specific `FailureKind`.
- Fuzz: `FuzzCanonical` (no panics, deterministic output, injective: distinct field tuples give distinct bytes), `FuzzParseBatch` (malformed input never panics and never verifies).
- Property: flipping any single byte of a signed batch (header, signature, or any entry field) makes verification fail.
- Crash tests: kill the agent between spool-write and ack, restart, confirm no gap, no fork, no duplicate.
- End to end: agent -> `httptest` receiver -> tamper step -> verifier, for modify, delete, reorder, and truncate.

## 17. Decisions and remaining extensions

- [x] One chain per agent (section 8)
- [x] Ingestion path A with receiver archive (section 9.1)
- [ ] mTLS on the transport (optional; server TLS is implemented)
- [x] Pinned keys rather than trust-on-first-use (section 12)
- [ ] External anchor (section 11)
- [x] Configurable heartbeat interval and staleness factor, defaulting to 10 seconds and `K = 3`
- [ ] Direct OpenSearch source/comparison
- [ ] Complete protocol fuzz/property suite and larger-scale pagination
