# Tamper-Evident Log Pipeline for Wazuh

A Go 1.22 pipeline that makes post-collection log modification, deletion, replay, and reordering detectable using SHA-256 hash chains and Ed25519-signed batches.

## Services

- **Agent**: follows log files, durably spools entries and exact signed batches, and recovers after crashes or network outages.
- **Receiver**: accepts batches over HTTP, deduplicates retries, rejects conflicting batch IDs, and writes a synchronized JSONL archive.
- **Verifier**: validates signatures, entry chains, sequence continuity, batch continuity, and heartbeat freshness. It persists high-water marks and emits Wazuh-compatible critical alerts.
- **Wazuh integration**: Logcollector reads the receiver archive and verifier alert file; the supplied decoder and level-15 rules classify failures.

```text
Log files → Agent → HTTPS/HTTP → Receiver → batches.jsonl → Verifier
                                      │                      │
                                      └──── Wazuh Logcollector ┴── alerts.json → Wazuh rules
```

## Verify the project

With Go 1.22+, Python 3, and curl installed:

```bash
make test       # Unit and component tests
make test-race  # Same tests with Go's race detector
make vet        # Static checks
make smoke      # Real receiver + agent + verifier + tamper alert demo
```

The smoke test uses temporary files and a random local port. It sends two log entries, verifies both, modifies the stored second batch, and requires a `HASH_MISMATCH` alert.

## Build

```bash
make build
# Creates dist/agent, dist/receiver, and dist/verifier
```

## Manual single-machine demo

Run each service in a separate terminal from the repository root.

### 1. Generate a key pair

```bash
mkdir -p /tmp/tamperlog-demo
./dist/agent -generate-key -key-path /tmp/tamperlog-demo/agent.key
```

### 2. Start the receiver

```bash
./dist/receiver \
  -listen 127.0.0.1:8080 \
  -archive-file /tmp/tamperlog-demo/batches.jsonl \
  -token change-me
```

For HTTPS, also pass `-tls-cert` and `-tls-key`.

### 3. Start the agent

```bash
printf 'ssh login alice\nssh login bob\n' >/tmp/tamperlog-demo/application.log

./dist/agent \
  -receiver-url http://127.0.0.1:8080 \
  -receiver-token change-me \
  -agent-id agent-01 \
  -key-path /tmp/tamperlog-demo/agent.key \
  -state-path /tmp/tamperlog-demo/agent-state.json \
  -spool-dir /tmp/tamperlog-demo/spool \
  -log-paths /tmp/tamperlog-demo/application.log
```

The default `-start-at beginning` processes existing complete lines. Use `-start-at end` to follow only new lines. The private key must have mode `0600`.

### 4. Start the verifier

```bash
./dist/verifier \
  -archive-file /tmp/tamperlog-demo/batches.jsonl \
  -alert-file /tmp/tamperlog-demo/alerts.json \
  -state-file /tmp/tamperlog-demo/verifier-state.json \
  -public-key /tmp/tamperlog-demo/agent.key.pub \
  -agent-id agent-01
```

Append a line and watch it get acknowledged and verified:

```bash
printf 'sudo command executed\n' >>/tmp/tamperlog-demo/application.log
```

To test detection, stop the agent, change an `entries[].raw_b64` value in `batches.jsonl` without updating its stored hash, and wait for the verifier to append a `HASH_MISMATCH` event to `alerts.json`.

## Configuration

The agent supports flags and environment variables including `RECEIVER_URL`, `RECEIVER_TOKEN`, `AGENT_ID`, `KEY_PATH`, `STATE_PATH`, `SPOOL_DIR`, `LOG_PATHS`, and `START_AT`.

The verifier accepts `-config verifier.yaml`; see [`examples/verifier.yaml`](examples/verifier.yaml). Environment overrides include `ARCHIVE_FILE`, `ALERT_FILE`, `VERIFIER_STATE_FILE`, `VERIFIER_INTERVAL`, `HEARTBEAT_INTERVAL`, and `PUBLIC_KEY_PATH`.

See [`DEPLOY.md`](DEPLOY.md) for Wazuh installation and service deployment.

## Detection behavior

The verifier emits `HASH_MISMATCH`, `CHAIN_BREAK`, `SEQ_GAP`, `SEQ_DUPLICATE`, `BAD_SIGNATURE`, `BATCH_GAP`, `TRUNCATION`, or `UNKNOWN_AGENT`. The latest previously verified batch is revalidated each cycle, and its absence is treated as rollback.

The agent journals each line before processing and stores exact signed batch bytes before transmission. Receiver acknowledgements are checked against the batch ID and canonical header hash before agent state advances.

## Current scope and limitations

- The verifier reads the **receiver archive**, not OpenSearch. Wazuh Logcollector receives copies of the archive and alerts. A change made only inside OpenSearch, without changing the archive, is not currently checked.
- Do not rotate or delete the receiver archive without a checkpoint/retention protocol. A fresh verifier needs batch 1, and a restarted verifier needs its latest previously verified batch.
- Logs changed before the agent reads them cannot be detected.
- An attacker with the agent's private key can sign fabricated future logs.
- The system provides tamper evidence, not prevention, confidentiality, or availability.
- Use a bearer token and TLS (or an authenticated TLS reverse proxy) outside a trusted lab network.
- Validate the supplied decoder/rules with your Wazuh version using `wazuh-logtest` before production deployment.

The detailed protocol and threat model are in [`docs/design.md`](docs/design.md) and [`docs/threat-model.md`](docs/threat-model.md).
