#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
GO=${GO:-go}
TMP=$(mktemp -d)
RECEIVER_PID=""
AGENT_PID=""
VERIFIER_PID=""

cleanup() {
  for pid in "$AGENT_PID" "$VERIFIER_PID" "$RECEIVER_PID"; do
    if [[ -n "$pid" ]]; then
      kill "$pid" 2>/dev/null || true
    fi
  done
  wait 2>/dev/null || true
  rm -rf "$TMP"
}
trap cleanup EXIT

PORT=$(python3 - <<'PY'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
)

mkdir -p "$TMP/bin"
"$GO" build -o "$TMP/bin/receiver" "$ROOT/cmd/receiver"
"$GO" build -o "$TMP/bin/agent" "$ROOT/cmd/agent"
"$GO" build -o "$TMP/bin/verifier" "$ROOT/cmd/verifier"

"$TMP/bin/agent" -generate-key -key-path "$TMP/agent.key"
"$TMP/bin/receiver" \
  -listen "127.0.0.1:$PORT" \
  -archive-file "$TMP/batches.jsonl" \
  -token smoke-token >"$TMP/receiver.log" 2>&1 &
RECEIVER_PID=$!

for _ in {1..50}; do
  if curl -fsS "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1; then
    break
  fi
  sleep 0.1
done
curl -fsS "http://127.0.0.1:$PORT/healthz" >/dev/null

printf 'accepted login alice\naccepted login bob\n' >"$TMP/application.log"
"$TMP/bin/agent" \
  -receiver-url "http://127.0.0.1:$PORT" \
  -receiver-token smoke-token \
  -agent-id agent-01 \
  -key-path "$TMP/agent.key" \
  -state-path "$TMP/agent-state.json" \
  -spool-dir "$TMP/spool" \
  -log-paths "$TMP/application.log" \
  -max-entries 1 \
  -max-age 200ms \
  -heartbeat 1s >"$TMP/agent.log" 2>&1 &
AGENT_PID=$!

"$TMP/bin/verifier" \
  -archive-file "$TMP/batches.jsonl" \
  -alert-file "$TMP/alerts.jsonl" \
  -state-file "$TMP/verifier-state.json" \
  -public-key "$TMP/agent.key.pub" \
  -agent-id agent-01 \
  -interval 200ms \
  -heartbeat 1s \
  -truncation-factor 10 >"$TMP/verifier.log" 2>&1 &
VERIFIER_PID=$!

for _ in {1..100}; do
  if [[ -f "$TMP/verifier-state.json" ]] && grep -q '"batch_id": 2' "$TMP/verifier-state.json"; then
    break
  fi
  sleep 0.1
done
grep -q '"batch_id": 2' "$TMP/verifier-state.json"

kill "$AGENT_PID"
wait "$AGENT_PID"
AGENT_PID=""

python3 - "$TMP/batches.jsonl" <<'PY'
import base64, json, sys
path = sys.argv[1]
with open(path, "r", encoding="utf-8") as f:
    docs = [json.loads(line) for line in f if line.strip()]
assert len(docs) >= 2, len(docs)
raw = base64.b64decode(docs[1]["entries"][0]["raw_b64"])
docs[1]["entries"][0]["raw_b64"] = base64.b64encode(b"TAMPERED: " + raw).decode()
with open(path, "w", encoding="utf-8") as f:
    for doc in docs:
        f.write(json.dumps(doc, separators=(",", ":")) + "\n")
PY

for _ in {1..100}; do
  if [[ -f "$TMP/alerts.jsonl" ]] && grep -q '"kind":"HASH_MISMATCH"' "$TMP/alerts.jsonl"; then
    break
  fi
  sleep 0.1
done
grep -q '"kind":"HASH_MISMATCH"' "$TMP/alerts.jsonl"
grep -q '"tamperlog"' "$TMP/alerts.jsonl"

echo "Smoke test passed: two batches verified and stored tampering alerted."
