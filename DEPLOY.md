# Deployment Guide for Class Project

## Quick Start (Single Machine Demo)

### 1. Build Binaries
```bash
make build
# Creates dist/agent and dist/verifier
```

### 2. Generate Keys
```bash
# On endpoint (agent)
./dist/agent -generate-key -key-path ./agent.key

# Copy public key to verifier machine
scp agent.key.pub user@verifier-host:~/
```

### 3. Configure Wazuh Manager
```bash
# On Wazuh manager, copy decoder and rules
sudo cp wazuh/decoders/tamper-evidence.xml /var/ossec/etc/decoders/
sudo cp wazuh/rules/tamper-evidence.xml /var/ossec/etc/rules/
sudo systemctl restart wazuh-manager
```

### 4. Run Agent (on endpoint)
```bash
export WAZUH_API_URL="https://wazuh-manager:55000"
export WAZUH_API_KEY="your-api-key"
export AGENT_ID="endpoint-01"
export KEY_PATH="./agent.key"
export LOG_PATHS="/var/log/auth.log,/var/log/syslog"

./dist/agent
```

### 5. Run Verifier (on SIEM server)
```bash
export WAZUH_API_URL="https://wazuh-manager:55000"
export WAZUH_API_KEY="your-api-key"
export ALERT_FILE="/var/ossec/logs/alerts/alerts.json"
export PUBLIC_KEY_PATH="./agent.key.pub"

./dist/verifier
```

Or use config file:
```yaml
# verifier.yaml
wazuh_api_url: "https://wazuh-manager:55000"
wazuh_api_key: "your-api-key"
alert_file: "/var/ossec/logs/alerts/alerts.json"
interval: "30s"
lookback: "1h"
allowlist:
  - agent_id: "endpoint-01"
    key_id: "k1"
    public_key_pem: "./agent.key.pub"
    valid_from: "2024-01-01T00:00:00Z"
    valid_to: "2025-12-31T23:59:59Z"
```

```bash
./dist/verifier -config verifier.yaml
```

## Verification

### Check Agent Logs
```
Sent batch 1 with 100 entries (up to sequence 100)
Sent heartbeat batch 2
Sent batch 3 with 50 entries (up to sequence 150)
```

### Check Verifier Logs
```
verification passed agent=endpoint-01 batch_id=1 entries=100
verification passed agent=endpoint-01 batch_id=2 entries=0
verification passed agent=endpoint-01 batch_id=3 entries=50
```

### Trigger Tamper Alert
```bash
# On endpoint, modify a log file that agent already sent
sed -i 's/original/tampered/' /var/log/auth.log

# Verifier will detect on next cycle:
verification failed agent=endpoint-01 batch_id=5 failures=[{HASH_MISMATCH ...}]
injected CRITICAL alert agent=endpoint-01 kind=HASH_MISMATCH
```

### Check Wazuh Dashboard
- Alerts → Filter by rule group "tamper-evidence"
- Should see level 15 alerts with MITRE tags T1565.001, T1070.004

## Systemd Service Files

### Agent (/etc/systemd/system/tamper-agent.service)
```ini
[Unit]
Description=Tamper-Evident Log Agent
After=network.target

[Service]
Type=simple
EnvironmentFile=/etc/tamper-agent/env
ExecStart=/usr/local/bin/tamper-agent
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

### Verifier (/etc/systemd/system/tamper-verifier.service)
```ini
[Unit]
Description=Tamper-Evident Log Verifier
After=network.target

[Service]
Type=simple
EnvironmentFile=/etc/tamper-verifier/env
ExecStart=/usr/local/bin/tamper-verifier
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

## Environment Files

### /etc/tamper-agent/env
```bash
WAZUH_API_URL=https://wazuh-manager:55000
WAZUH_API_KEY=your-api-key
AGENT_ID=endpoint-01
KEY_PATH=/etc/tamper-agent/agent.key
LOG_PATHS=/var/log/auth.log,/var/log/syslog
SPOOL_DIR=/var/lib/tamper-agent/spool
```

### /etc/tamper-verifier/env
```bash
WAZUH_API_URL=https://wazuh-manager:55000
WAZUH_API_KEY=your-api-key
ALERT_FILE=/var/ossec/logs/alerts/alerts.json
VERIFIER_INTERVAL=30s
VERIFIER_LOOKBACK=1h
PUBLIC_KEY_PATH=/etc/tamper-verifier/agent.key.pub
```

## Troubleshooting

| Issue | Fix |
|-------|-----|
| Agent: "failed to send batch" | Check Wazuh API URL/key, firewall |
| Verifier: "fetch batches failed" | Check OpenSearch index pattern matches |
| Verifier: "UNKNOWN_AGENT" | Add agent to allowlist with correct public key |
| Alerts not showing in Wazuh | Restart wazuh-manager after adding decoder/rules |

## Architecture

```
┌─────────────┐     HTTPS      ┌─────────────┐     Internal      ┌─────────────┐
│   Endpoint  │ ─────────────► │ Wazuh Manager │ ──────────────► │  OpenSearch │
│   (agent)   │   POST batch   │  (API + LS)   │   Index batch   │  (storage)  │
└─────────────┘                └─────────────┘                 └─────────────┘
                                              ▲
                                              │ Query batches
                                              ▼
                                    ┌─────────────────┐
                                    │   Verifier      │
                                    │  (verifies +    │
                                    │   alerts)       │
                                    └────────┬────────┘
                                             │ Inject CRITICAL alert
                                             ▼
                                    ┌─────────────────┐
                                    │  Wazuh Log      │
                                    │  Collector      │
                                    │  (alerts.json)  │
                                    └─────────────────┘
```

## Key Files

| File | Purpose |
|------|---------|
| `dist/agent` | Endpoint binary |
| `dist/verifier` | SIEM verifier binary |
| `wazuh/decoders/tamper-evidence.xml` | Wazuh JSON decoder |
| `wazuh/rules/tamper-evidence.xml` | Wazuh rules (level 15) |
| `docs/threat-model.md` | Security documentation |