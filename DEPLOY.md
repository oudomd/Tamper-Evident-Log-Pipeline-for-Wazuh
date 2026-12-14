# Deployment Guide

This guide deploys the agent on a monitored endpoint and the receiver/verifier on the Wazuh Manager host. The current verifier authenticates the receiver archive; Wazuh Logcollector monitors that archive and the verifier's alert file.

## 1. Build and install

Requires Go 1.22 or newer:

```bash
make test
make build
sudo install -m 0755 dist/agent /usr/local/bin/tamper-agent
sudo install -m 0755 dist/receiver /usr/local/bin/tamper-receiver
sudo install -m 0755 dist/verifier /usr/local/bin/tamper-verifier
```

Create service accounts and directories on the appropriate hosts:

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin tamperlog
sudo install -d -o tamperlog -g tamperlog -m 0700 /var/lib/tamper-agent
sudo install -d -o tamperlog -g tamperlog -m 0700 /var/lib/tamperlog
sudo install -d -o root -g wazuh -m 0750 /var/log/tamperlog
```

Grant the agent read access to its configured log files and the receiver/verifier access to `/var/log/tamperlog`. Do not run all services as root merely to simplify permissions.

## 2. Generate and distribute keys

On the endpoint:

```bash
sudo -u tamperlog /usr/local/bin/tamper-agent \
  -generate-key -key-path /var/lib/tamper-agent/agent.key
```

This creates:

- `/var/lib/tamper-agent/agent.key`: Ed25519 private key, required mode `0600`
- `/var/lib/tamper-agent/agent.key.pub`: public key for the verifier

Copy only the `.pub` file to the verifier host, for example `/etc/tamperlog/agent-01.pub`. Never copy the private key into the repository, verifier configuration, or logs.

## 3. Configure the receiver

Create `/etc/tamperlog/receiver.env`:

```ini
RECEIVER_TOKEN=replace-with-a-long-random-token
```

Run:

```bash
/usr/local/bin/tamper-receiver \
  -listen 0.0.0.0:8080 \
  -archive-file /var/log/tamperlog/batches.jsonl
```

The receiver reads `RECEIVER_TOKEN` from its environment. For direct TLS, add:

```bash
-tls-cert /etc/tamperlog/receiver.crt -tls-key /etc/tamperlog/receiver.key
```

Alternatively, terminate TLS at an authenticated reverse proxy and expose the receiver only on localhost. Health check: `GET /healthz`; ingestion: `POST /v1/batches`.

## 4. Configure the agent

Create `/etc/tamper-agent/env`:

```ini
RECEIVER_URL=https://wazuh-manager.example:8080
RECEIVER_TOKEN=replace-with-a-long-random-token
AGENT_ID=agent-01
KEY_PATH=/var/lib/tamper-agent/agent.key
STATE_PATH=/var/lib/tamper-agent/state.json
SPOOL_DIR=/var/lib/tamper-agent/spool
LOG_PATHS=/var/log/auth.log,/var/log/syslog
START_AT=end
```

Run:

```bash
/usr/local/bin/tamper-agent
```

Important flags:

- `-max-entries 100`: data-batch size threshold
- `-max-age 30s`: oldest unbatched-entry age threshold
- `-heartbeat 10s`: signed heartbeat interval
- `-max-line-bytes 1048576`: longer lines become chained hash markers
- `-start-at end`: ignore preexisting content on a new cursor; recovered cursors still take precedence

## 5. Configure the verifier

Install `examples/verifier.yaml` as `/etc/tamperlog/verifier.yaml` and adjust paths and public keys:

```yaml
archive_file: /var/log/tamperlog/batches.jsonl
alert_file: /var/log/tamperlog/alerts.json
state_file: /var/lib/tamperlog/verifier-state.json
interval: 5s
heartbeat: 10s
truncation_factor: 3
allowlist:
  - agent_id: agent-01
    key_id: k1
    public_key_pem: /etc/tamperlog/agent-01.pub
```

Run:

```bash
/usr/local/bin/tamper-verifier -config /etc/tamperlog/verifier.yaml
```

The verifier must be able to read the archive and public keys and write its alert/state files. Keep its state file on the trusted verifier host; it is required for rollback detection.

## 6. Configure Wazuh Manager

Install the decoder and rules:

```bash
sudo cp wazuh/decoders/tamper-evidence.xml /var/ossec/etc/decoders/
sudo cp wazuh/rules/tamper-evidence.xml /var/ossec/etc/rules/
```

Merge the two `localfile` blocks from `wazuh/logcollector.conf` into `/var/ossec/etc/ossec.conf`:

```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/log/tamperlog/batches.jsonl</location>
</localfile>
<localfile>
  <log_format>json</log_format>
  <location>/var/log/tamperlog/alerts.json</location>
</localfile>
```

Ensure Wazuh can read both files, then restart the manager:

```bash
sudo systemctl restart wazuh-manager
```

Validate the alert decoder and rules with your installed Wazuh version:

```bash
printf '%s\n' '{"tamperlog":{"event":"verification_failed","kind":"HASH_MISMATCH","agent_id":"agent-01","batch_id":2,"seq":4,"detail":"test alert","detected_ns":1700000000000000000,"rule_id":"100001","level":15}}' \
  | /var/ossec/bin/wazuh-logtest
```

The expected production alert is rule `100001` at level 15, with more specific child rules `100002`–`100009` for failure categories. Dashboard filters can use the `tamper-evidence` group or `tamper.reason` field.

## 7. Systemd units

### `/etc/systemd/system/tamper-receiver.service`

```ini
[Unit]
Description=Tamper-Evident Log Receiver
After=network.target

[Service]
Type=simple
User=tamperlog
Group=tamperlog
EnvironmentFile=/etc/tamperlog/receiver.env
ExecStart=/usr/local/bin/tamper-receiver -listen 0.0.0.0:8080 -archive-file /var/log/tamperlog/batches.jsonl
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=/var/log/tamperlog

[Install]
WantedBy=multi-user.target
```

### `/etc/systemd/system/tamper-agent.service`

```ini
[Unit]
Description=Tamper-Evident Log Agent
After=network.target

[Service]
Type=simple
User=tamperlog
Group=tamperlog
EnvironmentFile=/etc/tamper-agent/env
ExecStart=/usr/local/bin/tamper-agent
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=/var/lib/tamper-agent

[Install]
WantedBy=multi-user.target
```

The agent also needs read access to the log paths through supplementary groups or ACLs.

### `/etc/systemd/system/tamper-verifier.service`

```ini
[Unit]
Description=Tamper-Evident Log Verifier
After=network.target tamper-receiver.service

[Service]
Type=simple
User=tamperlog
Group=tamperlog
ExecStart=/usr/local/bin/tamper-verifier -config /etc/tamperlog/verifier.yaml
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=/var/log/tamperlog /var/lib/tamperlog

[Install]
WantedBy=multi-user.target
```

Enable the services on their respective hosts:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now tamper-receiver tamper-verifier  # SIEM host
sudo systemctl enable --now tamper-agent                     # endpoint
```

## 8. Acceptance test

1. Append a unique line to a monitored endpoint log.
2. Confirm an acknowledgement in the agent journal.
3. Confirm `verification passed` in the verifier journal.
4. Confirm the batch document is visible through Wazuh archives.
5. Stop the agent and modify a stored `raw_b64` value without recomputing its hash.
6. Confirm a `HASH_MISMATCH` level-15 Wazuh alert.
7. Restore the archive from a known-good copy before continuing.

## Operational limitations

- Direct OpenSearch comparison is not implemented; the verifier authenticates the receiver archive. OpenSearch-only edits are outside the current detection path.
- Pre-collection deletion/modification, future logs signed with a stolen key, verifier-host compromise, and denial of service are not solved by this system.
- Back up the verifier state and agent keys securely. Do not restore an agent state file to a different agent ID.
