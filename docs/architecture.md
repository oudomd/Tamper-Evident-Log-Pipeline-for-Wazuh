# Tamper-Evident Log Pipeline — Project Brief

## Project Description

The **Tamper-Evident Log Pipeline** is a cybersecurity system that mathematically proves security logs have not been altered by attackers. It addresses a critical blind spot in traditional SIEM solutions: when attackers compromise a system, they often delete or modify logs to cover their tracks, and existing tools cannot reliably detect this.

The system works by attaching cryptographic proof to every log entry as it is generated. Each log is linked to the previous one through a hash chain (similar to blockchain technology), and batches of logs are digitally signed. If any log is deleted, modified, or reordered — whether on the endpoint, during transmission, or inside the SIEM database — the cryptographic verification fails and a critical alert is raised.

Rather than building a custom SIEM, the project integrates with **Wazuh**, an industry-standard open-source SIEM, adding the missing tamper-evidence capability on top of existing infrastructure.

## What the System Does

- **Agent Service** (runs on the monitored endpoint): watches real log files, builds a cryptographic chain of evidence, signs batches, and forwards them to the SIEM
- **Verifier Service** (runs on the SIEM server): periodically re-validates the stored logs using cryptography, and injects alerts back into the SIEM when tampering is detected
- **Full Observability**: every cryptographic operation and component interaction is logged and visible, making the system transparent and educational

## High-Level Architecture

```
Endpoint VM                          Wazuh SIEM Server
┌───────────────┐                   ┌──────────────────────┐
│  Log Files    │                   │                      │
│  (auth, web)  │                   │   Wazuh API          │
│       │       │                   │      ↓               │
│       ▼       │    HTTPS POST     │   OpenSearch         │
│    Agent      │ ────────────────▶ │      ↑               │
│  (tail+chain  │                   │   Verifier           │
│   +sign+send) │                   │      ↓               │
└───────────────┘                   │   CRITICAL Alert     │
                                    │      ↓               │
                                    │   Dashboard          │
                                    └──────────────────────┘
```

