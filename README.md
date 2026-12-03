# SOC Home Lab – Splunk + Wazuh

A self-built Security Operations Center lab: Wazuh detects threats on Windows and Linux endpoints, a Splunk Universal Forwarder ships every alert to Splunk Enterprise, and detections are investigated, tuned and visualised in Splunk dashboards. Everything runs in an isolated VirtualBox network.

> **For recruiters – in short:** I designed and built a 5-VM SOC environment, integrated Wazuh (HIDS/XDR) with Splunk (SIEM), wrote detection logic in SPL mapped to MITRE ATT&CK, configured automated response, and documented false-positive tuning and incident timelines.

## Skills demonstrated

- **SIEM engineering:** Splunk Enterprise install, indexes, receiving, Universal Forwarder, JSON index-time extraction
- **Detection engineering:** Wazuh rules, Splunk correlation searches (SPL), thresholds, MITRE ATT&CK mapping
- **Endpoint telemetry:** Wazuh agents, Sysmon (SwiftOnSecurity config), PowerShell Script Block Logging (Event ID 4104)
- **Incident response:** Wazuh Active Response (`firewall-drop`) with an analyst whitelist, incident timelines
- **Tuning:** duplicate log sources, free-text vs. field searches, compliance (SCA) noise
- **Linux & networking:** Ubuntu server administration, NetworkManager/netplan static IPs, isolated host-only networking

## Architecture

```mermaid
flowchart LR
    subgraph LAB["Isolated host-only network 10.77.0.0/24"]
        WIN["Windows 11 endpoint<br/>win · 10.77.0.30<br/>Wazuh agent + Sysmon + PS logging"]
        LNX["Ubuntu 24.04 endpoint<br/>linux · 10.77.0.40<br/>Wazuh agent"]
        KALI["Kali Linux<br/>kali · 10.77.0.50<br/>test activity"]
        WZ["Wazuh manager 4.14.11<br/>wazuh · 10.77.0.20<br/>alerts.json + Universal Forwarder"]
        SPL["Splunk Enterprise<br/>splunk · 10.77.0.10<br/>index wazuh-alerts"]
    end
    HOST["Analyst workstation<br/>Windows host · 10.77.0.1"]

    WIN -- "TCP 1514/1515" --> WZ
    LNX -- "TCP 1514/1515" --> WZ
    KALI -. "lab tests only" .-> LNX
    WZ -- "UF → TCP 9997" --> SPL
    HOST -- "Splunk Web :8000" --> SPL
```

| VM | OS | IP | RAM / vCPU | Role |
|---|---|---|---|---|
| `splunk` | Ubuntu 26.04 | 10.77.0.10 | 6 GB / 2 | Splunk Enterprise – search, dashboards |
| `wazuh` | Ubuntu 24.04 | 10.77.0.20 | 4 GB / 2 | Wazuh manager (manager only) + Splunk Universal Forwarder |
| `win` | Windows 11 | 10.77.0.30 | 4 GB / 2 | Endpoint: Wazuh agent, Sysmon, PowerShell 4104 logging |
| `linux` | Ubuntu 24.04 | 10.77.0.40 | 2 GB / 1 | Endpoint: Wazuh agent, SSH |
| `kali` | Kali Linux | 10.77.0.50 | 2 GB / 2 | Generates test activity inside the lab |

**Host:** Windows 11, 24 GB RAM, Oracle VirtualBox. Each VM has a NAT adapter (downloads only, disconnected during tests) and a host-only adapter for all lab traffic.

## Data pipeline

1. Wazuh agents send events to the manager (TCP 1514; enrollment on 1515).
2. The manager applies its ruleset and writes every alert to `/var/ossec/logs/alerts/alerts.json`.
3. The Splunk Universal Forwarder monitors that file, parses the JSON at index time, and sends it to Splunk on TCP 9997.
4. Splunk stores the alerts in the `wazuh-alerts` index, where they are searched and visualised.

![Agents reporting into Splunk](screenshots/01-agents-reporting.webp)

Configuration files: [`configs/`](configs)

| File | Where it lives |
|---|---|
| [`universal-forwarder/inputs.conf`](configs/universal-forwarder/inputs.conf) | Wazuh VM – what to read |
| [`universal-forwarder/outputs.conf`](configs/universal-forwarder/outputs.conf) | Wazuh VM – where to send |
| [`universal-forwarder/props.conf`](configs/universal-forwarder/props.conf) | Wazuh VM – JSON parsing |
| [`splunk/props.conf`](configs/splunk/props.conf) | Splunk VM – prevents duplicate fields |
| [`wazuh-manager/active-response.xml`](configs/wazuh-manager/active-response.xml) | Wazuh manager – automated block + whitelist |
| [`wazuh-agent-windows/eventchannels.xml`](configs/wazuh-agent-windows/eventchannels.xml) | Windows agent – Sysmon + PowerShell channels |
| [`wazuh-agent-linux/authlog-tuning.xml`](configs/wazuh-agent-linux/authlog-tuning.xml) | Linux agent – planned duplicate-source fix |

## Detection projects

| # | Project | MITRE ATT&CK | Status |
|---|---|---|---|
| 1 | [SSH Brute Force Detection & Active Response](detections/project1-ssh-brute-force/README.md) | T1110 | ✅ Complete |
| 2 | PowerShell & Sysmon Hunting | T1059.001 | ⏳ Planned |
| 3 | Persistence & File Integrity Monitoring | T1136.001, T1547.001 | ⏳ Planned |

### Project 1 highlights

- Two detection layers: Wazuh rule 5763 (8 failures / 120 s → automated `firewall-drop`) and a Splunk correlation search (3 failures / 2 min → analyst early warning)
- Found duplicate log collection that silently halved the brute-force threshold (fix planned: keep a single log source)
- Splunk Dashboard Studio dashboard: [JSON export](dashboards/project1-ssh-brute-force-dashboard.json) · [PDF](dashboards/project1-ssh-brute-force-dashboard.pdf)

## Repository layout

```
soc-home-lab/
├── configs/            Splunk, Universal Forwarder and Wazuh configuration
├── dashboards/         Splunk Dashboard Studio exports (JSON + PDF)
├── detections/         One folder per detection project: write-up + SPL
├── docs/               Troubleshooting log
└── screenshots/        Evidence used in the write-ups
```

## Troubleshooting

Real issues solved while building the lab (NetworkManager unmanaged devices, cloned-VM identity, duplicate log sources and more): [`docs/troubleshooting.md`](docs/troubleshooting.md)

## Safety

All testing was performed only against VMs I own, on an isolated host-only network with internet adapters disconnected during tests.
