# Project 1 – SSH Brute Force Detection & Active Response

| | |
|---|---|
| **MITRE ATT&CK** | [T1110 – Brute Force](https://attack.mitre.org/techniques/T1110/) (Credential Access) |
| **Target** | Linux endpoint `linux` (10.77.0.40), Ubuntu 24.04, Wazuh agent |
| **Data source** | sshd authentication events (journald) → Wazuh → Splunk index `wazuh-alerts` |
| **Detection layers** | Wazuh rules 5760 / 5763 + a custom Splunk correlation search |
| **Response** | Wazuh Active Response `firewall-drop` on rule 5763, 60 s timeout |

## 1. Objective

Detect repeated failed SSH logins against a Linux host, tell a brute-force pattern apart from an occasional mistyped password, and automatically block the offending source IP while making sure the analyst's own workstation can never be blocked.

## 2. How the activity was generated

Controlled failed SSH logins were made against the lab's own Linux endpoint from inside the isolated host-only network (10.77.0.0/24). No system outside the lab was involved.

## 3. Detection logic

### Layer 1 – Wazuh built-in rules

| Rule | Level | Meaning |
|---|---|---|
| **5760** | 5 | `sshd: authentication failed` – one failed password |
| **5763** | 10 | `sshd: brute force trying to get access to the system` – fires when 5760 matches **8 times within 120 s from the same source IP** (`frequency="8" timeframe="120"`, `<same_source_ip/>`), mapped to T1110 |

![Rule 5763 definition](../../screenshots/03-rule-5763-definition.webp)

### Layer 2 – Splunk correlation search (early warning)

A lower threshold than Wazuh's: **3 or more failures from one source IP inside a 2-minute window**.

```spl
index="wazuh-alerts" agent.name="linux" rule.id="5760"
| bin _time span=2m
| stats count as failed_attempts values(data.dstuser) as targeted_users by _time data.srcip agent.name
| where failed_attempts >= 3
| sort - _time
```

Only rule **5760** is counted. One failed login also produces related alerts (5503 PAM, 2502 syslog) in the same `authentication_failed` group, so counting the whole group would inflate the numbers.

All searches used in this project: [`searches.spl`](searches.spl)

### Layer 3 – Automated response

Wazuh Active Response runs `firewall-drop` on the reporting agent when rule 5763 fires, blocking the source IP for 60 seconds. The analyst workstation (10.77.0.1) is on the manager's `white_list`.
Config: [`configs/wazuh-manager/active-response.xml`](../../configs/wazuh-manager/active-response.xml)

Baseline before any block (empty firewall, only agent-reload entries in `active-responses.log`):

![Active Response baseline](../../screenshots/04-active-response-baseline.png)

## 4. Results

Wazuh alerts for the failed logins, with source IP, targeted user and MITRE mapping:

![Wazuh authentication_failed alerts](../../screenshots/02-wazuh-auth-failed-alerts.webp)

Splunk dashboard (export: [`dashboards/project1-ssh-brute-force-dashboard.json`](../../dashboards/project1-ssh-brute-force-dashboard.json), PDF: [`project1-ssh-brute-force-dashboard.pdf`](../../dashboards/project1-ssh-brute-force-dashboard.pdf)):

- Authentication failures over time
- Total authentication failures and unique source IPs
- Top source IPs and failed-login sources
- Splunk correlation hits (3+ failures in 2 minutes)

> **Note on `192.0.2.50`:** the dashboard also shows 2 failures from `192.0.2.50`. This is a simulated source IP from a test log entry, not a real lab host. It belongs to the RFC 5737 documentation range (192.0.2.0/24), which is reserved for examples and never assigned to real machines. All real lab traffic uses 10.77.0.0/24.

## 5. False positives & tuning

| # | Finding | Impact | Decision |
|---|---|---|---|
| 1 | **Duplicate collection.** The agent read SSH events from both `/var/log/auth.log` and `journald`; every failure produced two identical alerts (`location` differed). | Doubled counts; rule 5763 could fire after ~4 real attempts instead of 8. | **Planned:** disable the `auth.log` `<localfile>` and keep `journald` as the single source ([planned config](../../configs/wazuh-agent-linux/authlog-tuning.xml)), then verify with `stats count by location` that each failure produces one alert. |
| 2 | **Plain-text search matched the analyst.** Searching `"authentication_failed"` as free text matched a `sudo grep authentication_failed …` command the analyst ran on the Wazuh server. | A false positive from the analyst's own investigation. | Detections use the field `rule.groups{}="authentication_failed"` or `rule.id`, never free text. |
| 3 | **Occasional typos vs. brute force.** 7 failures spread over time did **not** trigger rule 5763. | Correct behaviour: a few mistyped passwords should not raise a high-severity alert. | Kept Wazuh's threshold (8 / 120 s) for blocking; added the lower Splunk threshold (3 / 2 min) as an early-warning signal for analysts only. |
| 4 | **Configuration-assessment noise.** Wazuh SCA (CIS Ubuntu 24.04 benchmark) results made up most rows when listing endpoint alerts. | Hard to see real activity. | Exclude with `NOT rule.groups{}="sca"`; 294 rule rows dropped to 12. |

![Endpoint activity without SCA noise](../../screenshots/05-linux-activity-without-sca.webp)

## 6. Incident timeline (lab test, 2 Dec 2026, UTC)

| Time | Event |
|---|---|
| 08:34 | Splunk correlation window shows 3 failed SSH logins for `vboxuser` from 10.77.0.1 |
| 08:35:59 | sshd on `linux` logs PAM failures (`rhost=10.77.0.1 user=vboxuser`) |
| 08:36:04 | Wazuh raises rule 2502 / 5760 alerts (level 10 for 2502, MITRE T1110) |
| 08:36–08:38 | Alerts indexed in Splunk (`index=wazuh-alerts`), visible on the dashboard |
| – | Rule 5763 not reached (below 8 failures / 120 s); no block, as designed. Source 10.77.0.1 is also whitelisted. |

**Indicators:** source IP 10.77.0.1 · targeted account `vboxuser` · service sshd (TCP 22) · rules 5760, 2502, 5503.

**Analyst response:** confirmed the source was the lab's own administration workstation and the account a legitimate lab user → classified as a benign test / true positive for detection testing, no containment required. In a real environment, the next steps would be: check for a successful login from the same IP after the failures (rule 5715), confirm with the account owner, and block or reset credentials if unrecognised.

## 7. Lessons learned

- Always check **which log sources** feed a detection – duplicate collection silently changes thresholds.
- Search on **parsed fields**, not free text.
- Pair an automated block with a **whitelist** for management hosts.
- Layered thresholds (early warning in the SIEM, stricter automated response in the EDR/HIDS) reduce both missed attacks and unnecessary blocks.
