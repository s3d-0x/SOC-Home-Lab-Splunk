# SOC Home Lab — Splunk SIEM

## Overview

This project documents my personal Security Operations Center (SOC) home lab, built to practice security monitoring, Windows event analysis, threat detection, and investigation using Splunk SIEM.

The goal is to understand how security events are generated on an endpoint, collected by a SIEM, and analyzed to identify potentially suspicious activity.

## Objectives

- Configure Splunk to collect and search Windows security-related events.
- Use Sysmon to monitor endpoint activity.
- Analyze process creation events and PowerShell execution.
- Develop SPL queries to identify suspicious behavior.
- Document investigation findings and potential detection improvements.

## Lab Architecture

The core lab components include:

| Component | Purpose |
|---|---|
| Splunk Enterprise | SIEM platform for searching and analyzing logs |
| Windows 10 | Endpoint generating system and security events |
| Sysmon | Endpoint telemetry, including process creation events |
| Splunk Universal Forwarder | Forwards Windows logs to Splunk |
| Attacker VM | Intended for controlled security testing |

The attacker VM and any additional infrastructure are documented as implemented only when their configuration and connectivity have been verified.

**Architecture diagram:** See `SOC Home Lab Architecture Diagram.png` 

## Tools and Technologies

- Splunk Enterprise
- Splunk Universal Forwarder
- Microsoft Sysmon
- Windows 10
- SPL (Search Processing Language)
- Virtual machines and isolated lab networking

## Detection Engineering

### Detection 01 — PowerShell Process Execution

**Objective:** Identify PowerShell process creation events in collected endpoint telemetry.

**Data source:** Sysmon Event ID 1 (Process Create).

**SPL query:**

```spl
index=* EventCode=1 Image="*\\powershell.exe"
| table _time ComputerName User ParentImage Image CommandLine IntegrityLevel
```

**Investigation focus:**

- When was the process executed?
- Which host and user account were involved?
- What process launched PowerShell?
- What command-line arguments were recorded?
- Does the activity require further investigation?

**Important:** PowerShell execution is not inherently malicious. Findings must be assessed in context before classifying activity as suspicious.

### Detection 02 — Windows Brute Force: Multiple Failed Network Logons

**Objective:** Detect repeated failed Windows network/RDP logons from the same source IP against the same account within a short time window.

**Data source:** Windows Security log Event ID `4625` (failed logon), scoped to `source="WinEventLog:Security"` on host `win10`.

**Package:** See [`detections/detection-02-failed-logon/`](detections/detection-02-failed-logon/)

- `detection.yml` — metadata, log source, threshold, schedule
- `search.spl` — production detection query
- `backtest.spl` — historical backtest query
- `detection-02-failed-logon.md` — full documentation and validation evidence

**Detection summary:**

- Extracts `LogonType`, `TargetUserName`, `SubStatus`, `WorkstationName`, and `IpAddress` from the raw 4625 message using `rex`.
- Considers only network/RDP logon types (`3`, `10`) and excludes loopback/local sources.
- Alerts when the same source IP produces **5 or more failures** against the same account within 5 minutes.

**Validation (backtest, 2026-12-24):** Passed — matched 9 failed logons from `192.168.207.128` targeting user `user` on 2026-09-17 at 23:07; excluded local interactive typo bursts from `127.0.0.1`.

**Investigation focus:**

- What source IP and workstation caused the failures?
- Which account was targeted, and how many attempts occurred?
- Was there a successful logon (`4624`) from the same source/account after the failures?
- Were other accounts targeted from the same source (password spraying)?
- Is the account a service account or one expected to fail logons normally?

## Investigation Evidence

Evidence and investigation notes will be added as the lab develops.

Planned documentation includes:

- Splunk search results
- Relevant Windows and Sysmon events
- Detection queries and their expected behavior
- Investigation findings and limitations
- Opportunities to improve detection coverage


