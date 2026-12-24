# Detection 02 — Windows Brute Force: Multiple Failed Network Logons

## 1. Summary

Detects repeated failed Windows network/RDP logons from the same source IP against the same account within a short time window. This is a common brute-force indicator and a core SOC Analyst Level 1 detection.

| Property | Value |
|---|---|
| Detection ID | `DET-0002` |
| Status | testing (historical backtest accepted as validation; live simulation skipped by choice) |
| Severity | medium |
| Confidence | medium |
| Owner | `s3d-0x` |
| MITRE ATT&CK | `T1110.001` — Brute Force: Password Guessing |
| Schedule | every 5 minutes (`*/5 * * * *`) |
| Window | last 5 minutes (`-5m@m` to `@m`) |

## 2. Objective

Detect multiple failed Windows logon attempts (Event ID 4625) from a remote source targeting the same account. This supports detection of password guessing / brute-force attempts against the Windows endpoint.

## 3. Data Source

| Field | Value |
|---|---|
| Index | `main` |
| Host | `win10` |
| Sourcetype | `WinEventLog` |
| Source (channel) | `WinEventLog:Security` |
| Event ID | `4625` — An account failed to log on |

**Important scoping note:** EventCode `4625` also exists in the `WinEventLog:Application` channel in this lab, but that is unrelated. The detection always scopes `source="WinEventLog:Security"`.

### Required fields

| Field | How it is obtained | Purpose |
|---|---|---|
| `LogonType` | `rex` from `_raw` | 2 = interactive, 3 = network, 10 = RDP |
| `TargetUserName` | `rex` from `_raw` | Account targeted by the failed logon |
| `SubStatus` | `rex` from `_raw` | Failure detail (e.g., `0xC000006A` = bad password) |
| `WorkstationName` | `rex` from `_raw` | Source workstation name |
| `IpAddress` | `rex` from `_raw` | Source IP address of the attempt |

### Why inline `rex`?

In this lab, 4625 events arrive as Windows **Message text format**, not structured EventData fields. Splunk auto-extracts only `ComputerName`, `EventCode`, and `Status`. The fields above are extracted from `_raw` with `rex` inside the SPL so the detection is self-contained.

## 4. Attack Scenario

An attacker on the Ubuntu VM (`192.168.207.128`) attempts repeated network logons against the Windows 10 endpoint (`192.168.207.10`, host `win10`).

On 2026-09-17 at 23:07, a controlled test produced **9 failed logons** targeting user `user` with LogonType 3 (network logon) from `192.168.207.128` (workstation `THEADMIN`). This is the known-bad baseline for this detection.

By contrast, local interactive mistakes (`LogonType=2`, source `127.0.0.1`) are normal user typos and should not trigger this detection.

## 5. Detection Logic

1. Scope to Security-channel Event ID 4625 on host `win10`.
2. Extract `LogonType`, `TargetUserName`, `SubStatus`, `WorkstationName`, and `IpAddress` from the raw event.
3. Normalize the username with `lower()` (Windows account names are case-insensitive).
4. Keep only **network/RDP** logon types: `3` and `10`.
5. Exclude local/loopback sources: `127.0.0.1`, `::1`, `-`, empty.
6. Count failures grouped by source IP + target username.
7. Trigger when `failed_attempts >= 5` within the scheduled 5-minute window.

### Production SPL — `search.spl`

```spl
index=main host=win10 sourcetype=WinEventLog source="WinEventLog:Security" EventCode=4625
| rex "Logon Type:\s+(?<LogonType>\d+)"
| rex "Account For Which Logon Failed:\s+Security ID:\s+\S+\s+Account Name:\s+(?<TargetUserName>\S+)"
| rex "Sub Status:\s+(?<SubStatus>0x[0-9A-Fa-f]+)"
| rex "Workstation Name:\s+(?<WorkstationName>\S+)"
| rex "Source Network Address:\s+(?<IpAddress>\S+)"
| eval TargetUserName=lower(TargetUserName)
| eval LogonType=tonumber(LogonType)
| where LogonType IN (3,10) AND IpAddress!="127.0.0.1" AND IpAddress!="::1" AND IpAddress!="-" AND IpAddress!=""
| stats count AS failed_attempts, values(LogonType) AS logon_types, values(SubStatus) AS sub_statuses, values(WorkstationName) AS workstations, min(_time) AS first_failure, max(_time) AS last_failure BY IpAddress, TargetUserName
| where failed_attempts >= 5
| convert ctime(first_failure) ctime(last_failure)
| sort - failed_attempts
| table IpAddress, TargetUserName, failed_attempts, logon_types, sub_statuses, workstations, first_failure, last_failure
```

### Historical backtest SPL — `backtest.spl`

`backtest.spl` adds `earliest=0` and `bin _time span=5m` so the logic can be evaluated across historical data in fixed 5-minute buckets:

```spl
index=main host=win10 sourcetype=WinEventLog source="WinEventLog:Security" EventCode=4625 earliest=0
| rex "Logon Type:\s+(?<LogonType>\d+)"
| rex "Account For Which Logon Failed:\s+Security ID:\s+\S+\s+Account Name:\s+(?<TargetUserName>\S+)"
| rex "Sub Status:\s+(?<SubStatus>0x[0-9A-Fa-f]+)"
| rex "Workstation Name:\s+(?<WorkstationName>\S+)"
| rex "Source Network Address:\s+(?<IpAddress>\S+)"
| eval TargetUserName=lower(TargetUserName)
| eval LogonType=tonumber(LogonType)
| where LogonType IN (3,10) AND IpAddress!="127.0.0.1" AND IpAddress!="::1" AND IpAddress!="-" AND IpAddress!=""
| eval event_time=_time
| bin _time span=5m
| stats count AS failed_attempts, values(LogonType) AS logon_types, values(SubStatus) AS sub_statuses, values(WorkstationName) AS workstations, min(event_time) AS first_failure, max(event_time) AS last_failure BY _time, IpAddress, TargetUserName
| where failed_attempts >= 5
| convert ctime(first_failure) ctime(last_failure)
| sort - failed_attempts
| table _time, IpAddress, TargetUserName, failed_attempts, logon_types, sub_statuses, workstations, first_failure, last_failure
```

## 6. Validation

### Backtest result (2026-12-24)

| _time | IpAddress | TargetUserName | failed_attempts | logon_types | sub_statuses | workstations | first_failure | last_failure |
|---|---|---|---|---:|---|---|---|---|
| 2026-09-17 23:05:00 | 192.168.207.128 | user | 9 | 3 | 0xC000006A | THEADMIN | 09/17/2026 23:07:58.671 | 09/17/2026 23:07:58.708 |

**Result:** **1 alert row** — matched the known controlled brute-force burst.

### Known-good / excluded baseline events

| Time | Source | LogonType | Failures | Outcome |
|---|---|---|---:|---|
| 2026-09-28 20:15 | 127.0.0.1 | 2 | 4 | Excluded — local interactive typos |
| 2026-08-18 09:26 | 127.0.0.1 | 2 | 3 | Excluded — local interactive typos |
| 2026-12-18 13:22 | 127.0.0.1 | 2 | 2 | Excluded — local interactive typos |
| 2026-09-10 10:24 | 192.168.207.128 | 3 | 2 | Below threshold (2 < 5) |

### Status

- [x] Historical backtest passed
- [x] Historical events accepted as validation; fresh live simulation skipped by choice (2026-12-24)
- [ ] Deployed as a scheduled alert in Splunk

## 7. Investigation Procedure

1. Review the alert fields: `IpAddress`, `TargetUserName`, `failed_attempts`, `logon_types`, `workstations`, and the first/last failure times.
2. Confirm the source IP (`IpAddress`) is expected in the environment; `192.168.207.128` is the Ubuntu attacker VM in this lab.
3. Search Security 4625 events for the same IP/account around the alert window to see the full attempt pattern.
4. Check for a successful logon (`EventCode=4624`) from the same IP/account after the failures — a success following a burst is higher priority.
5. Check whether other accounts were targeted from the same IP (possible password spraying).
6. Check whether the account is a service account or otherwise expected to fail logons regularly.
7. Document findings, classify true/false positive, and tune threshold/scope if needed.

Example follow-up search:

```spl
index=main host=win10 sourcetype=WinEventLog source="WinEventLog:Security" EventCode=4624 OR EventCode=4625 earliest=0
| where like(_raw, "%192.168.207.128%")
| table _time EventCode User IpAddress LogonType
| sort - _time
```

## 8. Limitations

- **Tumbling bucket boundary:** `backtest.spl` uses fixed 5-minute buckets; an attack split across a boundary may be missed by backtesting. The production saved search uses a scheduled rolling 5-minute window.
- **Password spraying not covered:** grouping by `TargetUserName` catches one account with many failures, but one source IP trying many different accounts will not reach the threshold. Add a separate detection for source-IP-based spraying.
- **Threshold is environment-dependent:** `>= 5` is tuned for this lab baseline. Production environments need tuning for service accounts and normal failure patterns.
- **Logon types 3 and 10 only:** local interactive failures (type 2) are intentionally excluded to avoid user typo noise.
- **Field extraction dependency:** fields come from inline `rex` because events are Message-text formatted. If event format or ingestion changes, the `rex` patterns may stop matching — validate after changes.
- **Telemetry dependency:** if the Windows forwarder stops sending 4625 events, this detection silently produces nothing. Data-freshness monitoring is a separate control.
- **Scope:** only `host=win10` and `index=main` are monitored. Other Windows hosts are not covered unless explicitly added.
- **Time zone:** timestamps are shown in the Splunk server/browser display time zone.

## 9. Files

| File | Purpose |
|---|---|
| `detection.yml` | Detection metadata and schedule |
| `search.spl` | Production detection logic |
| `backtest.spl` | Historical backtest logic |
| `detection-02-failed-logon.md` | This documentation |

## 10. Change Log

| Date | Change |
|---|---|
| 2026-12-24 | Initial v1: created detection package, validated backtest against 2026-09-17 known-bad events |
