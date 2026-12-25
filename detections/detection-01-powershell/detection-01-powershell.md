# Detection 01 — PowerShell Process Execution

## 1. Summary

Surfaces PowerShell process creation events from Sysmon Event ID 1 on the Windows 10 endpoint for analyst review. This is a visibility/triage detection: PowerShell execution is common and benign, so each result must be assessed in context.

| Property | Value |
|---|---|
| Detection ID | `DET-0001` |
| Status | testing (historical backtest passed; live simulation skipped) |
| Severity | informational |
| Confidence | low |
| Owner | `s3d-0x` |
| MITRE ATT&CK | `T1059.001` — Command and Scripting Interpreter: PowerShell |
| Schedule | every 5 minutes (`*/5 * * * *`) when deployed |
| Window | last 5 minutes (`-5m@m` to `@m`) |

## 2. Objective

Identify PowerShell process creation events using Sysmon telemetry collected in Splunk.

## 3. Data Source

| Field | Value |
|---|---|
| Index | `main` |
| Host | `win10` |
| Sourcetype | `WinEventLog` |
| Source (channel) | `WinEventLog:Microsoft-Windows-Sysmon/Operational` |
| Event ID | `1` — Process Create |

### Required fields

| Field | Purpose |
|---|---|
| `ComputerName` | Host where the process was created (`win10`) |
| `User` | User context (multi-value; normalized with `mvjoin`) |
| `ParentImage` | Process that launched PowerShell |
| `Image` | Process image; filtered to `*\\powershell.exe` |
| `CommandLine` | Arguments/command executed |
| `IntegrityLevel` | Process integrity level (e.g. `System`, `Medium`) |

**Important scoping note:** The earlier `search.spl` used `index=*` and `| search src_ip=*`. Sysmon Event ID 1 does not contain `src_ip` (confirmed: 0 of 108 events), so that filter dropped every event. The fixed query scopes to `index=main host=win10 sourcetype=WinEventLog source="WinEventLog:Microsoft-Windows-Sysmon/Operational"` and removes the `src_ip` filter.

## 4. Attack Scenario

A typical scenario is an attacker using PowerShell for discovery, credential access, or execution on the victim endpoint. Sysmon Event ID 1 records the PowerShell process image, the parent process, the command line, and user context, which an analyst can use to judge whether the activity is benign or suspicious.

**Baseline observation:** No malicious PowerShell activity has been observed in this lab yet. All historical matches are legitimate Windows activity (see Validation).

## 5. Detection Logic

1. Scope to Sysmon Event ID 1 on `host=win10` in `index=main`.
2. Match `Image` ending in `powershell.exe`.
3. Normalize the multi-value `User` field with `mvjoin(User, "; ")`.
4. Display process creation time, host, user, parent image, image, command line, and integrity level.

### Production SPL — `search.spl`

```spl
index=main host=win10 sourcetype=WinEventLog source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 Image="*\\powershell.exe"
| eval User=mvjoin(User, "; ")
| table _time ComputerName User ParentImage Image CommandLine IntegrityLevel
```

### Backtest SPL — `backtest.spl`

Adds `earliest=0` to replay all historical data and `sort - _time` for newest-first review:

```spl
index=main host=win10 sourcetype=WinEventLog source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 earliest=0 Image="*\\powershell.exe"
| eval User=mvjoin(User, "; ")
| sort - _time
| table _time ComputerName User ParentImage Image CommandLine IntegrityLevel
```

## 6. Validation

### Backtest result (2026-12-24)

The backtest returned PowerShell process-creation events spanning `2026-09-10 10:00:30` to `2026-12-18 13:28:25` (20 rows shown on the first results page). All observed events were benign Windows activity:

| Time | User | ParentImage | CommandLine | IntegrityLevel |
|---|---|---|---|---|
| 2026-12-18 13:28:25.257 | `NOT_TRANSLATED; NT AUTHORITY\SYSTEM` | `C:\Windows\System32\CompatTelRunner.exe` | `powershell.exe -ExecutionPolicy Restricted -Command Write-Host 'Final result: 1';` | `System` |
| 2026-12-18 13:25:39.970 | `NOT_TRANSLATED; WIN10\User` | `C:\Windows\explorer.exe` | `"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"` | `Medium` |

**Also confirmed:** `0` of `108` Sysmon Event ID 1 events contain `src_ip`, proving the previous `| search src_ip=*` filter dropped all events.

**Result:** Backtest passed — the fixed query returns the expected PowerShell process-creation events.

### Status

- [x] Historical backtest passed
- [x] Historical events accepted as validation; fresh live simulation skipped by choice (2026-12-24)
- [ ] Deployed as a scheduled saved search/alert

## 7. Investigation Procedure

1. Review host, user, parent process, image, command line, and integrity level.
2. Compare with the known benign baseline in this lab: `CompatTelRunner.exe` and `explorer.exe` launching `powershell.exe`.
3. Look for suspicious parents (e.g. Office applications, browsers, `wscript.exe`, `mshta.exe`, `cmd.exe`) and suspicious arguments (`-EncodedCommand`, `-NoProfile`, `-WindowStyle Hidden`, `DownloadString`, `IEX`, `FromBase64String`).
4. Pivot on the same host/time to Sysmon Event ID 3 (network connection), Event ID 22 (DNS query), and Event ID 11 (file create) as needed.
5. Record findings and classify the activity.

## 8. Limitations

- PowerShell execution is not inherently malicious; all observed baseline matches are benign, so this query is a visibility filter, not a high-confidence alert.
- `Image="*\\powershell.exe"` covers Windows PowerShell; it does not cover PowerShell 7 (`pwsh.exe`) or PowerShell ISE (`powershell_ise.exe`).
- `User` is multi-value in this data (`NOT_TRANSLATED` plus the translated account); rely on the translated value when investigating.
- No malicious PowerShell simulation has been performed; detection fidelity against malicious behavior is unvalidated.
- Scope is limited to `host=win10` in `index=main`.
- Uses Sysmon Process Create only; PowerShell script block logging (Event ID 4104) is not part of this detection.
- If Windows forwarding stops, the query returns nothing; data-freshness monitoring is a separate control.

## 9. Files

| File | Purpose |
|---|---|
| `detection.yml` | Detection metadata and validation status |
| `search.spl` | Production detection logic |
| `backtest.spl` | Historical backtest logic |
| `detection-01-powershell.md` | This documentation |

## 10. Change Log

| Date | Change |
|---|---|
| 2026-12-24 | Scoped query to `index=main host=win10 ... Sysmon/Operational`, removed broken `| search src_ip=*`, added `backtest.spl` and `detection.yml`; backtest passed |
| 2026-12-25 | Rewrote documentation to match fixed SPL and validation evidence |
