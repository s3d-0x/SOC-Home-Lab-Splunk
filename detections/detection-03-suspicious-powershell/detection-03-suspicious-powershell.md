# Detection 03 — Suspicious PowerShell Command Line (Encoded / Download Cradle)

## 1. Summary

Detects PowerShell process creation events whose command line contains obfuscation or download-cradle indicators. Unlike Detection 01 (broad PowerShell visibility), this rule filters for behavior commonly associated with malicious script execution.

| Property | Value |
|---|---|
| Detection ID | `DET-0003` |
| Status | testing (historical backtest passed; live simulation skipped) |
| Severity | high |
| Confidence | medium |
| Owner | `s3d-0x` |
| MITRE ATT&CK | `T1059.001` — Command and Scripting Interpreter: PowerShell; `T1027` — Obfuscated Files or Information |
| Schedule | every 5 minutes (`*/5 * * * *`) when deployed |
| Window | last 5 minutes (`-5m@m` to `@m`) |

## 2. Objective

Identify PowerShell executions that use encoded commands, download cradles, expression invocation, base64 decoding, or execution-evasion flags — patterns frequently seen in attacker tradecraft and post-exploitation scripts.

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
| `Image` | Process image; filtered to PowerShell variants |
| `CommandLine` | Command text evaluated for indicators |
| `IntegrityLevel` | Process integrity level |

## 4. Attack Scenario

An attacker who gains code execution often uses PowerShell to download and run a payload while avoiding command-line logging, for example:

- `powershell.exe -enc <base64 payload>` (obfuscation)
- `powershell.exe -Command "Invoke-WebRequest ... https://..." ` (download cradle)
- `IEX (New-Object Net.WebClient).DownloadString(...)` (in-memory execution)

In this lab, earlier controlled portfolio tests produced 5 such events on `2026-08-18` and `2026-09-09` under `WIN10\User`, with PowerShell spawning PowerShell. These are the known-bad baseline for this detection.

## 5. Detection Logic

1. Scope to Sysmon Event ID 1 on `host=win10` in `index=main`.
2. Keep images matching `%powershell.exe`, `%powershell_ise.exe`, or `%pwsh.exe` using `like(lower(Image), ...)` to avoid backslash escaping issues.
3. Normalize multi-value `User` with `mvjoin(User, "; ")`.
4. Test `CommandLine` for 5 indicator families and build the `indicators` field:

| Indicator | Pattern | Why |
|---|---|---|
| `EncodedCommand` | `(?:^|\s)-e(?:nc(?:odedcommand)?)?\s+[A-Za-z0-9+/=]{8,}` | `-e`, `-enc`, `-EncodedCommand` followed by base64. Requiring whitespace after `-e` avoids false positives on `-ExecutionPolicy`. |
| `InvokeExpression` | `\b(?:iex|invoke-expression)\b` | Dynamic script execution |
| `DownloadCradle` | `\b(?:invoke-webrequest|iwr|downloadstring|downloadfile|start-bitstransfer)\b` | Downloading remote content/scripts |
| `Base64Decode` | `FromBase64String` | In-script base64 decoding |
| `ExecutionEvasion` | `-w hidden`, `-nop`, `-ExecutionPolicy Bypass` | Common evasion flags |

5. Keep only events with at least one indicator (`where indicators!=""`).

### Production SPL — `search.spl`

```spl
index=main host=win10 sourcetype=WinEventLog source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| where like(lower(Image), "%powershell.exe") OR like(lower(Image), "%powershell_ise.exe") OR like(lower(Image), "%pwsh.exe")
| eval User=mvjoin(User, "; ")
| eval indicators=replace(
    if(match(CommandLine, "(?i)(?:^|\s)-e(?:nc(?:odedcommand)?)?\s+[A-Za-z0-9+/=]{8,}"), "EncodedCommand; ", "")
  . if(match(CommandLine, "(?i)\b(?:iex|invoke-expression)\b"), "InvokeExpression; ", "")
  . if(match(CommandLine, "(?i)\b(?:invoke-webrequest|iwr|downloadstring|downloadfile|start-bitstransfer)\b"), "DownloadCradle; ", "")
  . if(match(CommandLine, "(?i)FromBase64String"), "Base64Decode; ", "")
  . if(match(CommandLine, "(?i)(?:-w(?:indowstyle)?\s+hidden|-nop(?:rofile)?|-e(?:xecutionpolicy)?\s+bypass)"), "ExecutionEvasion; ", "")
  , ";\s*$", "")
| where indicators!=""
| table _time ComputerName User ParentImage Image CommandLine IntegrityLevel indicators
```

### Backtest SPL — `backtest.spl`

Adds `earliest=0` and `sort - _time` for historical validation:

```spl
index=main host=win10 sourcetype=WinEventLog source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 earliest=0
| where like(lower(Image), "%powershell.exe") OR like(lower(Image), "%powershell_ise.exe") OR like(lower(Image), "%pwsh.exe")
| eval User=mvjoin(User, "; ")
| eval indicators=replace(
    if(match(CommandLine, "(?i)(?:^|\s)-e(?:nc(?:odedcommand)?)?\s+[A-Za-z0-9+/=]{8,}"), "EncodedCommand; ", "")
  . if(match(CommandLine, "(?i)\b(?:iex|invoke-expression)\b"), "InvokeExpression; ", "")
  . if(match(CommandLine, "(?i)\b(?:invoke-webrequest|iwr|downloadstring|downloadfile|start-bitstransfer)\b"), "DownloadCradle; ", "")
  . if(match(CommandLine, "(?i)FromBase64String"), "Base64Decode; ", "")
  . if(match(CommandLine, "(?i)(?:-w(?:indowstyle)?\s+hidden|-nop(?:rofile)?|-e(?:xecutionpolicy)?\s+bypass)"), "ExecutionEvasion; ", "")
  , ";\s*$", "")
| where indicators!=""
| sort - _time
| table _time ComputerName User ParentImage Image CommandLine IntegrityLevel indicators
```

## 6. Validation

### Backtest result (2026-12-24) — PASSED

5 events matched; 3 benign PowerShell command-line variants produced zero alerts.

| _time | indicators | CommandLine (key part) | User |
|---|---|---|---|
| 2026-09-09 21:45:06.376 | `DownloadCradle` | `-Command "Invoke-WebRequest -UseBasicParsing https://example.com"` | `NOT_TRANSLATED; WIN10\User` |
| 2026-09-09 21:26:52.089 | `DownloadCradle` | `-Command "Invoke-WebRequest -UseBasicParsing https://example.com"` | `NOT_TRANSLATED; WIN10\User` |
| 2026-09-09 21:05:43.327 | `EncodedCommand` | `-e V3JpdGUtSG9zdCAiQ1RJIFBvcnRmb2xpbyBUZXN0Ig==` | `NOT_TRANSLATED; WIN10\User` |
| 2026-09-09 21:04:03.482 | `EncodedCommand` | `-e Q3VzdG9tIENUSSBQb3J0Zm9saW8gVGVzdCAoU3VuYnVyc3QgTGFiKQ==` | `NOT_TRANSLATED; WIN10\User` |
| 2026-08-18 11:57:46.513 | `EncodedCommand` | `-enc JHMgPSAiaGVsbG8i` | `NOT_TRANSLATED; WIN10\User` |

All 5 events had `ParentImage = C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` and `IntegrityLevel = Medium`.

### Excluded benign baseline

| CommandLine | Why excluded |
|---|---|
| `"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"` | No indicators (launched by `explorer.exe`) |
| `powershell.exe -ExecutionPolicy Restricted -Command` | `-ExecutionPolicy Restricted` is not evasion |
| `powershell.exe -ExecutionPolicy Restricted -Command Write-Host 'Final result: 1';` | Benign CompatTelRunner.exe test command |

### Decoded base64 payloads

| Encoded string | Decoded payload |
|---|---|
| `V3JpdGUtSG9zdCAiQ1RJIFBvcnRmb2xpbyBUZXN0Ig==` | `Write-Host "CTI Portfolio Test"` |
| `Q3VzdG9tIENUSSBQb3J0Zm9saW8gVGVzdCAoU3VuYnVyc3QgTGFiKQ==` | `Custom CTI Portfolio Test (Sunburst Lab)` |
| `JHMgPSAiaGVsbG8i` | `$s = "hello"` |

### Status

- [x] Historical backtest passed
- [x] Historical known-bad events accepted as validation; fresh live simulation skipped by choice (2026-12-24)
- [ ] Deployed as a scheduled saved search/alert

## 7. Investigation Procedure

1. Review `indicators`, `CommandLine`, `ParentImage`, `User`, and `IntegrityLevel`.
2. Decode any base64 payload and determine what the command actually does.
3. Assess the parent process — nested PowerShell (`powershell.exe` -> `powershell.exe`) is notable, though in this lab it came from controlled tests.
4. Pivot to Sysmon Event ID 3 (network connection) and Event ID 22 (DNS query) around the timestamp.
5. Check Sysmon Event ID 11 (file create) for dropped payloads and PowerShell Event ID 4104 (script block logging) for script content.
6. Check Security Event ID 4624 for a successful logon around the same time and confirm whether the activity correlates with an authorized administrative task or lab test.
7. Document findings, classify true/false positive, and tune indicators or add allowlists if needed.

## 8. Limitations

- **Indicator-based only:** obfuscation that avoids these keywords/flags will not match.
- **`EncodedCommand` regex:** requires a space and at least 8 base64 characters after `-e`/`-enc`/`-EncodedCommand`; short or differently formatted encoded commands may be missed.
- **Admin false positives:** legitimate scripts may use `Invoke-WebRequest` or `-EncodedCommand`; allowlisting may be needed in production.
- **No decoding in SPL:** base64 payloads are decoded manually during triage, not by the detection.
- **No 4104 correlation in v1:** script-block logging is not joined with these process-creation events yet.
- **Scope:** only `host=win10` in `index=main`.
- **Telemetry dependency:** if the Windows forwarder stops sending Sysmon Event ID 1, this detection produces nothing.
- **Validation context:** the 5 historical matches are controlled lab/portfolio tests, not an actual intrusion.

## 9. Files

| File | Purpose |
|---|---|
| `detection.yml` | Detection metadata, indicator list, schedule, validation |
| `search.spl` | Production detection logic |
| `backtest.spl` | Historical backtest logic |
| `detection-03-suspicious-powershell.md` | This documentation |

## 10. Change Log

| Date | Change |
|---|---|
| 2026-12-24 | Initial v1: created package; backtest passed with 5 known-bad events and zero benign matches |
| 2026-12-25 | Completed documentation (backtest SPL, validation, investigation, limitations) and renamed doc file for consistency |