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