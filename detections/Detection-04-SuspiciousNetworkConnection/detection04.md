# Detection 04 — Suspicious Windows Network Connection (Scripting Process)

## 1. Summary

Detects outbound network connections from dual-use scripting and LOLBin processes on the Windows 10 endpoint to public IP addresses, using Sysmon Event ID 3 (Network Connection).

| Property | Value |
|---|---|
| Detection ID | `DET-0004` |
| Status | testing (historical backtest passed; live simulation skipped) |
| Severity | medium |
| Confidence | medium |
| Owner | `s3d-0x` |
| MITRE ATT&CK | `T1071` — Application Layer Protocol; `T1105` — Ingress Tool Transfer; `T1041` — Exfiltration Over C2 Channel |
| Schedule | every 5 minutes (`*/5 * * * *`) when deployed |
| Window | last 5 minutes (`-5m@m` to `@m`) |

## 2. Objective

Identify outbound connections from processes commonly abused for script execution and payload retrieval (PowerShell, cmd, mshta, wscript, cscript, rundll32, regsvr32, certutil, bitsadmin) when the destination is a public IP address.

## 3. Data Source

| Field | Value |
|---|---|
| Index | `main` |
| Host | `win10` |
| Sourcetype | `WinEventLog` |
| Source (channel) | `WinEventLog:Microsoft-Windows-Sysmon/Operational` |
| Event ID | `3` — Network Connection |

### Fields used

| Field | Example | Purpose |
|---|---|---|
| `Image` | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` | Process that made the connection |
| `User` | `NOT_TRANSLATED; WIN10\User` | User context (multi-value, normalized with `mvjoin`) |
| `Protocol` | `tcp` | Transport protocol |
| `Initiated` | `true` | Outbound connection flag |
| `SourceIp` / `SourcePort` | `192.168.207.10` / `50775` | Local endpoint |
| `DestinationIp` / `DestinationPort` | `172.66.147.243` / `443` | Remote endpoint |
| `DestinationHostname` | `-` | Not populated in this lab |
| `DestinationPortName` | `-` | Not populated in this lab |

**Note:** `DestinationHostname` and `DestinationPortName` were confirmed empty (`-`) on sampled events, so the detection does not rely on them.

## 4. Attack Scenario

After gaining execution, an attacker commonly uses built-in scripting/LOLBin processes to download tooling or communicate with command-and-control infrastructure, for example:

- `powershell.exe -Command "Invoke-WebRequest https://example.com"` → outbound connection on 443
- `cmd.exe` invoking a network tool → outbound connection on 80/443

In this lab, earlier controlled tests produced 5 such outbound connections on `2026-08-18` and `2026-09-09`: 4 from `powershell.exe` and 1 from `cmd.exe`, all to public IPs on ports 80/443. Normal baseline traffic came from `svchost.exe`, Windows Defender, Brave browser, and OneDrive.

## 5. Detection Logic

1. Scope to Sysmon Event ID 3 on `host=win10` in `index=main`.
2. Keep outbound connections only: `Initiated="true"`.
3. Keep connections from scripting/LOLBin images: `powershell.exe`, `powershell_ise.exe`, `pwsh.exe`, `cmd.exe`, `mshta.exe`, `wscript.exe`, `cscript.exe`, `rundll32.exe`, `regsvr32.exe`, `certutil.exe`, `bitsadmin.exe`.
4. Normalize multi-value `User` with `mvjoin(User, "; ")`.
5. Classify `DestinationIp` using `case()` + `cidrmatch()` as `unknown`, `private`, or `public`.
6. Keep only `dest_scope="public"`.

### Production SPL — `search.spl`

```spl
index=main host=win10 sourcetype=WinEventLog source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=3
| where Initiated="true"
| where like(lower(Image), "%powershell.exe") OR like(lower(Image), "%powershell_ise.exe") OR like(lower(Image), "%pwsh.exe") OR like(lower(Image), "%cmd.exe") OR like(lower(Image), "%mshta.exe") OR like(lower(Image), "%wscript.exe") OR like(lower(Image), "%cscript.exe") OR like(lower(Image), "%rundll32.exe") OR like(lower(Image), "%regsvr32.exe") OR like(lower(Image), "%certutil.exe") OR like(lower(Image), "%bitsadmin.exe")
| eval User=mvjoin(User, "; ")
| eval dest_scope=case(
    isnull(DestinationIp) OR DestinationIp="-" OR DestinationIp="", "unknown",
    cidrmatch("10.0.0.0/8", DestinationIp) OR cidrmatch("172.16.0.0/12", DestinationIp) OR cidrmatch("192.168.0.0/16", DestinationIp) OR cidrmatch("127.0.0.0/8", DestinationIp) OR cidrmatch("169.254.0.0/16", DestinationIp) OR cidrmatch("0.0.0.0/8", DestinationIp) OR cidrmatch("224.0.0.0/4", DestinationIp), "private",
    true(), "public")
| where dest_scope="public"
| table _time ComputerName User Image Protocol SourceIp SourcePort DestinationIp DestinationPort dest_scope