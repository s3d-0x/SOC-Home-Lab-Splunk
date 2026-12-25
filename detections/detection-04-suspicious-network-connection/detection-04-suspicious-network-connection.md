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
```

### Backtest SPL — `backtest.spl`

Adds `earliest=0` and `sort - _time` for historical validation:

```spl
index=main host=win10 sourcetype=WinEventLog source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=3 earliest=0
| where Initiated="true"
| where like(lower(Image), "%powershell.exe") OR like(lower(Image), "%powershell_ise.exe") OR like(lower(Image), "%pwsh.exe") OR like(lower(Image), "%cmd.exe") OR like(lower(Image), "%mshta.exe") OR like(lower(Image), "%wscript.exe") OR like(lower(Image), "%cscript.exe") OR like(lower(Image), "%rundll32.exe") OR like(lower(Image), "%regsvr32.exe") OR like(lower(Image), "%certutil.exe") OR like(lower(Image), "%bitsadmin.exe")
| eval User=mvjoin(User, "; ")
| eval dest_scope=case(
    isnull(DestinationIp) OR DestinationIp="-" OR DestinationIp="", "unknown",
    cidrmatch("10.0.0.0/8", DestinationIp) OR cidrmatch("172.16.0.0/12", DestinationIp) OR cidrmatch("192.168.0.0/16", DestinationIp) OR cidrmatch("127.0.0.0/8", DestinationIp) OR cidrmatch("169.254.0.0/16", DestinationIp) OR cidrmatch("0.0.0.0/8", DestinationIp) OR cidrmatch("224.0.0.0/4", DestinationIp), "private",
    true(), "public")
| where dest_scope="public"
| sort - _time
| table _time ComputerName User Image Protocol SourceIp SourcePort DestinationIp DestinationPort dest_scope
```

## 6. Validation

### Backtest result (2026-12-25) — PASSED

| _time | Image | User | Destination | dest_scope |
|---|---|---|---|---|
| 2026-09-09 21:45:10.045 | `powershell.exe` | `NOT_TRANSLATED; WIN10\User` | `172.66.147.243:443` | public |
| 2026-09-09 18:46:32.399 | `cmd.exe` | `NOT_TRANSLATED; NT AUTHORITY\SYSTEM` | `23.11.41.157:80` | public |
| 2026-08-18 11:52:21.556 | `powershell.exe` | `NOT_TRANSLATED; WIN10\User` | `192.178.183.94:80` | public |
| 2026-08-18 11:52:20.525 | `powershell.exe` | `NOT_TRANSLATED; WIN10\User` | `192.178.183.94:443` | public |
| 2026-08-18 11:52:19.493 | `powershell.exe` | `NOT_TRANSLATED; WIN10\User` | `142.251.150.119:80` | public |

**Excluded baseline:** `svchost.exe` (162 + 7), Windows Defender (`MpDefenderCoreService.exe`, `MpCmdRun.exe`), `brave.exe` (37), OneDrive components (~50).

### Status

- [x] Historical backtest passed (5 controlled events, 0 benign process hits)
- [x] Historical events accepted as validation; fresh live simulation skipped by choice (2026-12-25)
- [ ] Deployed as a scheduled saved search/alert

## 7. Investigation Procedure

1. Review `Image`, `User`, `DestinationIp`, `DestinationPort`, `Protocol`, and `SourceIp`/`SourcePort`.
2. Pivot to Sysmon Event ID 1 (Process Create) for the same `Image`/time to inspect `ParentImage` and `CommandLine`.
3. Pivot to Sysmon Event ID 22 (DNS Query) around the same timestamp to resolve the destination IP to a domain.
4. Check whether the destination IP/domain is known-good or suspicious/unknown.
5. Check Sysmon Event ID 11 (File Create) for downloaded files around the same time.
6. Check whether the activity corresponds to an authorized administrative script or a controlled lab test.
7. Document findings and classify true/false positive.

## 8. Limitations

- **Legitimate admin activity:** PowerShell and cmd may legitimately connect to the internet; allowlisting/context is needed in production.
- **Public destinations only:** internal/lateral movement to private IPs is intentionally excluded.
- **No hostname/port-name enrichment:** `DestinationHostname` and `DestinationPortName` were `-` on sampled events; resolve IPs during triage.
- **Limited process list:** other LOLBins (e.g. `curl.exe`, `wget.exe`, `installutil.exe`) are not covered yet.
- **Outbound only:** inbound connections (`Initiated="false"`) are not covered.
- **Telemetry dependency:** if the Windows forwarder stops sending Sysmon Event ID 3, this detection produces nothing.
- **Scope:** only `host=win10` in `index=main`.
- **Validation context:** the 5 historical matches are controlled lab tests, not a real adversary.

## 9. Files

| File | Purpose |
|---|---|
| `detection.yml` | Metadata, process list, CIDR exclusions, schedule, validation |
| `search.spl` | Production detection logic |
| `backtest.spl` | Historical backtest logic |
| `detection-04-suspicious-network-connection.md` | Documentation and validation evidence |

## 10. Change Log

| Date | Change |
|---|---|
| 2026-12-25 | Initial v1: created package; backtest passed with 5 controlled-test outbound connections |