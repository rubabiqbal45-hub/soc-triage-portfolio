# Case 04: WINHOST05 intrusion and persistence chain (Splunk SIEM exercise)

> **Type:** Self-directed practice in a Splunk Enterprise exercise (`index=winenv`, Sysmon and Windows Security logs), not production experience.
> **Analyst:** Ummerubab Muhammad Iqbal · **Window:** 2025-08-11 10:58:27 to 15:53:14

## 1. Worksheet

**Verdict:** True Positive (High) on WINHOST05 (10.10.219.245) for `WINHOST05\ted-admin`: script execution, hidden encoded PowerShell, C2 traffic, a backdoor account and a SYSTEM service.
**Evidence:** Sysmon EventCode 1 at 10:58:27; Sysmon EventCode 3 at 11:03:32 (`10.10.219.245:53530 → 83.222.191.2:9999`); Security 4720 and 4722 at 15:11:17 (user `backup`); System 7045 and 7036 at 15:36:05 to 15:53:14 (service `User Updates`).
**Scope & Contradictions:** Scope is WINHOST05, the compromised account `ted-admin`, the created account `backup` and the `User Updates` service. No benign explanation fit: hidden, encoded PowerShell launched by a script from `C:\Users\Public`, outbound traffic to an external IP on port 9999, and a new local account plus a SYSTEM service installed hours later.
**Disposition:** Escalate. Isolate the host, remove the unauthorized account, service and binaries, rotate credentials, and block `83.222.191.2` at the perimeter.

## 2. Timeline (linear)

| Time | Source and ID | What happened | Meaning |
|---|---|---|---|
| 10:58:27 | Sysmon EventCode 1 | `node.exe` ran `C:\Users\Public\update_config.js` as `ted-admin`, spawning `cmd.exe` with `powershell.exe -NoP -W Hidden -EncodedCommand ...` | Execution via script and hidden encoded PowerShell |
| 11:03:32 | Sysmon EventCode 3 | `C:\Windows\Temp\PPn423.exe` connected from 10.10.219.245:53530 to 83.222.191.2:9999 | C2 channel |
| 15:11:17 | Security 4720 and 4722 | `ted-admin` created and enabled local user `backup` | Backdoor account |
| 15:36:05 | System 7045 | Service `User Updates` installed (auto start, LocalSystem) running `C:\Users\TOMBAR~1\AppData\Local\Temp\RNSfnsjdf.exe` | Persistence with SYSTEM privileges |
| 15:36:06 | System 7036 | Service entered running state | Payload active |
| 15:53:14 | System 7036 | Service stopped | End of observed window |

About 4 hours passed between the C2 connection and the account creation, so the host was under attacker access for a long period before escalation of persistence.

## 3. Indicators (defanged)

| Type | Indicator |
|---|---|
| IP:port | `83[.]222[.]191[.]2:9999` |
| Files | `C:\Users\Public\update_config.js`, `C:\Windows\Temp\PPn423.exe`, `C:\Users\TOMBAR~1\AppData\Local\Temp\RNSfnsjdf.exe` |
| Account | `backup` (created), `ted-admin` (compromised) |
| Service | `User Updates` (LocalSystem, auto start) |

## 4. MITRE ATT&CK (my mapping)

| Technique | Basis |
|---|---|
| T1059.007 JavaScript | `node.exe` running `update_config.js` |
| T1059.001 PowerShell, T1027 Obfuscated Files or Information | Hidden `-EncodedCommand` |
| T1571 Non-Standard Port | C2 on port 9999 |
| T1136.001 Create Account: Local Account | User `backup` |
| T1543.003 Windows Service | Service `User Updates` |

## 5. Open points

The initial access vector (how `ted-admin` was compromised) is not covered by the log. A full investigation would check logons for `ted-admin` before 10:58:27.

## 6. Lessons learned

Build the chain across event sources (Sysmon, Security, System) and across time; each event alone is weaker than the sequence.
