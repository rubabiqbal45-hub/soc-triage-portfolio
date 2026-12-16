# Case 01: New automatic startup entry (ALT3-00250)

> **Type:** Self-directed practice, Sentinel Desk SOC Lab v3 (local, synthetic data), not production experience.
> **Analyst:** Ummerubab Muhammad Iqbal · **Lab alert severity:** Medium · **Technique:** T1547

## 1. Worksheet

**Verdict:** Benign Positive (Low, T1547.001 Registry Run Keys) on LGL-WS-119 for z.chen118: Run key `Sync274` created during an RDP session under approved change CHG-20274.
**Evidence:** Sysmon 13 at 10:15:03 (ALT3-00250-E020, PID 3220): `HKCU\...\Run\Sync274` set to `C:\ProgramData\Northstar\Maintenance\Invoice_7905.cmd`, tagged CHG-20274; file event: signed by Northstar Software Distribution, origin `sync-274.test/api/v2/274`, SHA256 `c0ab8cca…875bb8`, 7 files touched; CHG-20274 approved by James Patel, window 09:09 to 12:11Z, LGL-WS-119 in scope; 4625 (`0xC000006D`/`0xC000006A`, 1 attempt), MFA push approved at 10:11:30 (3 prompts, number matching), 4624 at 10:11:33, 4648 at 10:16:25, 4634 at 10:24:23, all in session S-274-0.
**Scope & Contradictions:** Scope is LGL-WS-119 and z.chen118. Ruled out as benign: `CompanyPortal.exe` (valid publisher signature, Program Files path, no connections), intranet DNS and proxy traffic, historical `northstar.test` logons (type 2, managed device, MFA satisfied), and source IP `198.51.100.21` (risk score 1, first seen 2024-11-04, related only to `sync-274.test`).
**Disposition:** Close as Benign Positive, citing CHG-20274. Recommend tuning the detection to downgrade Run-key writes that carry an approved change ID, and confirming with the requestor that the persistent entry and remote session were intended.

## 2. Timeline (linear)

| Time (9 Sept) | Source and ID | What happened | Meaning |
|---|---|---|---|
| 09:57:05 | Endpoint Sensor 4688 | Session root process created on LGL-WS-119 (z.chen118) | First-seen time of the alert |
| 10:08:24 | Asset Inventory | Asset and account baseline snapshot | Context |
| 10:09:12 | Change Management (E005) | CHG-20274 matched: approved, window 09:09 to 12:11Z, LGL-WS-119 in scope | Candidate benign explanation |
| 10:09:37 and 10:10:06 | Windows Security 4625 | Failed logons, `0xC000006D`/`0xC000006A` (valid user, wrong password), logon type 10, 1 attempt in a 115 s window | Fits a mistyped password, not guessing |
| 10:10:09 | Endpoint Sensor 4688 (E011) | `CompanyPortal.exe` started, valid publisher signature, no connections | Legitimate signed process |
| 10:10:51 | Endpoint Sensor | `Invoice_7905.cmd` metadata: signed, origin `sync-274.test`, hash matches alert header | Same file the Run key points to |
| 10:10:59 to 10:11:02 | DNS Resolver, Firewall/Proxy | DNS response and outbound connection to `sync-274.test` | Deployment source from the change |
| 10:11:05 and 10:12:51 | DNS, Proxy | Routine intranet DNS and request | Benign background |
| 10:11:30 (E009) | Identity Provider | MFA push approved, 3 prompts, number matching | Normal flow, prompt count noted |
| 10:11:33 | Windows Security 4624 | Successful logon | Same session S-274-0 |
| 10:14:02 to 10:17:52 | Network Flow | Four follow-on connections to `sync-274.test` | Consistent with software deployment |
| 10:15:03 (E020) | Sysmon 13 | Run key `Sync274` written by PID 3220, tagged CHG-20274 | The persistence the alert names |
| 10:16:25 (E021) | Windows Security 4648 | `cmd.exe`, explicit credentials, same user, local target | Fits account administration |
| 10:24:23 (E022) | Windows Security 4634 | Session S-274-0 ended, logon type 10, Kerberos | Clean end inside the change window |

## 3. Indicators (defanged)

| Type | Indicator | Context |
|---|---|---|
| IP | `198[.]51[.]100[.]21` | Remote session source (Harbor Networks, AS64586, Singapore), low risk |
| Domain | `sync-274[.]test` | Origin of the script, named in the change |
| File | `C:\ProgramData\Northstar\Maintenance\Invoice_7905.cmd` | Run key target, signed |
| SHA256 | `c0ab8cca669831555e3dabf87ca47674ed48626ba18002917d905c3a3b875bb8` | Script hash |
| Registry | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Sync274` | Persistence entry |

## 4. MITRE ATT&CK

| Technique | Basis |
|---|---|
| T1547.001 Registry Run Keys / Startup Folder | Sysmon 13 write to the Run key (approved) |

## 5. Ruled out

Signed `CompanyPortal.exe`, intranet DNS and proxy requests, historical interactive logons as baseline, the source IP (no malicious reputation, long-lived), and the failed logons (single attempt, valid username, same source as the success).

## 6. Open points and limitations

- Geolocation differs between sources: enrichment says Singapore, event fields say India.
- MFA needed 3 prompts before approval. Number matching reduces fatigue risk, but I could not confirm the user's intent.
- The requestor and the user are the same account (approval was by a different person).
- Not yet checked: Inspect identity, the 09:57:05 root process, and the second asset SAL-WS-165 listed in the change.
- Realism note: the `.cmd` file is 2.4 MB and signed; batch files are not normally Authenticode-signed. The lab data is synthetic, so I did not treat this as a finding.
- **Lab feedback and score:** <!-- add after submission -->

## 7. Lessons learned

A technically real detection (persistence) can still be benign when an approved change matches host, user, window, purpose and approver. I confirmed the change record was not enough on its own by also checking the file hash, signature, origin and the authentication chain.
