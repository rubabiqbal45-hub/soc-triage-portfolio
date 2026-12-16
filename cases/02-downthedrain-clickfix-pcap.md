# Case 02: DownTheDRAIN infostealer via a ClickFix campaign (PCAP)

> **Type:** Self-directed practice on a public training PCAP, not production experience.
> **Analyst:** Ummerubab Muhammad Iqbal · **Tool:** Wireshark on Windows 11
> **Source:** malware-traffic-analysis.net, post "2026-12-10 (Thursday): DownTheDRAIN Infostealer Infection from Macfinger ClickFix Campaign"
> **PCAP:** `2026-12-10-Macfinger-ClickFix-sends-DowntheDRAIN-infostealer.pcap` (45,934 packets)

## 1. Worksheet

**Verdict:** True Positive (High, T1204.004 / T1105 / T1041) on the victim host (macOS, the payload is a Mach-O ARM64 binary); user not identifiable from the capture.
**Evidence:** Bootstrap script `7b5b0547a6391d` (frame 729) and ~35 MB Mach-O payload `4de0614531e839` (frame 35410) fetched from `2.56.127.220`; at least 24 JSON `credentials` objects (about 1.4 kB to 61 kB) to `83.141.88.113:8133` from around frame 35764; WebSocket session on `/api/remote-desktop/control`; geolocation lookup to `ip-api.com`.
**Scope & Contradictions:** Scope is one victim host and two attacker servers. Ruled out as benign: `ocsp.digicert.com` (certificate revocation checks) and background QUIC, NTP, ARP, ICMP and TLS traffic. The ~35 MB in 2 "HTTP Data" packets is reassembled payload delivery, not exfiltration.
**Disposition:** Escalate to IR. Isolate the host, block `2.56.127.220` and `83.141.88.113:8133`, search proxy/DNS/EDR logs for other hosts, treat all credentials stored on the host as compromised (reset and revoke sessions), and warn users about ClickFix lures.

*Limit:* network traffic only. I did not analyze the payload or the endpoint, and details of the ClickFix lure come from the published write-up.

## 2. Capture overview (Protocol Hierarchy)

| Protocol | Packets | Notes |
|---|---|---|
| TLS | 2,207 | Encrypted background traffic |
| WebSocket | 768 | Interactive session |
| HTTP | 224 (0.5%) | Plaintext malicious activity |
| HTTP JSON | 215 (~251 KB) | API requests to the C2 |
| HTTP Data | 2 (35,241,369 bytes, 70.8% of bytes) | Reassembled payload downloads |
| DNS | 157 | Name resolution |
| QUIC, NTP, ARP, ICMP | 222, 25, 116, 16 | Background |

**Reading it correctly:** I first assumed the 35 MB was a capture artifact. File → Export Objects → HTTP showed it was the Mach-O download. Wireshark attributes reassembled stream bytes to the completing frame, so the application-layer packet count looks tiny.

## 3. Timeline (linear, in frame order)

| Frame | Host | What happened | Meaning |
|---|---|---|---|
| 729 | `2.56.127.220` | Download of `7b5b0547a6391d` (4,697 bytes, octet-stream) | Staged bootstrap script |
| 35410 | `2.56.127.220` | Download of `4de0614531e839` completes (~35 MB, octet-stream) | Mach-O ARM64 infostealer payload |
| *to confirm* | `ip-api.com` | Geolocation lookup (filter `http.host contains "ip-api"`) | Victim reconnaissance |
| 35764 onward | `83.141.88.113:8133` | JSON `credentials` objects (about 1.4 kB to 61 kB) | Credential exfiltration |
| *to confirm* | `83.141.88.113:8133` | WebSocket upgrade to `/api/remote-desktop/control` (filter `websocket`) | Remote control channel |

The order is staged: script, payload, then credential upload and remote control.

## 4. Indicators (defanged)

| Type | Indicator | Context |
|---|---|---|
| IP | `2[.]56[.]127[.]220` | Payload delivery |
| URL | `hxxp://2[.]56[.]127[.]220/7b5b0547a6391d` | Bootstrap script |
| URL | `hxxp://2[.]56[.]127[.]220/4de0614531e839` | Mach-O infostealer |
| IP:port | `83[.]141[.]88[.]113:8133` | C2 and exfiltration |
| URL paths | `/api/credentials`, `/api/t`, `/api/remote-desktop/control` | C2 endpoints |
| SHA256 | <!-- add after exporting frame 35410 and running sha256sum --> | Payload |

## 5. MITRE ATT&CK

Items marked *assessed* are inferred from behavior; a PCAP shows the network side only.

| Technique | Basis |
|---|---|
| T1204.004 User Execution: Malicious Copy and Paste | ClickFix lure (from the published write-up) |
| T1059.004 Unix Shell | Bootstrap script |
| T1105 Ingress Tool Transfer | Payload from `2.56.127.220` |
| T1071.001 Web Protocols | HTTP and WebSocket to the C2 |
| T1041 Exfiltration Over C2 Channel | JSON `credentials` uploads |
| T1555 Credentials from Password Stores | Infostealer behavior (*assessed*) |
| T1016 System Network Configuration Discovery | `ip-api.com` lookup (*assessed*) |
| T1219 Remote Access Software | Remote desktop WebSocket (*assessed*) |

## 6. Open points

Hash the payload and check it against threat intel; add frame numbers and timestamps for the `ip-api.com` and WebSocket rows; confirm the direction of the `credentials` objects with Follow → HTTP Stream.

## 7. Lessons learned

Pivot from Protocol Hierarchy to HTTP hosts and URIs, separate the few malicious flows from large benign TLS traffic, and verify a surprising statistic against the packets before writing it into a report.
