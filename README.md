# Wireshark Case Study: DownTheDRAIN Infostealer (Macfinger ClickFix Campaign)

Hands-on packet capture (PCAP) analysis of a real, publicly shared macOS infostealer
infection — practicing the SOC workflow of tracing an infection chain from initial
access through payload delivery to command-and-control, using Wireshark.

> **Note:** This is self-directed home-lab practice on a public training PCAP from
> malware-traffic-analysis.net, not employer or production incident-response work.

## Source

- **Source site:** [malware-traffic-analysis.net](https://malware-traffic-analysis.net)
- **Post:** *2026-12-10: DownTheDRAIN infostealer infection from Macfinger ClickFix campaign*
- **Capture:** `2026-12-10-Macfinger-ClickFix-sends-DowntheDRAIN-infostealer.pcap` (45,934 packets)

## What "ClickFix" Is

A social-engineering technique: the victim is shown a fake "verify you're human" or
"fix this error" prompt that instructs them to paste and run a command themselves —
making the victim the one who executes the attacker's first-stage code. The
"Macfinger" variant here targets macOS and delivers a Mach-O (macOS executable)
payload.

## Method

1. Protocol Hierarchy first, to orient before touching individual packets
2. Filtered to `http` to find delivery/exfiltration traffic
3. Followed full HTTP streams rather than reading single packets
4. Used `File > Export Objects > HTTP` to extract and verify transferred files
5. Checked every IP/domain's role before calling it malicious or benign

## Key Findings

| Stage | Indicator | Role |
|---|---|---|
| Delivery (stage 1) | `2.56.127.220/7b5b0547a6391d` | 4.7 KB bootstrap script |
| Delivery (stage 2) | `2.56.127.220/4de0614531e839` | ~35 MB Mach-O ARM64 payload (the infostealer itself) |
| C2 | `83.141.88.113:8133/api/credentials` | Credential exfiltration endpoint |
| C2 | `83.141.88.113:8133/api/remote-desktop/control` | **WebSocket** live remote-control channel |
| Recon | `ip-api.com` | Victim geolocation lookup |
| Benign | `ocsp.digicert.com` | Normal certificate check — confirmed, not an attack indicator |

## Notable Correction During Analysis

The initial read of two "HTTP Data" packets carrying ~35 MB looked like a possible
capture artifact. Exporting the actual object via `File > Export Objects > HTTP`
confirmed it was a genuine payload transfer, not a Wireshark/TSO quirk — a reminder
to verify surprising results against the evidence rather than assuming.

## Why It Matters

- **Staged delivery** (small script → full payload) means the easiest point to catch
  this is the *first*, smallest stage — not after the 35 MB binary lands.
- **Live remote-desktop control**, not just stolen credentials, means response to a
  real version of this would require isolation and reimaging, not a password reset.
- **Immediate reconnaissance** (`ip-api.com`) is consistent with automated,
  at-scale attacker infrastructure.

## Skills Demonstrated

- Structured PCAP triage (Protocol Hierarchy → filter → stream → object export)
- Verifying findings against exported evidence rather than assumption
- Reconstructing a multi-stage infection chain and explaining its response implications
- Separating genuine IOCs from benign background traffic

Full write-up: see [`REPORT.md`](./REPORT.md).
