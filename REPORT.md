# Packet Capture Analysis: DownTheDRAIN Infostealer via Macfinger ClickFix Campaign

## Purpose

This report documents a hands-on packet capture (PCAP) analysis of a real, publicly
shared malware infection chain. The goal was to practice the same investigative
workflow a SOC analyst uses when triaging a network-based alert: orient on the
traffic, isolate what's suspicious from what's normal background noise, trace the
infection chain from initial access to payload delivery to command-and-control (C2),
and document findings clearly enough for someone else to act on.

This is **self-directed home-lab practice on a public training PCAP**, not employer
or production incident-response work. It is presented here as a portfolio case study,
not as claimed professional experience.

## Source Material

- **Source:** [malware-traffic-analysis.net](https://malware-traffic-analysis.net)
- **Post:** *2026-12-10 (Thursday): DownTheDRAIN infostealer infection from Macfinger
  ClickFix campaign*
- **Capture file:** `2026-12-10-Macfinger-ClickFix-sends-DowntheDRAIN-infostealer.pcap`
  (45,934 packets)
- **Tool used:** Wireshark

## Background: What a "ClickFix" Campaign Is

ClickFix is a social-engineering technique where a victim is shown a fake error,
CAPTCHA, or "fix this issue" prompt on a compromised or malicious webpage. The page
instructs the victim to open a Run dialog or terminal and paste in a command "to
verify you're human" or "to fix the problem." That pasted command is actually the
first stage of a malware infection — the victim executes the attacker's code
themselves, bypassing most browser- and email-based defenses because no attachment
or exploit was needed. It has become one of the most common initial-access
techniques observed in the wild.

The "Macfinger" variant in this capture targets macOS users specifically, delivering
a Mach-O (macOS executable format) payload rather than a Windows binary.

## Methodology

Rather than scrolling through 45,934 individual packets, the investigation followed
a standard top-down triage approach:

1. **Orient first:** `Statistics > Protocol Hierarchy` to see what kinds of traffic
   exist in the capture before looking at any single packet.
2. **Narrow to the interesting protocols:** filter to `http` to find anything
   resembling a download or data exchange, since that's where initial payload
   delivery and credential exfiltration typically show up.
3. **Follow full conversations:** right-click suspicious requests and use
   `Follow > HTTP Stream` to see the complete request/response rather than
   guessing from a single packet.
4. **Extract and verify objects:** use `File > Export Objects > HTTP` to pull out
   any files transferred over HTTP, rather than assuming from packet size alone
   what they are.
5. **Cross-reference every IP/domain seen** against what role it plays in the
   chain (initial infrastructure, payload host, C2, benign background service)
   before calling it suspicious or benign.

## Protocol Hierarchy — Initial Orientation

| Protocol | Packet Count | Share | Notes |
|---|---|---|---|
| HTTP | 224 | 0.5% | Includes payload delivery |
| HTTP (JSON) | 215 | ~251 KB | Small, structured — consistent with C2 check-ins/exfil, not bulk transfer |
| HTTP Data | 2 packets | ~35 MB | Initially mistaken for a capture artifact (see note below) |
| WebSocket | 768 | — | Persistent bidirectional channel — notable for a "normal" infection |
| DNS | 157 | — | Domain resolution traffic |
| TLS | 2,207 | — | Majority of the capture — most traffic is encrypted |

**Correction made during analysis:** the two "HTTP Data" packets carrying ~35 MB were
initially assumed to be a TSO (TCP Segmentation Offload) capture artifact, since that
much data in two packets looked unusual. Using `File > Export Objects > HTTP` to
actually pull out and examine the transferred object confirmed this was real: a
genuine ~35 MB file transfer (the infostealer payload itself, see below) — not a
capture quirk. This is a useful lesson in investigation discipline: **verify an
assumption against the actual exported data before reporting it as a finding or
dismissing it as noise.**

## Infection Chain — Indicators of Compromise

| Stage | Host / Endpoint | Detail |
|---|---|---|
| **Payload delivery (stage 1)** | `2.56.127.220` — `/7b5b0547a6391d` | Initial bootstrap/shell script, 4,697 bytes (Frame 729). This is the code the victim pastes/executes per the ClickFix lure. |
| **Payload delivery (stage 2)** | `2.56.127.220` — `/4de0614531e839` | Mach-O ARM64 binary, ~35 MB (Frame 35410). This is the actual DownTheDRAIN infostealer executable, delivered to an Apple Silicon Mac. |
| **C2 / credential exfiltration** | `83.141.88.113:8133` — `/api/credentials` | Endpoint consistent with stolen-credential upload |
| **C2 / check-in** | `83.141.88.113:8133` — `/api/t` | Likely a telemetry/heartbeat or tasking endpoint |
| **C2 / remote control** | `83.141.88.113:8133` — `/api/remote-desktop/control` | **WebSocket**-based remote desktop control channel — this explains the 768 WebSocket packets in the Protocol Hierarchy; the attacker isn't just stealing stored data, they're maintaining live interactive access to the victim's machine |
| **Reconnaissance** | `ip-api.com` | Geolocation/network lookup of the victim — standard attacker behavior to profile a new victim immediately after compromise |
| **Benign background traffic** | `ocsp.digicert.com` | Certificate revocation checking (OCSP) — normal TLS/browser behavior, not part of the attack, included here to show it was deliberately checked and ruled out rather than ignored |

## Analysis: Why This Matters

Three things make this infection chain worth noting beyond "malware was delivered":

1. **Staged delivery, not a single payload.** The small bootstrap script
   (4.7 KB) fetched first, then a separate ~35 MB full payload fetched second, is a
   deliberate design: the first stage can be small and easy to disguise as "just a
   fix command," while the real malware only downloads once the victim has already
   committed to running something. Catching this at stage 1 (the small script) is
   far easier than catching it at stage 2.
2. **Live remote access, not just data theft.** The `/api/remote-desktop/control`
   WebSocket endpoint means this isn't a "smash and grab" credential thief — the
   attacker can maintain ongoing, real-time control of the compromised Mac. That
   materially changes incident response: a device with this infection needs
   isolation and full reimaging, not just a password reset.
3. **Reconnaissance happens immediately.** The `ip-api.com` lookup shows the
   attacker's tooling profiles the victim's network/location right after
   compromise, before doing anything else visible — consistent with automated,
   at-scale infrastructure rather than a manually operated one-off attack.

## What This Demonstrates

- Methodical PCAP triage using Wireshark's Protocol Hierarchy, HTTP filtering,
  stream following, and object export — rather than unstructured packet-by-packet
  browsing.
- The discipline to **verify a surprising finding (the 35 MB transfer) against
  actual evidence** rather than either dismissing it as an artifact or reporting
  it as a finding without confirmation.
- Ability to reconstruct a multi-stage infection chain (delivery → execution →
  C2 → live remote control) from raw traffic and explain why each stage matters
  for response, not just that it happened.
- Correctly separating genuine indicators of compromise from benign background
  traffic (OCSP) rather than flagging everything indiscriminately — a key skill
  for reducing alert fatigue in a real SOC environment.

## Source

Full write-up and original PCAP: malware-traffic-analysis.net, *2026-12-10: DownTheDRAIN infostealer infection from Macfinger ClickFix campaign*.
