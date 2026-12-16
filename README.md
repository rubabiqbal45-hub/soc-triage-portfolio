# SOC Triage Portfolio

**Ummerubab Muhammad Iqbal** · Aspiring SOC Analyst (L1) · Faisalabad, Pakistan · Targeting SOC roles in Germany

> **Disclosure:** Everything in this repository is **self-directed practice**: simulated alerts, public training platforms and a public training PCAP. It is **not** production or employer experience. Each case states its source platform.

## What this repo shows

How I triage an alert: read the evidence, rule out benign explanations, assign a verdict and severity, map to MITRE ATT&CK, and decide whether to contain, escalate or close. Every case follows the same format so it is quick to review.

## Cases

| # | Case | Source | Verdict | Severity | Key techniques |
|---|------|--------|---------|----------|----------------|
| 01 | [New automatic startup entry (ALT3-00250)](cases/01-sentinel-desk-ALT3-00250-run-key-persistence.md) | Sentinel Desk SOC Lab (local) | Benign Positive (approved change) | Low | T1547.001 |
| 02 | [DownTheDRAIN infostealer, ClickFix campaign (PCAP)](cases/02-downthedrain-clickfix-pcap.md) | malware-traffic-analysis.net + Wireshark | True Positive | High | T1204.004, T1105, T1041 |
| 03 | [WinRAR path traversal, CVE-2025-8088 (EventID 321)](cases/03-letsdefend-eventid-321-winrar-cve-2025-8088.md) | LetsDefend | True Positive | Critical | T1566.001, T1204.001, T1547.001 |
| 04 | [WINHOST05 intrusion and persistence chain](cases/04-splunk-winhost05-intrusion-persistence.md) | Splunk SIEM exercise | True Positive | High | T1059.007, T1059.001, T1136.001, T1543.003 |
| 05 | [cudominer.exe on HR_02 (supplemental)](cases/05-tryhackme-intro-to-siem-cudominer.md) | TryHackMe, Intro to SIEM | True Positive | n/a | n/a |

## Analyst exercises (PKCERT Skill Forge, Module 1 and others)

| Exercise | What it covers |
|----------|----------------|
| [1A: DDS attack surface](exercises/pkcert-1a-dds-attack-surface.md) | Reviewing an AI-drafted attack-surface table, correcting overstated items, adding a missed entry point |
| [5A: Reputation triage drill](exercises/pkcert-5a-reputation-triage.md) | Weighing strong vs. weak signals in VirusTotal, AbuseIPDB and urlscan.io |
| [6B: Hash and verdict](exercises/pkcert-6b-hash-and-verdict.md) | Local SHA-256 verification and hash lookup vs. file upload |

## How every case is written

1. **4-line worksheet:** verdict, key evidence, scope and ruled-out activity, disposition.
2. **Linear timeline:** the evidence in time order.
3. **IOCs (defanged)** and **MITRE ATT&CK mapping**, with inferred items marked *assessed*.
4. **Open points and lessons learned:** what I could not confirm.

The blank format is in [`templates/case-template.md`](templates/case-template.md).

## Skills demonstrated

Alert triage and verdict classification · Evidence citation (event IDs, frames, hashes, timestamps) · False-positive and benign-positive elimination · MITRE ATT&CK mapping · Windows Security and Sysmon event analysis · Wireshark (Protocol Hierarchy, HTTP object export, stream following) · Reputation triage (VirusTotal, AbuseIPDB, urlscan.io) · IOC extraction and defanging · Escalation and containment recommendations

## Repo layout

```
cases/        Full case files (one per alert)
exercises/    Course and drill write-ups
iocs/         Consolidated defanged indicators
evidence/     Source PDFs of my original logs and worksheets
templates/    Reusable case template
scripts/      Helper to back up local Sentinel Desk progress
```

## Tools and environment

Windows 11 · Sentinel Desk SOC Lab v3 (local) · Wireshark · Splunk (exercise environment) · LetsDefend · TryHackMe · VirusTotal · AbuseIPDB · urlscan.io
