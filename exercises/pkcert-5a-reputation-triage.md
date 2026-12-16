# Exercise 5A: Reputation Triage Drill (PKCERT Skill Forge)

> Self-directed practice. **Tools:** VirusTotal, AbuseIPDB, urlscan.io (free browser tools). **Date:** 02 Dec 2026

## 1. EICAR test file on VirusTotal

**Indicator:** SHA-256 `275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f` (`eicar.com`, 68 bytes)
**Observation:** 65 of 67 engines flag the file. VirusTotal shows it as distributed by OffSec Services Limited, tagged known-distributor, and its code insights describe EICAR as a harmless antivirus test string. Community score 3804, 30+ comments.
- **Strong signal:** 65/67 detections means any antivirus will alert on this file.
- **Weak signal for real harm:** it is a known harmless test file from a trusted distributor, so a high detection count alone is not proof of malware. The behaviour tags (powershell, long-sleeps, via-tor) come from automated sandbox runs on files carrying the EICAR string and are not evidence of malicious behaviour here. Context decides.

## 2. Public DNS IPs on AbuseIPDB

**8.8.8.8 (Google Public DNS):** Abuse Confidence Score 0%, whitelisted, ISP Google LLC, hostname `dns.google`, AS15169. 557 reports from 174 reporters.
- **Strong benign:** 0% score, whitelist entry, known owner.
- **Weak:** the 557 reports. Many come from people misreading DNS traffic in their logs.

**1.1.1.1 (Cloudflare Public DNS):** Abuse Confidence Score 0%, whitelisted, hostname `one.one.one.one`, AS13335. 344 reports from 78 reporters. Country shows Australia (Brisbane) because the block is registered to APNIC.
- **Strong benign:** 0% score, whitelist entry, known operator.
- **Weak:** the 344 reports and the Australia location. The IP is anycast, so location reflects registration, not where traffic comes from.

## 3. Legitimate public URL on urlscan.io

**Indicator:** `https://www.life-global.org/` (HP LIFE, a free digital-skills training site)
**Observation:** domain 8 years old; main IP `20.42.25.1` owned by Microsoft Corporation (Dulles, US); DigiCert certificate valid for 7 more months; normal training-programme page; urlscan.io verdict "No classification". The site contacted 23 IPs in 3 countries across 16 domains and made 207 HTTP transactions.
- **Strong benign:** old domain, valid DigiCert certificate, reputable hosting, normal content.
- **Weak:** 23 IPs, 3 countries and 16 domains look busy, but that is normal for a modern site with CDNs, video and analytics.

## Key takeaways

- No single score decides an alert. Combine detection ratio, owner, age, whitelist status, behaviour and context.
- A high detection count can be strong and still harmless (EICAR); a high report count can be weak (public DNS).
- "No classification" is not a guarantee of safety, so read it with the other signals.
