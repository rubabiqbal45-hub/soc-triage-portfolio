# Exercise 1A: DDS Attack Surface (PKCERT Skill Forge, Module 1)

> Course exercise on a **fictional organisation** (Directorate of Digital Services, DDS). Self-directed practice.

**Method:** I reviewed an AI-drafted attack-surface table (rows 1 to 9), marked the items I thought were wrong or exaggerated, and added an entry point the AI missed (row 10).

| # | Entry point | Who could abuse it | One everyday safeguard | My correction |
|---|---|---|---|---|
| 1 | Official email (the DG's inbox) | Phishers and spear-phishers impersonating the Finance Division, as in the "Revised Pay Scales Circular" email | Email filtering plus a rule to verify unexpected "urgent" requests through a second channel | |
| 2 | Fake e-Office login page (lookalike domain `e-office-gov-pk.finance-updates[.]net`) | Attackers harvesting credentials from senior officials | Check the full domain, bookmark the real portal, use MFA | |
| 3 | Internal e-Office system | A malicious or careless insider, or an attacker with stolen credentials | Role-based access, strong passwords and MFA | |
| 4 | Public web portal | External attackers and bots exploiting unpatched software, injection flaws or DDoS | Regular patching and a web application firewall | Overstates the threat if you assume sophisticated groups; opportunistic scanning is more likely |
| 5 | Connections to the four ministries | An attacker who compromises a ministry and pivots into DDS, or vice versa | Network segmentation and least-privilege access between systems | Also an assumption: the description doesn't say how DDS connects to the ministries |
| 6 | Office Wi-Fi (3 offices) | Visitors or anyone nearby who obtains the password | WPA2/WPA3 with a separate guest network | Assumes weak Wi-Fi security, which the description doesn't state |
| 7 | USB drives | Staff plugging in infected or found drives, or an insider copying data out | Disable autorun, scan every drive, restrict USB on sensitive machines | |
| 8 | Staff (400 people) | Social engineers posing as IT, Finance or senior officers | Awareness training and a report-suspicious-email button | |
| 9 | Physical access to 3 offices | Tailgaters, visitors or cleaners | Badge or visitor sign-in and locked server rooms | |
| 10 | **Mine (missed by the AI):** remote access or VPN, printers and scanners, personal phones and laptops, third-party vendors who maintain the e-services | | | |

## Red flags in the scenario email

- **Wrong domain:** not the real government domain (`hxxp` and `[.]` show the link was defanged for safe handling).
- **Urgency:** a 24-hour deadline pressures the reader to act without checking.
- **Authority:** it imitates the Finance Division and addresses the DG by name.
- **Login via link:** it pushes a login through an email link instead of the normal portal.

**Takeaway:** check an AI draft against what the scenario actually states, and flag assumptions that the description does not support.
