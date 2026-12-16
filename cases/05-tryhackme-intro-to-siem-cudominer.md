# Case 05 (supplemental): cudominer.exe on HR_02, TryHackMe "Intro to SIEM"

> **Type:** Self-directed practice, TryHackMe room, not production experience. Short entry.

| Field | Value |
|---|---|
| Triggering process | `cudominer.exe` |
| User and host | `chris` on `HR_02` |
| Matched rule term | `miner` |
| Verdict | True Positive (cryptominer) |

**Reasoning:** the process name and the matched rule term both point to a cryptocurrency miner running on an HR workstation, which is not a business application. Suggested response (mine, not from the room): isolate the host, remove the process, and check how it got there.
