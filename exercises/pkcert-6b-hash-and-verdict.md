# Exercise 6B: Hash-and-Verdict Drill (PKCERT Skill Forge)

> Self-directed practice. EICAR standard anti-virus test file: local SHA-256 verification and VirusTotal lookup.

| Field | Value |
|---|---|
| Test file | `eicar.com` (68 bytes) |
| Command | `Get-FileHash .\eicar.com -Algorithm SHA256` |
| Computed SHA-256 | `275A021BBFB6489E54D471899F7DB9D1663FC695EC2FE2A2C4538AABF651FD0F` |
| VirusTotal | 64 / 66 engines flagged; confirmed as the harmless EICAR test file (not real malware) |

The local hash matches the hash searched on VirusTotal. (The detection count differs slightly from Exercise 5A, 65/67 vs 64/66, because engine results change between lookups.)

## Why a hash search beats a file upload for sensitive cases

1. **Prevents data leakage:** searching by SHA-256 checks threat intelligence without uploading confidential documents, PII or proprietary code to a public service where third parties could download them.
2. **Preserves operational security:** a hash lookup returns a verdict without submitting a sample, so it does not tip off an attacker that their payload was submitted for analysis.
