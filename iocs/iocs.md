# Consolidated indicators (all defanged)

Practice data from training platforms and public PCAPs. Do not use these as production blocklists without verifying them.

| Case | Type | Indicator | Context |
|---|---|---|---|
| 01 | IP | `198[.]51[.]100[.]21` | Remote session source, low risk (approved change) |
| 01 | Domain | `sync-274[.]test` | Origin of signed deployment script (approved change) |
| 01 | SHA256 | `c0ab8cca669831555e3dabf87ca47674ed48626ba18002917d905c3a3b875bb8` | `Invoice_7905.cmd` (signed, approved change) |
| 02 | IP | `2[.]56[.]127[.]220` | Payload delivery (malicious) |
| 02 | URL | `hxxp://2[.]56[.]127[.]220/7b5b0547a6391d` | Bootstrap script (malicious) |
| 02 | URL | `hxxp://2[.]56[.]127[.]220/4de0614531e839` | Mach-O infostealer (malicious) |
| 02 | IP:port | `83[.]141[.]88[.]113:8133` | C2 and exfiltration (malicious) |
| 03 | SHA256 | `E0CBE8F18315A2EE781DE48565DC8A087A1564557C42C66067F65C267120C894` | WinRAR CVE-2025-8088 alert (malicious) |
| 04 | IP:port | `83[.]222[.]191[.]2:9999` | C2 (malicious) |
| 04 | File | `C:\Users\Public\update_config.js` | Malicious script |
| 04 | File | `C:\Windows\Temp\PPn423.exe` | C2 beacon binary |
| 04 | File | `C:\Users\TOMBAR~1\AppData\Local\Temp\RNSfnsjdf.exe` | Service binary |
| Exercise 5A/6B | SHA256 | `275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f` | EICAR test file (harmless) |

The Case 01 entries are **benign** (approved change), listed to show that an indicator's verdict depends on context.
