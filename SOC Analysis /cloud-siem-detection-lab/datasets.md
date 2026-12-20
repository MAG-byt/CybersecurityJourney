# Dataset

| Dataset | Technique | Events | Log sources | Malicious events | Time window (UTC) |
|---|---|---|---|---|---|
| [LSASS Memory Dump via Comsvcs.dll](https://securitydatasets.com/notebooks/atomic/windows/credential_access/SDWIN-201018195009.html) (SDWIN-201018195009) | T1003.001 | 184 | Sysmon (148), Security (36) | Security 4688 and Sysmon 1: rundll32 runs comsvcs.dll MiniDump; Sysmon 7: comsvcs.dll loaded; Sysmon 11: lsass-comsvcs.dmp created; Sysmon 10 (x2): rundll32 opens lsass.exe (0x1410, then 0x1fffff) | 2020-10-18 23:50:05.910 to 23:50:05.994 |
