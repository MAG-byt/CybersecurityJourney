# LSASS Credential Dumping: Investigation and Detection

I loaded a real attack recording into a cloud SIEM (Elastic Security), investigated it event by event, and wrote detections for it in Elastic and Sigma, mapped to MITRE ATT&CK.

## Setup
- **Data:** OTRF Security-Datasets, [LSASS Memory Dump via Comsvcs.dll](https://securitydatasets.com/notebooks/atomic/windows/credential_access/SDWIN-201018195009.html) (SDWIN-201018195009). 184 events from one Windows host (WORKSTATION5): 148 Sysmon, 36 Windows Security.
- **SIEM:** Elastic Cloud trial. Discover and KQL for hunting, Elastic Security for detection rules.
- **Technique:** [T1003.001 OS Credential Dumping: LSASS Memory](https://attack.mitre.org/techniques/T1003/001/)

## How it worked
1. **Read the raw logs first.** Before using the SIEM, I counted and searched the NDJSON file in Terminal (`wc -l`, `grep`) and read each attack event in CyberChef, so I understood every field.
2. **Loaded the data into Elastic** and checked that all 184 events arrived.
3. **Hunted with KQL** in Discover and saved each search ([hunt notes](hunts/lsass-comsvcs.md)).
4. **Turned the hunts into detection rules** in Elastic, then wrote matching Sigma rules and checked them with sigconverter.io.

## What happened
The attacker used a built-in Windows file, comsvcs.dll, to copy the memory of LSASS, the process that holds logged-in users' passwords and hashes. Six events tell the story, all within a tenth of a second:

| Time (UTC) | Log + EventID | What happened |
|---|---|---|
| 23:50:05.910 | Security 4688 | powershell.exe starts rundll32.exe with `comsvcs.dll MiniDump 756 ...\Temp\lsass-comsvcs.dmp full` |
| 23:50:05.917 | Sysmon 1 | The same process start, recorded by Sysmon |
| 23:50:05.947 | Sysmon 7 | rundll32 loads comsvcs.dll (genuine, Microsoft-signed) |
| 23:50:05.963 | Sysmon 11 | rundll32 creates `lsass-comsvcs.dmp` in the user's Temp folder |
| 23:50:05.963 | Sysmon 10 | rundll32 opens lsass.exe with limited access (`0x1410`) |
| 23:50:05.994 | Sysmon 10 | rundll32 opens lsass.exe with full access (`0x1fffff`) |

All six share process ID 4824 (rundll32), apart from the parent PowerShell (PID 6100), which is how I linked them.

**Key findings**
- The account, wardog, is the renamed built-in Administrator (SID ending in -500), running at High integrity. It's the only user in the whole dataset.
- The DLL is the genuine Microsoft file. This is "living off the land": signature checks alone won't catch it.
- rundll32 has no normal reason to touch LSASS, and certainly not with full access.

## Detections
| Rule | Log source | Logic | ATT&CK |
|---|---|---|---|
| LSASS Memory Dump via Comsvcs.dll ([Sigma](rules/sigma/lsass_dump_comsvcs.yml)) | Process creation (Sysmon 1) | `Image` ends with `\rundll32.exe` and `CommandLine` contains `comsvcs` and `MiniDump` | T1003.001 |
| LSASS Process Access by Rundll32 ([Sigma](rules/sigma/lsass_access_rundll32.yml)) | Process access (Sysmon 10) | `SourceImage` ends with `\rundll32.exe` and `TargetImage` ends with `\lsass.exe` | T1003.001 |

Both rules also exist as Elastic custom query rules ([export](rules/elastic/rules_export.ndjson)).

**Why two rules?** The first depends on the command line, which an attacker can change (for example by calling MiniDump by its number, `#24`). The second watches the behaviour itself, rundll32 touching LSASS, which is much harder to hide.

## Evidence
![All 184 events loaded in Discover](screenshots/discover-184-events.png)
![Hunt 1: the process that started the dump](screenshots/hunt-lsass-process.png)
![Hunt 2: rundll32 opening LSASS](screenshots/hunt-lsass-access.png)
![Rule 1 in Elastic Security](screenshots/rule-lsass-process.png)
![Rule 2 in Elastic Security](screenshots/rule-lsass-access.png)
![Sigma rule converted with sigconverter.io](screenshots/sigconverter.png)

## Gaps
- **One technique, one host.** This is an atomic dataset: it records the dump itself, not how the attacker got in or what happened next. Extracting passwords from the dump file (for example with Mimikatz) happens on the attacker's own machine and never shows in these logs.
- **No normal activity to test against.** rundll32 was the only process that opened LSASS here, so I couldn't measure false positives. A real network would also show antivirus and Windows processes accessing LSASS.
- **Old timestamps.** The events are from 2020, so the Elastic rules didn't raise live alerts. The evidence is the hunts and the rule definitions.
- **Two clocks.** Elastic's timestamp comes from `TimeCreated` (when the collector saved the event); the exact time is in `UtcTime`. The table above uses `UtcTime`.
- **Rule 1 can be evaded** by changing the command line or renaming rundll32. Rule 2 covers the behaviour but not other dumping tools.

## What I'd do next
- Add other LSASS dumping methods (ProcDump, Task Manager, the `#24` ordinal) and test the rules against them.
- Build a small lab with Sysmon to collect normal activity and measure false positives.
- Re-stamp timestamps at upload so the rules raise live alerts.

## Tools
Elastic Security (Discover, KQL, ES|QL, detection rules) · Sigma · sigconverter.io · CyberChef · Terminal (grep, wc) · MITRE ATT&CK
