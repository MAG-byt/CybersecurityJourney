# Hunt: LSASS memory dump via comsvcs.dll (T1003.001)

**Dataset:** OTRF SDWIN-201018195009, 184 events (148 Sysmon, 36 Security), host WORKSTATION5

**Times:** all times are Elastic's @timestamp, taken from the `TimeCreated` field (when the log collector saved each event). The exact moment each event happened is in `UtcTime`, so gaps between events can differ by a few milliseconds.

## Hunt 1: How was the dump started?

**Question:** Did any process use the MiniDump function of comsvcs.dll?

**Query:** `EventID : 1 and Image : *rundll32.exe and CommandLine : *comsvcs* and CommandLine : *MiniDump*`

**Result:** 1 event (Sysmon 1, 07:50:05.917). rundll32.exe (PID 4824), started by powershell.exe, user WORKSTATION5\wardog, High integrity. The `User` field has only one value across the whole dataset (WORKSTATION5\wardog, 100%), so no other account was involved in this recording.

**What it shows:** the command `rundll32.exe comsvcs.dll MiniDump 756 C:\Users\wardog\AppData\Local\Temp\lsass-comsvcs.dmp full` dumps the full memory of process 756 (LSASS) to a file in Temp. wardog is the renamed built-in Administrator account (SID ending in -500).

![Hunt 1: Discover results](../screenshots/hunt-lsass-process.png)

## Hunt 2: Who accessed LSASS?

**Question:** Which processes opened lsass.exe, and with what access?

**Query:** `EventID : 10 and TargetImage : *lsass.exe and SourceImage : *rundll32.exe`

**Result:** 2 events, both from rundll32.exe (PID 4824): GrantedAccess 0x1410 at 07:50:06.001, then 0x1fffff (full access) at 07:50:06.025. No other process opened LSASS in this dataset.

**What it shows:** the same rundll32 from Hunt 1 went straight to LSASS and took full control of it, which is what's needed to copy its memory.

![Hunt 2: Discover results](../screenshots/hunt-lsass-access.png)

## Related events
- Security 4688: the same process creation as Hunt 1, recorded by Windows auditing (parent PID 6100, powershell.exe)
- Sysmon 7: rundll32 loaded comsvcs.dll (genuine, Microsoft-signed)
- Sysmon 11: rundll32 created lsass-comsvcs.dmp in Temp

## Conclusion
In under a tenth of a second, PowerShell running as Administrator started rundll32, which loaded comsvcs.dll, opened LSASS with full access and wrote its memory to a dump file. Credentials could then be extracted offline, which these logs can't show.
