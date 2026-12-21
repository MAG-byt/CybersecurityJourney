## Hello, I'm Matias 👋
With three years of experience conducting physical threat intelligence analysis, person of interest investigations, and OSINT research at a leading global risk consultancy, I have decided to transition into to the field of cybersecurity given the shared tradecraft that underpins both sectors sector: structured analysis, adversary profiling, and clear, actionable reporting for high-stakes decision-makers. 

<h2>🧭Professional Values</h2>
My core values of precision, discretion, and a genuine commitment to protecting people from harm align directly with the mission of security-focused organisations, where the quality of intelligence determines the outcomes on the ground. 

<h2>🎯Objective</h2>
I am now building on this foundation by developing technical cybersecurity skills and platform expertise, with the goal of applying my analytical depth and multilingual reach to help organisations anticipate, identify, and respond to the evolving threats.

## 📂 Projects

Portfolio pieces demonstrating analytical and technical work across cybersecurity domains:

### 🕵️ Cyber Threat Intelligence
| Project | Description |
|---|---|
| [Threat Actor Profile - Scattered Spider (G1015)](https://github.com/MAG-byt/CybersecurityJourney/blob/main/cyber-threat-intelligence/Scattered-Spider-Threat-Actor-Profile.md) | Structured intelligence assessment of Scattered Spider, a financially motivated group that breaches organisations through help-desk social engineering. Covers ATT&CK mapping, Kill Chain, infrastructure analysis, Diamond Model and confidence-rated judgements. |
| [Vulnerability/Exploit Intelligence Brief - CVE-2026-76461](https://github.com/MAG-byt/CybersecurityJourney/blob/main/cyber-threat-intelligence/CVE-2026-76461-Intelligence%20Brief.md) | CVE-2026-76461 is a critical (CVSS 9.8) SQL injection vulnerability in Cisco AsyncOS Software for Cisco Secure Email Gateway (SEG) appliances. |
| [APT TTP Matrix: State-linked Groups Mapped to ATT&CK](https://github.com/MAG-byt/CybersecurityJourney/tree/main/cyber-threat-intelligence/apt-ttp-matrix) | Interactive explorer of 88 threat groups linked to China, Russia, North Korea, Iran and the Middle East, built from a community APT spreadsheet and MITRE ATT&CK. Walks through technique heat maps, group comparisons, vendor name decoding and shared-tooling analysis, with confidence-rated findings. |

### 🐍 Python Security Automation

Small, focused Python scripts that automate routine analyst tasks: validating access, parsing logs, and triaging indicators.

| Project | Description |
| --- | --- |
| [Login Access Control Checker](https://github.com/MAG-byt/CybersecurityJourney/blob/main/python-security-automation/Login%20Access%20Control%20Checker.md) | Validates a username and device ID against approved lists, distinguishing unapproved users from approved users on the wrong device. |
| [Login Log IP Extraction & Flagging](https://github.com/MAG-byt/CybersecurityJourney/blob/main/python-security-automation/Login%20Log%20IP%20Extraction%20%26%20Flagging.md) | Uses regex to extract IP addresses from raw login logs and checks each against a list of previously flagged addresses. |


### 🛡️ SOC-DFIR Analysis

Hands-on investigation of suspicious activity: triaging alerts, analysing evidence, extracting indicators and turning findings into detection logic.

| Project | Description |
| ------- | ----------- |
| [Phishing Email Forensics](https://github.com/MAG-byt/CybersecurityJourney/blob/main/SOC%20Analysis%20/phishing-email-forensics.md) | Single-sample case study of a "TV Licensing" payment phishing email that passed SPF, DKIM and DMARC. Covers header analysis, Unicode and HTML obfuscation, social engineering techniques, IOC extraction and a proposed email gateway detection rule. |
| [Firewall log triage tool](https://github.com/MAG-byt/CybersecurityJourney/blob/main/SOC%20Analysis%20/firewall%20_log_triage_tool.md) | This project builds a command-line Python tool that summarises a large firewall log CSV: it counts allowed and denied connections, ranks the source IPs with the most denied connections, and flags how many of those hit sensitive ports. |
| [LSASS Credential Dumping: Investigation and Detection](https://github.com/MAG-byt/CybersecurityJourney/tree/main/SOC%20Analysis%20/cloud-siem-detection-lab) | Cloud SIEM lab in Elastic Security: loaded a real LSASS memory dump attack (OTRF dataset), reconstructed it event by event from Sysmon and Windows Security logs, hunted it with KQL, and wrote two detections in Elastic and Sigma mapped to MITRE ATT&CK T1003.001. |
