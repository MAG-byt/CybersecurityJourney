# APT TTP Matrix: State-linked Groups Mapped to MITRE ATT&CK

> An interactive explorer of 88 threat groups linked to China, Russia, North Korea, Iran and the Middle East, built from a community APT spreadsheet and MITRE ATT&CK v20.1. It lets an analyst compare groups by country, technique and malware, and trace the similarities between them. This write-up walks through each view with a screenshot, the question it answers and what it shows.
> **Facts read from the data** are stated plainly. **Analyst inference** is labelled as such.

![Overview of the APT TTP Matrix](screenshots/01-overview.png)

| Field | Detail |
| --- | --- |
| **Scope** | 88 groups: China 41, Russia 17, Iran 16, North Korea 8, Middle East 6 (81 state-linked, 7 financially motivated) |
| **Coverage** | 455 ATT&CK techniques and 807 malware families and tools |
| **Data** | APT Groups and Operations spreadsheet (version of 13 Nov 2026, CC BY 4.0) and MITRE ATT&CK Enterprise v20.1 |
| **Views** | ATT&CK heat map, group comparison, Navigator export, name decoder, naming taxonomies, malware ranking, shared-tooling network, group profiles |
| **Method** | See [methodology.md](methodology.md) |

---

## 1. Why I built it

In my physical threat intelligence work, the first step in any assessment was working out who we were dealing with. Cyber threat intelligence has the same problem, made worse by naming: one group can carry more than 20 names across vendors, and reports rarely say which other names they mean. I wanted one place to answer three questions quickly:

1. Which group is a report talking about?
2. How does a group, or a whole country's set of groups, actually operate according to ATT&CK?
3. Where do groups overlap, and how much weight should an overlap carry?

---

## 2. Data and method (summary)

- **Groups and names** come from the community-maintained *APT Groups and Operations* spreadsheet (China, Russia, North Korea, Iran and Middle East tabs).
- **Techniques, software and descriptions** come from MITRE ATT&CK v20.1, which records techniques per group from public reporting.
- Groups were matched to ATT&CK by the sheet's ATT&CK ID first, then by alias. I removed doubtful alias matches by hand. Groups ATT&CK does not profile were left out.
- **Malware and tools** combine both sources. Dual-use tools (Mimikatz, PsExec, system utilities) are hidden by default so they do not dominate the overlap views.
- A shared tool is **distinctive** when 3 or fewer of the 88 groups use it, and **common** when 4 or more do.

Full detail, including every limitation, is in [methodology.md](methodology.md).

---

## 3. Walkthrough

### 3.1 Regional heat map: Russia

**Question:** which techniques does one country's set of groups rely on most?

![ATT&CK heat map for Russia-linked groups](screenshots/02-heatmap-russia.png)

**How to read it:** only techniques used by the selected groups appear. The darker the cell, the more groups use it, and the number in the corner is the count. Indented cells are sub-techniques.

**Finding:** across the 17 Russia-linked groups, T1059.001 PowerShell and T1566.001 Spearphishing Attachment are each used by 14, and T1204.002 Malicious File by 13. The Russia set includes six financially motivated groups (Carbanak, FIN6, FIN7, FIN8, TA505, TA551). With only the 11 state-linked groups, PowerShell still leads (10 of 11), followed by T1005 Data from Local System and Spearphishing Attachment (9 each).

### 3.2 Technique detail

**Question:** what is this technique, and who uses it?

![Tooltip for T1566.001 Spearphishing Attachment](screenshots/03-technique-tooltip.png)

**How to read it:** clicking a cell pins the ATT&CK definition, the groups in the current selection that use it, and a link to attack.mitre.org.

**Finding:** Spearphishing Attachment is used by espionage groups (APT28, APT29, Star Blizzard) and criminal groups (FIN7, TA505) alike. *Inference:* a technique this common tells you how an intrusion started, not who is behind it.

### 3.3 Comparing APT28, APT29 and Sandworm

**Question:** do Russia's best-known groups share one playbook?

![APT28, APT29 and Sandworm Team compared](screenshots/04-compare-russia.png)

**How to read it:** with two or three groups selected, each cell shows a coloured marker for every group that uses the technique. The counters above the matrix show what all of them share and what is unique to each.

**Finding:** the three groups use 176 techniques between them, but only 16 are shared by all three. APT28 has 51 techniques the other two lack, APT29 has 33 and Sandworm has 46. ATT&CK attributes them to different organisations: APT28 to GRU unit 26165, Sandworm to GRU unit 74455 and APT29 to the SVR. *Inference:* the small shared core fits three services with separate missions (military espionage, destructive operations and foreign intelligence), rather than one national playbook.

### 3.4 ATT&CK Navigator export

**Question:** can the output be used in standard CTI tooling?

![Navigator layer export panel](screenshots/05-navigator-export.png)

**How to read it:** any filtered view exports as an ATT&CK Navigator layer. Each technique's score is the number of selected groups that use it.

**Finding:** two example layers are in [navigator-layers/](navigator-layers/): all Russia-linked groups, and APT28 vs APT29 vs Sandworm. They open in the [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) through *Open Existing Layer → Upload from local*.

### 3.5 Name decoder

**Question:** which group is a report actually talking about?

![Name decoder resolving STRONTIUM to APT28](screenshots/06-name-decoder.png)

**How to read it:** type any vendor name. The decoder finds the group, lists its names by source, and explains what each name's pattern says about suspected origin.

**Finding:** STRONTIUM resolves to APT28, which carries 25 names across ATT&CK and the spreadsheet. The decoder shows that Fancy Bear (CrowdStrike), IRON TWILIGHT (Secureworks), Forest Blizzard (Microsoft) and Fighting Ursa (Unit 42) all encode Russia, while APT28 (Mandiant), Group 74 (Talos) and TG-4127 (Secureworks, old scheme) are origin-neutral numbers. It also flags Microsoft's 2023 rename of STRONTIUM to Forest Blizzard.

### 3.6 Naming taxonomies

**Question:** how do vendors encode a group's origin in its name?

![Vendor naming taxonomies by country](screenshots/07-naming-taxonomy.png)

**How to read it:** one row per country, one column per vendor. Rows for the selected regions are highlighted.

**Finding:** most vendors give each country one word from a theme. CrowdStrike uses animals (Panda for China, Bear for Russia, Chollima for North Korea, Kitten for Iran), Secureworks uses metals (BRONZE, IRON, NICKEL, COBALT), Unit 42 uses constellations (Taurus, Ursa, Pisces, Serpens) and Microsoft uses weather (Typhoon, Blizzard, Sleet, Sandstorm). Mandiant's APT numbers deliberately say nothing about origin. Knowing these themes lets an analyst place a new name before looking it up.

### 3.7 Malware and tools ranking

**Question:** which malware is shared most widely, and what does that say about attribution?

![Malware ranked by number of groups](screenshots/08-malware-ranking.png)

**How to read it:** each item is ranked by how many selected groups use it. The coloured bar shows how those groups split by region.

**Finding:** Cobalt Strike tops the list with 15 groups across four regions (China 7, Russia 5, Iran 2, North Korea 1). PlugX is used by 13 groups, all China-linked, and PoisonIvy by 12, 11 of them China-linked. *Inference:* Cobalt Strike on its own says almost nothing about who is behind an intrusion, while PlugX is a meaningful, though not conclusive, regional indicator.

### 3.8 Shared tooling network

**Question:** do groups from different countries share distinctive tools?

![Shared tooling network with the Sandworm and APT38 link selected](screenshots/09-shared-tooling.png)

**How to read it:** circles are groups, clustered by region and sized by how many tools they have. Solid lines join groups that share at least one distinctive tool; dashed lines join groups that share only common ones. Clicking a line shows the evidence.

**Finding:** 58 of the 88 groups share malware with at least one other group: 42 links are distinctive and 321 common only. Just 5 distinctive links cross regions:

| Link | Shared tool | Assessment |
| --- | --- | --- |
| Sandworm (Russia) and APT38 (North Korea) | KillDisk | Wiper first seen in Ukraine in 2015–16; new variants later hit Latin American financial firms in 2018 ([Trend Micro](https://www.trendmicro.com/en_us/research/18/f/new-killdisk-variant-hits-latin-american-financial-organizations-again.html)). Reuse is more likely than cooperation |
| APT33 (Iran) and APT38 (North Korea) | DarkComet | Commodity remote access tool, widely available |
| Dragonfly (Russia) and Mustang Panda (China) | Nmap | Public network scanner |
| FIN7 (Russia) and Fox Kitten (Iran) | SystemBC | Malware sold to criminal customers |
| TA505 (Russia) and Kimsuky (North Korea) | Amadey | Loader sold on criminal forums |

*Inference:* none of the five cross-region links is strong evidence of cooperation. Each tool is public, sold, or known to have been reused. "Distinctive" in this dataset only means rare among these 88 groups, so every link still needs checking against the source reporting.

### 3.9 Group profile: APT29

**Question:** what does a one-page summary of a group look like?

![APT29 profile](screenshots/10-group-profile.png)

**How to read it:** each profile brings together the ATT&CK description, every known name, techniques by tactic, operations, targets, malware and the spreadsheet's sources.

**Finding:** APT29 has 66 recorded techniques, weighted towards Persistence (15) and Privilege Escalation (13), with listed operations including the SolarWinds supply chain attack. *Inference:* the weighting fits a group known for long, quiet access for intelligence collection.

---

## 4. Key findings

| # | Judgement | Type | Confidence | Why |
| --- | --- | --- | --- | --- |
| 1 | Groups from the same country do not share one playbook: APT28, APT29 and Sandworm share only 16 of 176 techniques | Fact (from ATT&CK) | **Moderate** | ATT&CK records only publicly reported techniques, so the real overlap may be larger |
| 2 | The most common techniques (PowerShell, Spearphishing Attachment, Ingress Tool Transfer) are poor attribution evidence | Inference | **High** | Each is used by state and criminal groups across several regions |
| 3 | Widely shared malware such as Cobalt Strike says little about attribution, while PlugX points strongly to a China-linked group | Fact + inference | **Moderate** | PlugX is recorded only for China-linked groups in this set, but tools are sold, leaked and copied |
| 4 | None of the five cross-region distinctive tool links shows cooperation between states | Inference | **Moderate** | Each tool is public, sold or known to have been reused |
| 5 | Name resolution is a core analyst task: one group can carry 25 names, and vendor themes reveal suspected origin | Fact | **High** | Shown directly by the name decoder and taxonomy table |

**Attribution basis and gap:** everything here rests on public reporting collected by ATT&CK and the spreadsheet. The data has no code lineage, infrastructure or incident-level evidence, so overlaps are leads for further work, not proof.

---

## 5. Limitations

- **Attribution is uncertain.** The [spreadsheet's author](https://docs.google.com/spreadsheets/u/1/d/1H9_xaxQHpWaa4O_Son4Gx0YOIzlcBWMsdvePFX68EKU/pubhtml) warns that many mappings rest on a single incident and may be wrong or out of date.
- **Vendors split and merge groups differently,** so one ATT&CK group may cover activity another vendor tracks as several clusters.
- **ATT&CK coverage is uneven.** Well-studied groups have far more recorded techniques, which affects every count.
- **Sectors are approximate.** They were derived from free text and are used only as a filter.

---

## 6. How it was built

A single HTML page with D3.js for the network view, reading one JSON file built from the spreadsheet and the ATT&CK Enterprise STIX data. I designed the questions each view answers, the filters and the analysis in this write-up. The page code was written with help from Claude, an AI assistant.

## 7. Skills demonstrated

- MITRE ATT&CK mapping and ATT&CK Navigator layers
- Threat actor naming taxonomies and alias resolution
- Tool overlap analysis with confidence-rated judgements
- Data cleaning and matching across two sources
- Data visualisation for analysts

---

## 8. Sources and credits

1. *APT Groups and Operations* spreadsheet, community-maintained, version last edited 13 Nov 2026. Licensed CC BY 4.0. [Link](https://docs.google.com/spreadsheets/u/1/d/1H9_xaxQHpWaa4O_Son4Gx0YOIzlcBWMsdvePFX68EKU/pubhtml)
2. MITRE ATT&CK Enterprise v20.1. © The MITRE Corporation, used under the [ATT&CK terms of use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/). [Link](https://attack.mitre.org/)
3. Trend Micro, *New KillDisk Variant Hits Latin American Financial Organizations Again* (2018). [Link](https://www.trendmicro.com/en_us/research/18/f/new-killdisk-variant-hits-latin-american-financial-organizations-again.html)
