# Methodology: APT TTP Matrix

This file explains where the data comes from, how the two sources were joined, how each view calculates its numbers, and what the data cannot tell you. The walkthrough and findings are in the [README](README.md).

---

## 1. Sources

| Source | Version | What it provides | Licence |
| --- | --- | --- | --- |
| [APT Groups and Operations](https://docs.google.com/spreadsheets/u/1/d/1H9_xaxQHpWaa4O_Son4Gx0YOIzlcBWMsdvePFX68EKU/pubhtml) spreadsheet | Last edited 13 Nov 2026 | Group names by vendor, operations, targets, modus operandi, overlaps, malware, source links, the vendor naming taxonomy table and Microsoft's 2023 renames | CC BY 4.0 |
| [MITRE ATT&CK](https://attack.mitre.org/) Enterprise | v20.1 | Group IDs, descriptions and aliases, techniques per group, software per group, tactic and technique definitions | ATT&CK terms of use |

The dataset was built on 30 Nov 2026.

---

## 2. Scope

- **Regions:** the spreadsheet's China, Russia, North Korea, Iran and Middle East tabs. Each group belongs to one region.
- **Inclusion rule:** a group is included only if ATT&CK profiles it, because the technique views depend on ATT&CK data. Groups that appear only in the spreadsheet are left out.
- **Result:** 88 groups. China 41, Russia 17, Iran 16, North Korea 8, Middle East 6.
- **Motive:** 81 groups are tagged state-linked and 7 financially motivated (Carbanak, FIN6, FIN7, FIN8, TA505 and TA551 in the Russia tab, Rocke in the China tab). They are kept because the spreadsheet lists them under those regions. The Motive filter separates them.

---

## 3. Matching spreadsheet groups to ATT&CK

1. **By ATT&CK ID.** Where the spreadsheet row gives an ATT&CK group ID, that ID is used.
2. **By alias.** Otherwise, each name in the row is compared with ATT&CK group names and aliases.
3. **Manual review.** Alias matches that looked doubtful, for example a generic name shared by unrelated clusters, were checked by hand and removed if they did not hold up.
4. **North Korea split.** The spreadsheet groups much North Korean activity under a Lazarus umbrella, while ATT&CK tracks separate groups. The ATT&CK entries are used, so AppleJeus and Contagious Interview appear as their own groups and are marked as split from the umbrella.

---

## 4. Fields and how they are built

| Field | Built from | Notes |
| --- | --- | --- |
| Techniques | ATT&CK only | Sub-techniques are kept. A technique can sit under more than one tactic, so it can appear in several matrix columns |
| Malware and tools | ATT&CK and spreadsheet combined | 807 items in total. Per group, 630 entries come from ATT&CK only, 384 from the spreadsheet only and 171 from both. Each link in the network view says which source recorded the tool for each group |
| Dual-use tools | ATT&CK software type | ATT&CK labels 72 of the items as *tool* (for example Mimikatz, PsExec, system utilities) rather than malware. They are hidden by default and can be switched on |
| Names | ATT&CK aliases plus every vendor column in the spreadsheet | Duplicates are removed, keeping the first source |
| Sectors | Spreadsheet target text (64 groups) or ATT&CK description (24 groups) | Derived from the free text into 12 sectors. Approximate, used only as a filter |
| Operations, targets, modus operandi, overlaps, source links | Spreadsheet | Shown as written |

---

## 5. How each view calculates its numbers

- **Heat map.** For the selected groups, each technique's count is the number of groups that use it. Shading scales from 1 to the highest count in the current selection, so shades are relative to that selection, not comparable across screenshots.
- **Comparison.** With two or three groups selected, *shared by all* counts techniques every selected group uses, and *unique to X* counts techniques only group X uses.
- **Navigator layer.** Score = number of selected groups using the technique. One entry per technique and tactic, with the group names in the comment field. Layer format 4.5, Navigator 5.2.0, ATT&CK 20.
- **Name decoder.** Matches the typed name against every known name. Origin explanations come from turning the spreadsheet's naming taxonomy table into patterns (for example *[X] Bear*, *IRON [X]*, *Blizzard*) and testing each of the group's names against them.
- **Malware ranking.** Tools ranked by how many selected groups use them, with the bar split by region.
- **Shared-tooling network.** Two groups are linked when they share at least one tool (dual-use tools excluded unless switched on). A shared tool is **distinctive** when 3 or fewer of all 88 groups use it, and **common** otherwise. Solid lines have at least one distinctive tool; line thickness grows with the number of distinctive tools.

---

## 6. Limitations

1. **Attribution is uncertain.** The [spreadsheet's author](https://docs.google.com/spreadsheets/u/1/d/1H9_xaxQHpWaa4O_Son4Gx0YOIzlcBWMsdvePFX68EKU/pubhtml) warns that many mappings rest on a single incident and may be wrong or out of date.
2. **Vendors draw group boundaries differently.** One ATT&CK group can cover clusters that other vendors track separately, and the reverse.
3. **ATT&CK reflects public reporting.** Groups that are well studied, or that target Western organisations, have more recorded techniques. A missing technique means *not publicly reported*, not *not used*.
4. **"Distinctive" is relative to this dataset.** A tool used by 2 of these 88 groups can still be public or for sale (Nmap, DarkComet, Amadey and SystemBC all count as distinctive here). Every link needs checking against the source reporting.
5. **Tools are shared for many reasons.** A common tool can point to a shared developer or supplier, but tools are also sold, leaked, stolen and copied.
6. **Sector tags are approximate.** They are derived from free text.
7. **Point in time.** The figures reflect the spreadsheet as of 13 Nov 2026 and ATT&CK v20.1. Both change regularly.

---

## 7. Reproducing the screenshots

Screenshots were taken on 21 Dec 2026 in a headless Chromium browser at 1440 px wide and 2× pixel density, in the light theme. The filter settings for each one:

| File | Filters |
| --- | --- |
| `01-overview.png` | No filters |
| `02-heatmap-russia.png` | Region: Russia |
| `03-technique-tooltip.png` | Region: Russia, T1566.001 cell clicked |
| `04-compare-russia.png` | Groups added: APT28, APT29, Sandworm Team |
| `05-navigator-export.png` | As 04, export panel opened |
| `06-name-decoder.png` | Decoder input: STRONTIUM |
| `07-naming-taxonomy.png` | All regions |
| `08-malware-ranking.png` | No filters, dual-use tools off |
| `09-shared-tooling.png` | No filters, Sandworm Team and APT38 line selected |
| `10-group-profile.png` | APT29 profile opened from the decoder |
