---
title: "Does each sector have its own detection gaps? Coverage of 7,028 public rules over the techniques of the ATT&CK groups that target each sector"
author: "Javier Díaz Evans"
date: "2026-12-16"
lang: en
abstract: |
  Detection engineering is often prioritized by sector: "these groups target banking, they use these techniques, and we lack rules for these ones". This note tests whether the gaps in public detection rules really change with the sector. We cross the 178 groups of MITRE ATT&CK Enterprise 20.1 and their techniques with 7,028 mature rules from three open repositories (SigmaHQ, Splunk ESCU and Elastic detection-rules), and assign each group the sectors named in its description, using a keyword extractor that is right in 38 of 40 hand-checked pairs. Some mature rule claims coverage of 90–94% of the techniques of each sector, and of 96–98% when weighted by the number of groups that use them. No sector departs from what a random set of groups of the same size would give (percentiles between 0.04 and 0.96 in 60 comparisons). Only energy has a robust repertoire of its own (24 techniques used more than by the rest even after removing its most active group); in the other sectors the specific profile is null or depends on a single group. The sector, therefore, does not explain the gaps. What does explain them is the platform and the age of the technique. By platform, exact coverage goes from 79% on Windows to 54% on macOS and 29% on ESXi. By age, techniques added to ATT&CK since 2023 are 57% covered, against 92% for older ones. In addition, one of the three repositories tags 411 rules with 12 identifiers that ATT&CK has already revoked. We conclude that a useful gap map is built by the platforms of one's own estate and by ATT&CK version, and that the sector is at most useful to order what is already missing. We also warn that a tag on a public rule is not a working detection.
---

# 1. Introduction and questions

A detection service cannot write rules for the more than 700 ATT&CK techniques and sub-techniques at once. A common way to prioritize is by threat: find the groups that target the client's sector, gather the techniques they use, and check which ones have no rule. The result is usually presented as "the detection gaps of the financial sector" or "of the healthcare sector".

That practice assumes two things: that the groups of each sector use different techniques, and that the available rules cover some techniques better than others in a way that makes the sector matter. This note tests both assumptions with open data. It answers three questions:

1. **Coverage.** What fraction of the techniques used by the groups of each sector has at least one mature public rule?
2. **Difference.** Does that fraction change with the sector more than it would with a randomly chosen set of groups?
3. **Cause.** If the gaps do not depend on the sector, what do they depend on?

# 2. Related work

ATT&CK (Strom et al., 2018) describes adversary techniques and, in its group pages, the procedures observed in public reports. DeTT&CT (Bakker and Bouman, 2019–) proposes scoring visibility (which data is collected) and detection (which rules exist) separately per technique, and prioritizing with the groups that matter to the organization. The Sightings project of the Center for Threat-Informed Defense (MITRE CTID, 2021) estimates the frequency of each technique from real observations. Virkud et al. (2024) compare how the rules of Sigma, Splunk, Elastic and Carbon Black tag ATT&CK. They find shared coverage, rarely used areas of the matrix and techniques that do not seem implementable as a rule, and conclude that ATT&CK coverage is a limited measure of posture. In practice, CardinalOps (2025) reports that the production SIEMs it analyzes cover on average 21% of ATT&CK techniques. That figure measures deployed rules, not available rules, and it is the distance this note cannot measure. We know of no work that contrasts *sector-based* prioritization with a random baseline.

# 3. Data

All sources are public and pinned (`experimento/descargar.sh`):

| Source | Version | Non-retired rules | Mature with technique |
| --- | --- | --- | --- |
| SigmaHQ (`rules`, `rules-emerging-threats`, `rules-threat-hunting`) | r2026-07-01 (552f3fe) | 3,749 | 2,874 |
| Splunk Security Content (ESCU) | v6.12.0 (e8453b2) | 2,234 | 1,919 |
| Elastic detection-rules | `main` of 2026-12-16 (3588ec2) | 2,323 | 2,235 |
| MITRE ATT&CK Enterprise | 20.1 | 178 groups, 706 current techniques and sub-techniques | — |

A rule is **mature** if its source declares it production-ready: in Sigma, status `stable` or `test` and outside the hunting folder; in ESCU, status `production` and type other than `Hunting`; in Elastic, `maturity = production` and not a building block. Retired rules, or rules in deprecated folders, are not counted.

No data from clients or from any organization is used.

# 4. Method

## 4.1 Techniques of each group

For each current group we take the techniques that ATT&CK links to it with a direct `uses` relation. As a sensitivity analysis we also use an **extended** set: the techniques of the software the group uses and of the campaigns attributed to it. We leave out techniques whose only tactics are Reconnaissance or Resource Development, because they happen outside the victim's network and one's own telemetry cannot see them. With direct relations, 435 visible techniques are used by some group; with the extended set, 509.

## 4.2 Sector of each group

ATT&CK has no sector field. We extract it from each group's description with a keyword dictionary for 12 sectors: financial, telecommunications, healthcare, government, defense, energy, education and research, manufacturing, technology, transportation, retail and hospitality, and media. Before searching, we remove phrases that name the attacker or a technique and not the victim, such as "sponsored by the government of", "Ministry of State Security", "social engineering" or "operational technology".

The dictionary and the excluded phrases were tuned on a first sample of 40 (group, sector) pairs, of which 33 were correct. We then checked it on a new sample of 40 pairs, with another seed: 38 correct, a precision of 95% (95% CI, Wilson: 83–99%). The two errors assign a sector from what the group steals or from the vector it uses, not from whom it targets. The sample is in `experimento/muestra_sectores.csv`. The AI assistant judged each pair; the author reviews those judgments before the note moves to reviewed. We did not measure recall: 49 of the 178 groups (28%) get no sector because their description does not name one.

## 4.3 Coverage

A technique is **covered** if at least one mature rule from any of the three sources declares it in its tags. We use two criteria:

- **Exact**: the rule tags that same technique or sub-technique.
- **By family**: it is enough that it tags the parent technique or a sibling sub-technique.

Tags that point to revoked identifiers are translated to their replacement with the `revoked-by` relation of ATT&CK 20.1. For each sector we give the fraction of covered techniques and a **weighted** version, in which each technique weighs as much as the number of groups in the sector that use it.

For the **platform**, each rule gets the ATT&CK platforms that match what it declares to read: the `logsource` in Sigma, `data_source` in ESCU and the `OS:`, `Data Source:` and `Domain:` tags in Elastic. A technique counts as covered on a platform only if a rule for that platform tags it.

## 4.4 Comparison with chance

To know whether a sector stands out, we compare its weighted coverage with that of 2,000 randomly chosen sets of groups of the same size as the sector (fixed seed). The result is the sector's percentile in that distribution, for the total and per platform (Windows, Linux, macOS, ESXi). A sector with its own gaps would land at one end.

To see whether a sector has its own repertoire, we compare, technique by technique, how many of the sector's groups use it against the rest of the groups (one-sided Fisher exact test, only techniques used by at least 3 of the sector's groups, Benjamini-Hochberg correction at 5% within each sector). As a sensitivity check we repeat the test after removing the sector's group with the most techniques.

# 5. Results

## 5.1 Coverage by sector

| Sector | Groups | Visible techniques | Covered, exact (95% CI) | Weighted | By family | Percentile vs. chance |
| --- | --- | --- | --- | --- | --- | --- |
| All groups | 178 | 435 | 86.9% (83.4–89.8) | 96.9% | 96.5% | — |
| Government | 70 | 313 | 90.7% (87.0–93.5) | 97.2% | 97.8% | 0.72 |
| Defense | 42 | 292 | 92.5% (88.9–95.0) | 97.5% | 98.0% | 0.79 |
| Financial | 26 | 259 | 93.0% (89.3–95.6) | 97.0% | 98.5% | 0.50 |
| Manufacturing | 25 | 236 | 92.4% (88.3–95.1) | 97.1% | 99.2% | 0.52 |
| Education and research | 24 | 274 | 91.2% (87.3–94.0) | 96.5% | 98.5% | 0.31 |
| Technology | 24 | 256 | 92.6% (88.7–95.2) | 96.9% | 97.7% | 0.48 |
| Telecommunications | 23 | 262 | 93.5% (89.9–95.9) | 97.1% | 98.9% | 0.54 |
| Energy | 19 | 262 | 90.1% (85.9–93.1) | 96.0% | 97.3% | 0.19 |
| Healthcare | 19 | 218 | 94.0% (90.1–96.5) | 97.7% | 98.6% | 0.74 |
| Media | 16 | 209 | 92.3% (87.9–95.2) | 96.2% | 98.6% | 0.26 |
| Retail and hospitality | 11 | 228 | 92.5% (88.4–95.3) | 96.1% | 98.2% | 0.25 |
| Transportation | 11 | 178 | 93.8% (89.3–96.5) | 97.2% | 98.3% | 0.50 |

The confidence intervals of the twelve sectors overlap. Weighted coverage ranges from 96.0% to 97.7%. No sector falls at one end of the random distribution: across the 60 comparisons (12 sectors by 5 cuts) the percentile lies between 0.04 and 0.96, and only two fall outside the 0.05–0.95 interval, which is what chance alone would produce in 60 tests. "All groups" comes out lower than any sector because it gathers more rare techniques (435, against 178–313 per sector), and those are the ones with the fewest rules.

The extended set (software and campaigns) does not change the conclusion: 509 visible techniques, 86.8% covered under the exact criterion and 93.7% weighted.

**Answer to questions 1 and 2:** mature public rules claim to cover almost everything the groups of each sector use, and the sector does not change the figure more than chance does.

## 5.2 What is missing: platform

| Platform | Visible techniques | Covered, exact (95% CI) | By family | Weighted | Most used gaps |
| --- | --- | --- | --- | --- | --- |
| Windows | 370 | 79.2% (74.8–83.0) | 92.4% | 93.3% | T1657 Financial Theft, T1566.003 Spearphishing via Service, T1199 Trusted Relationship |
| Linux | 280 | 64.6% (58.9–70.0) | 82.9% | 85.3% | T1087.002 Domain Account, T1027.002 Software Packing, T1564.003 Hidden Window |
| macOS | 280 | 53.6% (47.7–59.3) | 72.5% | 74.4% | T1057 Process Discovery, T1041 Exfiltration Over C2 Channel, T1056.001 Keylogging |
| ESXi | 107 | 29.0% (21.2–38.2) | 37.4% | 40.8% | T1036.005 Match Legitimate Resource Name or Location, T1071.001 Web Protocols, T1190 Exploit Public-Facing Application |
| IaaS | 78 | 83.3% (73.5–90.0) | 88.5% | 85.1% | T1049 System Network Connections Discovery, T1518.001 Security Software Discovery, T1654 Log Enumeration |
| SaaS | 58 | 70.7% (58.0–80.8) | 84.5% | 75.3% | T1119 Automated Collection, T1213.006 Databases |
| Office Suite | 67 | 64.2% (52.2–74.6) | 83.6% | 73.9% | T1119 Automated Collection, T1534 Internal Spearphishing |
| Identity Provider | 44 | 79.5% (65.5–88.8) | 90.9% | 83.0% | T1189 Drive-by Compromise, T1036.010 Masquerade Account Name |
| Containers | 38 | 65.8% (49.9–78.8) | 76.3% | 75.6% | T1068 Exploitation for Privilege Escalation, T1110 Brute Force |
| Network Devices | 78 | 65.4% (54.3–75.0) | 80.8% | 88.7% | T1056.001 Keylogging, T1059.004 Unix Shell, T1072 Software Deployment Tools |

The platform separates far more than the sector. Between Windows and ESXi there are 50 points of exact coverage and the intervals do not touch. Within each platform, the sector does not change the figure either: on ESXi, for example, the weighted coverage of the sectors ranges from 37% to 47%, and all their percentiles against chance lie between 0.04 and 0.96.

## 5.3 What is missing: age and ATT&CK version

| Technique added to ATT&CK | Visible techniques | Covered, exact |
| --- | --- | --- |
| Up to 2022 | 370 | 92.2% (89.0–94.5) |
| 2023–2026 | 65 | 56.9% (44.8–68.2) |

Recent techniques are the largest source of gaps. Six of the fifteen gaps most used across all groups were added since 2023, such as T1680 Local Storage Discovery (2025), T1027.016 Junk Code Insertion (2025) and T1678 Delay Execution (2025).

In April 2026, ATT&CK created the Defense Impairment tactic and revoked T1562, its sub-techniques and two sub-techniques of T1070, which became T1685, T1686 and T1689. SigmaHQ and ESCU already use the new identifiers. Elastic, in its December 2026 main branch, still tags 411 rules with 12 revoked identifiers. Without translating them, aggregate coverage drops only from 86.9% to 86.7%, but anyone who crosses that source's rules with ATT&CK 20.1 without the `revoked-by` table will see as gaps techniques that do have a rule.

## 5.4 What is missing: depth and tactic

Of the 435 visible techniques, 57 (13%) have no exact mature rule, 72 (17%) have one in only one of the three sources, 94 in two and 212 (49%) in all three. Each source alone covers considerably less than the union: SigmaHQ 67.6%, ESCU 62.3% and Elastic 76.1%. Using a single source means 11 to 25 points less than the union.

By tactic, the uncovered share of weighted use concentrates in Command and Control (7.3%), Exfiltration (7.3%), Collection (5.5%) and Stealth (4.7%). It is zero in Lateral Movement and Privilege Escalation.

## 5.5 Does each sector have its own techniques?

| Sector | Techniques tested | Sector-specific | Without the group with most techniques | Examples (sector groups; times more than the rest) |
| --- | --- | --- | --- | --- |
| Energy | 120 | 35 | 24 | T1210 Exploitation of Remote Services (7; 5.5), T1003.004 LSA Secrets (6; 5.6), T1040 Network Sniffing (5; 5.9), T1056.001 Keylogging (9; 3.2) |
| Transportation | 62 | 10 | 1 | T1071.004 DNS (4; 5.9), T1110.003 Password Spraying (4; 5.4), T1583.001 Domains (8; 2.7) |
| Retail and hospitality | 68 | 6 | 3 | T1569.002 Service Execution (5; 5.1), T1553.002 Code Signing (6; 3.5), T1486 Data Encrypted for Impact (5; 4.1) |
| Education and research | 124 | 4 | 0 | T1586.002 Email Accounts (7; 3.7), T1114.003 Email Forwarding Rule (4; 5.9) |
| Healthcare | 86 | 2 | 0 | T1087.002 Domain Account (9; 2.8), T1547.004 Winlogon Helper DLL (3; 9.4) |
| Financial, manufacturing, telecommunications | 98–109 | 1 each | 0–1 | T1543.002 Systemd Service (financial; 4; 6.9) |
| Government, defense, technology, media | 79–200 | 0 | 0–2 | — |

Only energy has its own repertoire that survives removing its group with most techniques: it keeps 24 techniques, mostly lateral movement, credential theft and network capture, consistent with intrusions that seek to reach industrial systems. In transportation, education and healthcare the profile depends on a single group: without it, it drops to 0 or 1. The large sectors (government, defense) have no specific technique because their groups are almost the whole population.

Having sector-specific techniques does not change a sector's coverage: of energy's 35 specific techniques, the 29 that telemetry can see all have some mature rule (the other 6 belong to Reconnaissance or Resource Development). They are useful for something else: choosing which techniques to emulate or hunt first at a client in that sector.

**Answer to question 3:** the gaps depend on the platform, on the age of the technique and on the rule source used, not on the sector.

# 6. Discussion: how to prioritize, then?

**The sector is not enough to order the work.** The groups that ATT&CK documents share most of their repertoire, and the most used techniques (those that dominate any group-weighted figure) are also the best covered. As a result, a "financial sector gap map" built with public rules looks very much like any other sector's. The sector can help order what is already missing, or choose what to emulate or hunt first (in energy, with its own repertoire, more than anywhere else), but not decide what is missing.

**The estate decides.** A client with ESXi hypervisors, macOS endpoints or exposed Linux servers has gaps 30 to 50 points larger than one with Windows only, and its sector does not change that. That is why the first cut of a useful gap map is the inventory: which platforms exist, and whether their telemetry reaches the SIEM. That inventory is what DeTT&CT calls visibility.

**The ATT&CK version is part of the data.** A coverage table without the ATT&CK version and without translating revoked identifiers mixes real gaps with tagging gaps. New techniques take years to get rules. Reviewing each new ATT&CK release is therefore a dated detection-engineering task, not a maintenance detail.

**A tag is not a detection.** All these figures are upper bounds. A public rule that tags a technique may cover only one procedure out of many (Virkud et al., 2024), may not be deployed, and may lack the data it needs. The distance between the 87–97% of this note and the 21% that CardinalOps (2025) reports for production SIEMs shows that the bottleneck is not finding rules, but deploying them with their telemetry and checking that they fire. An operational measure, such as detection visibility validated by emulation, should count only techniques with a detection that has fired or been validated, never available rules.

# 7. Limitations

- **ATT&CK bias.** Group pages reflect what has been published, with more state espionage (government, 70 groups) than financial crime, and their techniques are those observed in reports, not the full repertoire.
- **Circularity.** Public rules and ATT&CK pages draw on the same reports, which may inflate the coverage of documented techniques.
- **Heuristic sector.** The extractor is right in 95% of a sample, but we did not measure recall, and 28% of groups get no sector.
- **Tags, not behavior.** We did not run any rule or check that its logic detects the technique it declares.
- **Declared maturity.** Each source defines "mature" in its own way.
- **Inferred platform.** Each rule's platform comes from keywords in what it declares to read. About 7% of mature rules get none.
- **Different snapshots.** SigmaHQ is from July 2026 and the other two sources from December. A later SigmaHQ release could cover more recent techniques.

# 8. Conclusions

With public rules and ATT&CK 20.1, the sector does not explain detection gaps: the techniques of the groups of each sector are 90–94% covered (96–98% weighted) and no sector stands out from a random set of groups. What does explain the gaps is the platform (from 79% on Windows to 29% on ESXi), the age of the technique (57% for those added since 2023) and the rule source (11 to 25 points less using only one). To prioritize detection engineering we recommend starting from the inventory of platforms and their telemetry, pinning the ATT&CK version and translating revoked identifiers, and using the sector only to order what is missing. Any tag-based coverage figure is an upper bound. What matters to measure is deployed and validated detection.

# Reproducibility

`experimento/reproducir.sh` downloads the four pinned sources (`descargar.sh`, with a SHA-256 check of ATT&CK) and regenerates `reglas.json`, `sectores.json`, `muestra_sectores.csv` and `resultados.json`. It needs Python 3.11 or later and PyYAML (`requisitos.txt`), and takes about 30 seconds without the download. The comparison with chance uses seed 20261216.

# Use of AI

The experiment code and the draft of the note were written with the help of an AI assistant (Claude). The assistant judged the sector sample. The author reviews that judgment, the method, the figures and the text before the note moves to reviewed, and is responsible for the content.

# References

- Bakker, M. and Bouman, R. (2019–). *DeTT&CT: Detect Tactics, Techniques & Combat Threats*. https://github.com/rabobank-cdc/DeTTECT
- CardinalOps (2025). *State of SIEM Detection Risk*. Summary in Help Net Security, 9 June 2025: https://www.helpnetsecurity.com/2025/06/09/siem-detection-coverage/
- Elastic (2026). *detection-rules*, commit 3588ec2. https://github.com/elastic/detection-rules
- MITRE (2026). *ATT&CK Enterprise* v20.1. https://github.com/mitre-attack/attack-stix-data
- MITRE Center for Threat-Informed Defense (2021). *Sightings Ecosystem*. https://ctid.mitre.org/
- SigmaHQ (2026). *Sigma rules*, release r2026-07-01. https://github.com/SigmaHQ/sigma
- Splunk (2026). *Security Content (ESCU)* v6.12.0. https://github.com/splunk/security_content
- Strom, B. E. et al. (2018). *MITRE ATT&CK: Design and Philosophy*. MITRE Technical Report MTR180360.
- Virkud, A., Inam, M. A., Riddle, A., Liu, J., Wang, G. and Bates, A. (2024). How does Endpoint Detection use the MITRE ATT&CK Framework? *33rd USENIX Security Symposium*.
