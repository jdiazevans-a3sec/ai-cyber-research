---
title: "Does the CWE→CAPEC→ATT&CK chain attribute techniques to a vulnerability? An evaluation with open data"
author: "Javier Díaz Evans"
date: "2026-12-07"
lang: en
abstract: |
  Exposure management platforms need to know which MITRE ATT&CK technique each vulnerability (CVE) enables, so that it can be matched against detection coverage and threat intelligence. A frequently proposed route is to chain public catalogues: CVE → CWE → CAPEC → ATT&CK. We evaluate that chain with open data on two sets: the CISA KEV catalogue (1,814 exploited CVEs) and the 827 CVEs with techniques assigned by hand by the Center for Threat-Informed Defense (CTID). The chain produces any technique for only 30% of KEV CVEs, and when it does, it returns a cloud of 7 techniques (median; 25 at the 90th percentile). Against the CTID mappings, it hits at least one parent technique for 17.7% of the CVEs for which it produces a result, with mean precision of 0.09 and mean recall of 0.11; a trivial baseline that always predicts T1190 hits 32.9% on the same subset. The chain describes what an attacker can do with a *class* of weakness, mostly defence evasion and persistence, not how a specific CVE is exploited. We conclude that it should not be used to assert the technique of a CVE, only as a low-confidence hint labelled with its provenance.
---

> English version of the Spanish original (`nota.md`). In case of discrepancy, the Spanish text prevails.

# 1. Introduction and research question

Prioritising vulnerabilities by CVSS or EPSS does not say whether the organisation could *detect* their exploitation. For that, each CVE must be translated into ATT&CK techniques and matched against the coverage of the detection rules. The translation is the weak link: good manual mappings cover few CVEs, and many tools fall back on language models, which are not reproducible and do not state provenance.

An attractive alternative is to use only public MITRE and NIST catalogues: NVD or the CVE List assign one or more weaknesses (CWE) to each CVE; the CWE catalogue relates them to attack patterns (CAPEC); and CAPEC includes, for some of its patterns, a mapping to ATT&CK techniques. Some commercial services advertise graphs of hundreds of thousands of links built this way.

**Question**: does the CVE → CWE → CAPEC → ATT&CK chain attribute the right techniques to a CVE?

Hypotheses, stated before measuring:

- **H1 (coverage)**: the chain produces at least one technique for most exploited CVEs.
- **H2 (hit)**: when it produces techniques, it includes at least one of those assigned by experts in most cases.
- **H3 (usefulness)**: it beats a trivial baseline.

# 2. Related work

CTID published a methodology to map CVEs to ATT&CK by exploitation technique and impact, with a set of about 840 hand-labelled CVEs, and later mappings of the KEV catalogue in Mappings Explorer. Several works use language models or text classifiers on the CVE description to predict techniques. CAPEC documents its ATT&CK mappings as pattern relations, not vulnerability relations. This note does not propose a new method: it measures, with public data, a widespread practice that we have not found explicitly evaluated.

# 3. Method

**Data** (all public, downloaded on 7 December 2026; SHA-256 fingerprints in `meta.yaml`):

| Source | Use | Size |
| --- | --- | --- |
| CISA KEV (official GitHub mirror, `cwes` column) | Chain coverage | 1,814 CVEs |
| CWE catalogue (view 1000, CSV) | CWE → CAPEC (`Related Attack Patterns`) | — |
| CAPEC catalogue (view 1000, CSV) | CAPEC → CWE (`Related Weaknesses`) and CAPEC → ATT&CK (`Taxonomy Mappings`) | 559 patterns, 177 with ATT&CK |
| CTID `attack_to_cve` | Reference: techniques assigned by experts | 827 CVEs with a technique |
| CVE List v5 (JSON records) | CWEs of the CTID CVEs (CNA and ADP containers) | 836 records |

**Procedure**. For each CVE we take its specific CWEs (discarding `NVD-CWE-Other` and `NVD-CWE-noinfo`), obtain the related CAPECs in either direction and collect the ATT&CK techniques of those CAPECs. As reference we use the union of the CTID primary impact, secondary impact, exploitation technique and uncategorised columns.

**Metrics**. Coverage (fraction of CVEs with at least one technique); size of the predicted set; hit (at least one technique in common); mean precision and recall. *Parent* techniques are compared (T1574.010 counts as T1574) so as not to penalise granularity differences; the exact hit is also reported.

**Baseline**. Always predict the most frequent technique in the reference (T1190, *Exploit Public-Facing Application*).

# 4. Results

**Coverage on KEV**. 90% of KEV CVEs have a specific CWE and 68% reach some CAPEC, but only **30%** (543 of 1,814) reach any technique, because only 32% of CAPEC patterns have an ATT&CK mapping. When there is a result, the chain returns a median of **7 techniques** per CVE, and 25 at the 90th percentile. **H1 refuted.**

**Hit against CTID**. Of the 827 CVEs with a reference technique, 457 (55%) have a specific CWE in the CVE List and 158 obtain some technique through the chain.

| Metric (n = 158) | CWE→CAPEC→ATT&CK chain | "Always T1190" baseline |
| --- | --- | --- |
| At least one parent technique in common | 28 (17.7%) | 52 (32.9%) |
| At least one exact technique in common | 9 (5.7%) | — |
| Mean precision (parent technique) | 0.09 | — |
| Mean recall (parent technique) | 0.11 | — |
| Parent techniques per CVE (median) | 6 | 1 |

Over all 827, the chain hits 3.4% of CVEs and the baseline 23.9%. **H2 and H3 refuted.**

**Why it fails**. The techniques the chain produces most are T1574 (*Hijack Execution Flow*), T1027 (*Obfuscated Files or Information*), T1562 (*Impair Defenses*), T1553 and T1036: evasion and persistence. The most frequent in the reference are T1190, T1203 (*Exploitation for Client Execution*), T1059, T1068 and T1499: initial access, execution, privilege escalation and impact. The chain answers "what can an attacker do with this class of weakness?", while the operational question is "how is this CVE exploited and what does it achieve?".

# 5. Discussion

The result has a practical consequence: a graph of hundreds of thousands of CVE→ATT&CK links built this way has a lot of volume and little signal. Used to prioritise against detection coverage, it would flag as "undetected" techniques that play no part in the exploitation and leave out those that do.

The chain keeps value in two uses: describing the *class* of attack in the remediation sheet ("fix the class, not the CVE") and serving as a low-confidence hint for CVEs with no better source. In both cases the link must keep its provenance, with a confidence order such as: expert mapping > threat intelligence > language model > catalogue chain.

# 6. Limitations and threats to validity

- The CTID reference dates from 2021 and is biased towards certain products and years; the current ATT&CK version may have renamed or split techniques.
- The CWEs of the CTID CVEs are taken from the CVE List, not from NVD. NVD assigns CWEs to more CVEs, so the coverage measured here is a lower bound; the hit rate *conditional* on having a result should not change for that reason, but we have not checked it.
- The KEV and CTID sets barely overlap, so coverage and hit rate are measured on different populations.
- Comparing at parent-technique level favours the chain; even so, it stays below the baseline.
- The language-model alternative is not yet evaluated (see future work).

# 7. Conclusions and future work

The CVE→CWE→CAPEC→ATT&CK chain does not correctly attribute the techniques of a CVE: it covers a minority of exploited CVEs, returns large sets and hits less often than always predicting the most common technique. It should not be used to assert the technique of a CVE.

Future work: (1) repeat with NVD CWEs and the more recent CTID KEV mappings; (2) evaluate, with the same protocol, prediction by open language models run locally, measuring hit rate, run-to-run variability and hallucination of non-existent techniques; (3) measure whether a model that combines the CVE description with the chain as context beats both.

# Reproducibility

`experimento/reproducir.sh` downloads the data and runs `cadena.py`. The results of this version are in `experimento/resultados.json`. The catalogues are updated frequently; to obtain exactly these figures, use the files with the fingerprints given in `meta.yaml`.

# References

- CISA. *Known Exploited Vulnerabilities Catalog*. https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- MITRE. *Common Weakness Enumeration (CWE)*. https://cwe.mitre.org/
- MITRE. *Common Attack Pattern Enumeration and Classification (CAPEC)*. https://capec.mitre.org/
- MITRE. *ATT&CK*. https://attack.mitre.org/
- Center for Threat-Informed Defense. *Mapping ATT&CK to CVE for Impact*. https://ctid.mitre.org/projects/mapping-attck-to-cve-for-impact/
- Center for Threat-Informed Defense. *attack_to_cve* (dataset). https://github.com/center-for-threat-informed-defense/attack_to_cve
- Center for Threat-Informed Defense. *Mappings Explorer: KEV*. https://center-for-threat-informed-defense.github.io/mappings-explorer/external/kev
- CVE Program. *cvelistV5*. https://github.com/CVEProject/cvelistV5
