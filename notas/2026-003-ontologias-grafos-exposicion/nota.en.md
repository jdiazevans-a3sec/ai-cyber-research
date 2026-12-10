---
title: "What standards do not say about the attack surface: coverage of STIX, OCSF, D3FEND, UCO and CycloneDX for exposure graphs"
author: "Javier Díaz Evans"
date: "2026-12-07"
lang: en
abstract: |
  Exposure graphs bring together inventory, identities, vulnerabilities, controls and threat intelligence to reason about attack paths. For these graphs to be portable and exchangeable, they should rest on open standards. We define a minimal reference schema of 16 entities, 13 relationships and 4 cross-cutting properties, and measure how much of it each of five standards covers: STIX 2.1, OCSF 1.6, D3FEND 1.6, UCO and CycloneDX 1.6. Every mapping is verified automatically against the official file of the standard (81 terms verified). No standard covers more than 70% on its own (OCSF 0.70; STIX 0.58; D3FEND 0.36; CycloneDX 0.24; UCO 0.15). Combining them reaches 92%, but five concepts have no exact equivalent in any of them: reachability between assets, membership of a network zone, the ability of an identity to authenticate to an asset, temporal validity of a fact, and AI agents. These are precisely the concepts that build the defender's attack paths. We propose treating them as a common extension, aligned with the existing standards.
---

> English version of the Spanish original (`nota.md`). In case of discrepancy, the Spanish text prevails.

# 1. Introduction and research question

Continuous exposure management needs a model of the environment: which assets exist, who can get into them, what software they run, what vulnerabilities they have, which controls protect them and which threats use those weaknesses. Many platforms build that model as a graph, but each with its own schema, which prevents comparing, auditing or moving the data between tools.

There are mature open standards for parts of the problem: STIX for threat intelligence, OCSF for events and findings, D3FEND for defensive techniques, UCO for forensic observables and CycloneDX for component inventories. **Question**: do they cover, alone or combined, what an exposure graph needs? What is missing?

# 2. Related work

STIX 2.1 (OASIS) models intelligence domain objects and their relationships. OCSF defines a schema for events and findings, with graph objects since version 1.5. D3FEND is an OWL ontology of countermeasures linked to ATT&CK. UCO is an ontology for forensic investigation and cybersecurity. CycloneDX describes software components, services and vulnerabilities. Attack-path tools such as BloodHound publish their own schemas with capability relationships (for example, being able to log on to or administer a machine). As far as we know, there is no published measurement of how much of a complete exposure graph these standards cover.

# 3. Method

**Reference schema**. It was defined from the exposure management and attack-path literature, without following any specific product:

- *16 entities*: asset, identity, software component, vulnerability, weakness (CWE), exposure (a vulnerability present on an asset), security control, attack technique, threat actor, campaign, indicator, alert, incident, network zone, cloud account and AI agent.
- *13 relationships*: asset runs software; software has vulnerability; vulnerability is an instance of weakness; identity can authenticate to asset; identity is member of group; asset reaches asset; asset in zone; control mitigates technique; actor uses technique; actor or campaign targets target; indicator indicates threat; campaign attributed to actor; alert about asset and case.
- *4 cross-cutting properties*: provenance, confidence, temporal validity (from/to) and observation time of each fact.

**Mappings**. For each concept and standard a fit is assigned: exact (E, 1 point), partial (C, 0.5) or none (N, 0). It is partial if the term exists but with different semantics: for example, an observed event versus a persistent capability, or a text attribute versus an entity. Every E or C term comes with an evidence string that a script searches for in the downloaded official file (STIX and CycloneDX JSON schemas, STIX HTML specification, OCSF public API, D3FEND JSON-LD, UCO Turtle).

**Metrics**. Coverage per standard (mean points per concept class) and coverage of the union (best fit of any standard for each concept).

# 4. Results

All 81 assigned terms appear in the official files.

| Standard | Entities | Relationships | Properties | Total |
| --- | --- | --- | --- | --- |
| OCSF 1.6 | 0.88 | 0.46 | 0.75 | **0.70** |
| STIX 2.1 | 0.56 | 0.50 | 0.88 | 0.58 |
| D3FEND 1.6 | 0.50 | 0.31 | 0.00 | 0.36 |
| CycloneDX 1.6 | 0.25 | 0.19 | 0.38 | 0.24 |
| UCO | 0.22 | 0.00 | 0.38 | 0.15 |
| **Union of the five** | 0.97 | 0.88 | 0.88 | **0.92** |

**Each standard sees one part.** OCSF is the most complete in entities, because it describes what sensors observe (devices, users, findings, cloud). STIX dominates intelligence relationships: uses, targets, indicates, attributed to, mitigates. D3FEND contributes knowledge topology (runs, member of, connects) and controls, but as an ontology of classes, not instances. CycloneDX covers the component → vulnerability → CWE chain well. UCO, oriented to forensics, barely covers exposure relationships.

**What none of them covers.** Five concepts have no exact equivalent in any standard:

1. **Asset reaches asset**: OCSF records observed connections and D3FEND has `connects`, but nobody models *possible* reachability, which is the basis of an attack path.
2. **Asset in zone**: it exists only as a text attribute (`zone` in OCSF).
3. **Identity can authenticate to asset**: OCSF records authentications that happened; the capability to do so is not modelled.
4. **Temporal validity of a fact**: STIX has it only for indicators; no standard allows saying "this relationship was true between such and such dates".
5. **AI agent**: none models it as an actor that decides and acts in the version analysed.

# 5. Discussion

The gaps are not random. Existing standards describe *what happened* (events, findings, intelligence) or *what is known in general* (techniques, countermeasures, components). What is missing is *what could happen in this environment*: access capabilities, reachability and segmentation, with their validity over time. That is exactly what distinguishes an exposure graph from an event or intelligence repository, and it explains why every attack-path product invents its own schema.

The practical proposal is not to create a new standard but a small extension, with its own IRIs and aligned with the five: entities from the standards where they exist (OCSF `device`, STIX `attack-pattern`, D3FEND `DefensiveTechnique`, CycloneDX `component`) and five new elements with capability semantics (`puede_alcanzar` "can reach", `en_zona` "in zone", `puede_autenticarse_en` "can authenticate to"), per-fact temporal validity (`valido_desde` "valid from", `valido_hasta` "valid until") and a class for AI agents. Expressed in LinkML or SHACL, it would allow exposure graphs to be validated and exchanged without depending on a vendor.

# 6. Limitations and threats to validity

- The reference schema and the fits are the expert judgement of a single author. The script verifies that the terms *exist*, not that the E/C/N assignment is correct; a second independent evaluation with an agreement measure would strengthen the result.
- Weighting all concepts equally is a simplification; in an attack-path graph, capability relationships weigh more.
- Specific versions are analysed. OCSF 1.9, later than the 1.6 used here, adds objects for AI agents, which would reduce the uncovered concepts to four.
- Other relevant schemas, such as BloodHound's or those of cloud providers, are not included because they are product-specific or limited in domain.

# 7. Conclusions and future work

No open standard covers an exposure graph on its own, and their union leaves out capability relationships and temporal validity, which are the core of attack paths. We propose a minimal extension aligned with the existing standards.

Future work: (1) a second independent evaluation of the mapping; (2) publish the extension in LinkML with SHACL validation and a set of example synthetic graphs; (3) repeat the measurement with OCSF 1.9 and the next version of STIX.

# Reproducibility

`experimento/mapeo.csv` contains the 165 assignments with their evidence. `experimento/reproducir.sh` downloads the official files and runs `cobertura.py`, which fails if any term does not appear. Results of this version in `experimento/resultados.json`.

# References

- OASIS. *STIX Version 2.1*. https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html
- OCSF. *Open Cybersecurity Schema Framework, 1.6.0*. https://schema.ocsf.io/
- MITRE. *D3FEND 1.6.0*. https://d3fend.mitre.org/
- Cyber Domain Ontology. *Unified Cyber Ontology (UCO)*. https://github.com/ucoProject/UCO
- OWASP. *CycloneDX 1.6*. https://cyclonedx.org/specification/overview/
- SpecterOps. *BloodHound*. https://github.com/SpecterOps/BloodHound
- LinkML. https://linkml.io/
- W3C. *Shapes Constraint Language (SHACL)*. https://www.w3.org/TR/shacl/
