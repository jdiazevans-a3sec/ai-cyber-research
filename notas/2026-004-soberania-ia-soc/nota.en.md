---
title: "AI sovereignty in a SOC: what leaves in a triage prompt and how much can be held back"
author: "Javier Díaz Evans"
date: "2026-12-08"
lang: en
abstract: |
  The AI assistants and agents of a SOC send a language model the context of each alert: hosts, users, addresses, command lines. Whether that context leaves the customer's region or infrastructure is at the core of the sovereignty debate. We set out three deployment patterns (a third-party API, a cloud provider's regional endpoint and a self-hosted open model) and one control that cuts across all of them: a single gateway that pseudonymises before sending. We measure that control on 15,853 public events from simulated attacks (OTRF Security-Datasets). Every event contains some identifier. Pseudonymising only the structured fields, the usual practice, leaves identifiers in the free text of 34.6% of events. Adding regular expressions brings it down to 13.7%. Adding a dictionary of entities built from the prior inventory reduces it to 1.0%, with 99.5% fewer occurrences. A deterministic pseudonym (HMAC) preserves the 18 host-user relationships; plain redaction reduces them to 5. The practical conclusion is that AI sovereignty depends less on the chosen model than on having an entity inventory and a single exit point.
---

> English version of the Spanish original (`nota.md`). In case of discrepancy, the Spanish text prevails.

# 1. Introduction and research question

A SOC that uses language models to triage alerts, summarise cases or propose queries sends its customers' data to the model on every call. That data includes identifiers of people and systems, which in many regulatory frameworks are personal data or sensitive security information. AI sovereignty, understood as control over where that data travels, who can see it and whether one can switch provider, is almost always discussed in terms of *which model* and *where it is hosted*.

**Questions**: (1) which deployment patterns exist and what does each guarantee? (2) How much identifying information does the context of an alert really carry, and how much can be held back with pseudonymisation before sending it?

# 2. Related work

The GDPR defines pseudonymisation (Art. 4(5)) and clarifies that pseudonymised data remains personal data (Recital 26); the European Data Protection Board and ENISA have published guidance on pseudonymisation techniques. The EU AI Act and the NIS2 Directive add governance and security obligations to systems that operate essential services. In security operations, work on intelligence sharing proposes anonymising indicators before exchanging them. We know of no published measurement of how much identifying information remains in the context of a triage prompt depending on the pseudonymisation strategy.

# 3. Deployment patterns

| Criterion | Third-party API (global endpoint) | Cloud provider's regional endpoint | Self-hosted open model (region or on-premises) |
| --- | --- | --- | --- |
| Where the prompt is processed | Wherever the provider decides | In the contracted region | Wherever it is deployed |
| Provider access to the data | Per contract | Per contract | None |
| Dependence on a provider | High | Medium | Low |
| Quality of available models | The highest | High, but not every model or all quota in every region | Lower in long reasoning; sufficient for bounded tasks |
| Operating cost | Per use | Per use | GPUs, operations and weight updates |
| Auditability | Limited to what the provider exposes | Medium | Full |

Two observations from practice: the same model may be available on the global endpoint and not on the regional one, because of catalogue or quota, which pushes teams to break residency "just this once"; and when model calls are scattered across the code, no pattern can be guaranteed, because a single direct call is enough to bypass it.

Hence the cross-cutting control we propose: **a single gateway** through which every model call passes, with a per-customer policy (which patterns it allows), pseudonymisation before leaving, a record of every call (model, version, purpose, cost) and the possibility of an immediate cut-off. The gateway does not choose the model: it enforces the choice.

# 4. Experiment: how much identifying information leaves and how much is held back

**Data**. Five public sets from OTRF Security-Datasets (MIT licence) with Windows events (Sysmon, PowerShell, security) from simulated attacks in a lab: credential theft, execution, persistence and lateral movement. In total, 15,853 events and 65 distinct identifiers.

**Identifier reference**. Non-trivial values of the structured host, user, domain, SID and IP fields, plus the short name of each FQDN. Generic accounts and addresses (SYSTEM, 127.0.0.1…) are excluded.

**Strategies** (on the second half of the events, ordered by time):

- *Field*: pseudonymise only the structured identifier fields.
- *Field + regex*: in addition, regular expressions on the free text (IP, SID, FQDN, DOMAIN\\user, hashes).
- *Field + regex + dictionary*: in addition, replace any known entity in the free text. The dictionary is built **only from the first half** of the events, as a prior inventory would be, so as not to evaluate with the same information used for hiding.

In all of them, the pseudonym is deterministic: HMAC-SHA256 with an operator key, truncated, prefixed with the entity type. Plain redaction is also compared.

**Metrics**. Events with some residual identifier, residual occurrences, and distinct host-user relationships preserved.

# 5. Results

| Strategy | Events with a residual identifier | Residual occurrences | Reduction |
| --- | --- | --- | --- |
| Untreated | 100% | 26,293 | — |
| Field | 34.6% | 5,399 | 79.5% |
| Field + regex | 13.7% | 2,370 | 91.0% |
| Field + regex + dictionary | 1.0% | 130 | 99.5% |

Identifiers are only 3.7% of the characters, but they appear in every event. Pseudonymising the structured fields is not enough, because host, user and domain names recur inside command lines, paths, scripts and messages. Regular expressions catch what has a recognisable shape (IP, SID, FQDN), but not a short host or user name. The dictionary of known entities is what closes the gap.

**Utility**. Deterministic pseudonymisation preserves the 18 distinct host-user relationships of the test set. Plain redaction reduces them to 5: the model can no longer tell who did what on which host, which is exactly what it needs in order to correlate.

# 6. Discussion

The result shifts the conversation. AI sovereignty in a SOC is not solved just by choosing an open model or a region: with any pattern, what leaves the perimeter depends on how the context is built. And effective pseudonymisation needs something that is not AI: an up-to-date **entity inventory** (hosts, identities, domains) from which to draw the dictionary. A platform that already maintains a graph of assets and identities has that dictionary almost for free.

The proposed combination is: a single gateway with a per-customer policy; deterministic pseudonymisation with a dictionary from the inventory before any exit; re-identification only inside the perimeter, when presenting the answer to the analyst; and choice of pattern per task, so that bounded tasks go to self-hosted models and only what needs it goes to external models, always pseudonymised.

# 7. Limitations and threats to validity

- A single lab with few entities (65); a real environment has orders of magnitude more and more varied names.
- Windows events only; network, cloud and identity logs are missing.
- The identifier reference comes from the structured fields, so an identifier that appears only in free text is not counted as a leak: the residual figures are a lower bound.
- The quality of a model's answers with pseudonymised context is not measured here; it is the next experiment needed.
- Pseudonymised data is still personal data under the GDPR: the measure reduces risk, it does not change the legal qualification. The HMAC key must remain under the exclusive control of the operator.

# 8. Conclusions and future work

All the security events analysed contain identifiers, and pseudonymising only the structured fields leaves leaks in a third of them. A dictionary of entities built from the inventory reduces residual occurrences by 99.5% and preserves the relationships needed to correlate.

Future work: (1) measure triage quality with models on original versus pseudonymised context; (2) repeat with network, cloud and identity logs, and in environments with thousands of entities; (3) study re-identification attacks on the pseudonymised context.

# Reproducibility

`experimento/reproducir.sh` downloads the five sets and runs `seudonimizar.py` (standard Python). Results in `experimento/resultados.json`. The experiment's HMAC key is an example and protects nothing.

# References

- Regulation (EU) 2016/679 (GDPR), Art. 4(5) and Recital 26.
- Regulation (EU) 2024/1689 (Artificial Intelligence Act).
- Directive (EU) 2022/2555 (NIS2).
- ENISA. *Pseudonymisation techniques and best practices*, 2019.
- European Data Protection Board. *Guidelines 01/2025 on Pseudonymisation*, 2025.
- Open Threat Research Forge. *Security-Datasets*. https://github.com/OTRF/Security-Datasets
