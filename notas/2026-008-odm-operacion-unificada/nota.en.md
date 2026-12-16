---
title: "Do thirteen outcome metrics measure a unified cybersecurity operation? Content and behavioral validity of a composite index for transforming a SOC"
author: "Javier Díaz Evans"
date: "2026-12-15"
lang: en
abstract: |
  A SOC service that wants to transform needs to measure outcomes, not activity. This note evaluates a framework of 13 outcome-driven metrics (ODMs) and the index that aggregates them (COI, Cyber Operations Index). The framework was designed for an operation that joins exposure management, detection and response, and the governance of AI agents. We run two tests. The first is content validity: we map the 13 ODMs onto the 22 categories of NIST CSF 2.0. The second is behavioral validity: we simulate SOCs that transform, stall or degrade over 52 weeks and compute levels and index with a reimplementation of the rules, identical to the implementation in use on 20,000 level cases and 50,000 index cases. The 13 ODMs cover 14 of the 22 CSF categories: all of Identify and Detect, and none of Recover. As a set of metrics, the framework works. Definitions are versioned, periods are frozen, and "not measured" is not confused with zero. As a single number to steer a transformation, the index fails in four ways. Without agreed targets, a SOC whose posture goes from 25 to 97 out of 100 sees the index move only from 25 to 30. Very different situations fit inside the base level: 0% and 89% control coverage score the same. The index also rewards measuring less: reporting only the best ODM in each component raises it by up to 21 points, while the published coverage stays at 100%. Finally, adding a measured ODM can lower it even when the operation has not changed. We propose six corrections, among them counting unmeasured ODMs as zero and reading progress within a level on a continuous scale. With them, the rank correlation between index and true posture rises from 0.92 to 0.99 without any agreement, and the strategy of measuring less no longer pays.
---

> English version of the Spanish original (`nota.md`). In case of discrepancy, the Spanish text prevails.

# 1. Introduction and questions

Classic SOC metrics (alerts processed, tickets closed, mean time to respond) count activity. Outcome-driven metrics (ODMs, in Gartner's terminology) count protection achieved. Examples are "what fraction of critical assets has its controls working" or "how many days a critical vulnerability stays open". They can also be negotiated with the business as an agreed protection level. A *unified* operation adds a requirement: exposure (what can be attacked), detection and response (what is seen and contained) and the governance of the agents that decide must be measured with one vocabulary and added up into a single reading for management.

This note evaluates a specific framework, with 13 ODMs and a composite index, designed for that operation and rolled out during 2026. It answers three questions:

1. **Content.** Do the 13 ODMs cover what a unified operation needs to measure?
2. **Behavior.** Does the index move when the operation improves or worsens, and only then?
3. **Use.** Can it steer a transformation? That is: does it respond in time, separate different situations and resist gaming?

# 2. Related work

Gartner proposes ODMs as the basis for protection-level agreements between security and the business (Gartner, 2023-2025). NIST CSF 2.0 (NIST, 2024) organizes cybersecurity outcomes into 6 functions and 22 categories, and is the usual reference for checking coverage. SOC-CMM (van Os, 2016) measures SOC maturity in five domains: business, people, process, technology and services. The OECD/JRC handbook on composite indicators (2008) sets out the methodological choices of an index (imputation of missing data, normalization, weighting, sensitivity analysis) and warns that each one changes the result. Goodhart's and Campbell's laws describe how a metric used as a target stops measuring what it measured. On security metrics, Jaquith (2007) argues for metrics that are consistent, cheap to collect, expressed as a number and given context. We know of no published evaluation of the *behavior* of an ODM index against known SOC trajectories. That test is what this note adds.

# 3. The framework under evaluation

## 3.1 The 13 ODMs

Each ODM has a primary metric, a data owner (the product that computes it) and a five-level scale.

| ODM | Name | Primary metric | L3 threshold | Domain |
| --- | --- | --- | --- | --- |
| 1 | Discovery latency | median hours until a critical asset is inventoried | ≤ 168 h | exposure |
| 2 | Exposure window | days a Tier-0 vulnerability stays open | ≤ 14 d | exposure |
| 3 | Effective Tier-0 coverage | critical assets with verified EDR, MFA, logging and segmentation | ≥ 0.90 | exposure |
| 4 | Ownerless risk | fraction of exposures with no owner | ≤ 0.10 | exposure |
| 5 | Resolution without a human | eligible cases resolved without intervention (reversal ≤ 5%) | ≥ 0.40 | SOC |
| 6 | Critical leakage | criticals closed as benign that were not | ≤ 0.05 (fixed) | SOC |
| 7 | Agentic traceability | agent decisions that are traceable and reproducible | ≥ 0.95 | governance |
| 8 | Control effectiveness | controls with effectiveness verified by testing | ≥ 0.80 | exposure |
| 9 | Detection visibility | relevant ATT&CK techniques with a detection that fired or was validated by emulation | ≥ 0.70 | SOC |
| 10 | Adaptation time | days from threat notice to signed detection | ≤ 7 d | SOC |
| 11 | Response time | MTTR on criticals (with MTTD ≤ 15 min) | ≤ 4 h | SOC |
| 12 | Identity exposure | privileged identities with MFA, an owner and no path to Tier-0 | ≥ 0.90 | exposure |
| 13 | Governed agents | AI agents and NHIs with an owner and an active baseline | ≥ 0.80 | governance |

L4 and L5 require stricter thresholds and extra conditions, such as evidence freshness, red-team testing or an autonomous proposal of a fix. The full table is in `experimento/coi_referencia.py`.

## 3.2 Level rules

1. **Not measured is L1**, not zero: a missing value or one without samples scores nothing and is treated as absent.
2. **L3 requires an agreed target** with the customer, except for ODM 6, whose 5% limit is not negotiable. Without agreement, a value that meets the threshold stays at L2.
3. **What does not arrive does not rise**: if a metric for a step is missing, the level stays at the previous one.
4. ODMs 8-13 came in with **provisional thresholds**: they do not go beyond L2 until the thresholds are set, after two periods with data.

Each period (week or month) is frozen with the version of its definition, so the series does not change backwards.

## 3.3 The index

The COI gives points by level (L2 = 25, L3 = 50, L4 = 75, L5 = 100) and groups the ODMs into five components with fixed weights:

- risk, 35% (ODMs 2 and 12);
- detection, 20% (6, 9 and 10);
- coverage, 20% (3, 7, 8 and 13);
- asset quality, 15% (1 and 4);
- improvement, 10% (5 and 11).

Each component is the mean of its present ODMs, and the total renormalizes the weights over the components that have at least one ODM. The coverage, that is, the sum of the nominal weights present, is published alongside the total.

# 4. Method

**Content validity.** We assign to each ODM the NIST CSF 2.0 categories whose outcome it measures directly (`experimento/mapa_csf.csv`, with a justification per row). We count covered categories by function. The assignment is the author's (a single rater).

**Behavioral validity.** Each week, each ODM has a latent quality *q* between 0 and 1. From *q* come its primary metric and the auxiliary metrics of each step:

- for fractions, the metric is *q* directly;
- for times, it is interpolated on a log scale between a worst and a best case.

The *true posture* is the mean of *q* with the same components and weights as the index, on a 0-100 scale. We simulate 52 weeks with three trajectories:

1. *transform*: each capability improves from 0.25 to 0.97 along a logistic curve, with staggered starts;
2. *stalled*: *q* = 0.40;
3. *degrade*: *q* falls from 0.85 to 0.24.

We combine them with three configurations:

- **no agreement**: no agreed targets, and ODM 8-13 thresholds still provisional;
- **agreement**: targets agreed in week 8 and thresholds set in week 10;
- **agreement with staggered arrival**: as above, but ODMs 8-13 start being measured between weeks 10 and 20.

On that design we run five tests:

- rank correlation (Spearman) between index and posture;
- equivalence bands: which interval of *q* gives the same level;
- gaming: the operator reports only the best ODM in each component;
- the effect of adding a measured ODM;
- sampling noise with posture constant at *q* = 0.9 (near the thresholds), with proportions measured on n = 10, 30 or 200 samples and log-normal error (σ = 0.3) on times, over 200 seeds.

**Equivalence with the implementation in use.** The rules were reimplemented in a standalone module. On 20,000 random level cases and 50,000 index cases, the reimplementation gives exactly the same output as the production code, and the simulation results are identical with either one.

**Proposed variants.** We evaluate two variants:

- *absent zero*: an ODM that is not reported or is at L1 counts 0 points within its component, with no renormalization;
- *continuous*: in addition, within L2 the points rise from 0 to 50 according to how close the primary metric is to the L3 threshold; from L3 upward the level's points apply.

# 5. Results

## 5.1 Content: what it measures and what it does not

| CSF 2.0 function | Categories covered | ODMs |
| --- | --- | --- |
| Govern | 3 of 6 (RM, RR, OV) | 4, 7, 13 |
| Identify | 3 of 3 (AM, RA, IM) | 1, 2, 4, 8, 10 |
| Protect | 3 of 5 (AA, PS, IR) | 2, 3, 8, 12, 13 |
| Detect | 2 of 2 (CM, AE) | 3, 6, 8, 9, 10, 11 |
| Respond | 3 of 4 (MA, AN, MI) | 5, 6, 7, 11 |
| Recover | 0 of 2 | — |
| **Total** | **14 of 22** | |

The framework is strong where a unified operation sets itself apart: Identify and Detect are complete, and two ODMs (7 and 13) measure something earlier frameworks do not capture, the governance of the AI agents that make decisions. Seven categories are missing:

- organizational context, policy and supply chain (GV.OC, GV.PO, GV.SC);
- awareness and data security (PR.AT, PR.DS);
- incident communication (RS.CO);
- recovery (RC.RP, RC.CO).

Two gaps matter for *transforming a service*:

1. **The bridge between exposure and the SOC has no ODM of its own.** It appears only as an L4 condition of ODM 2: at most 5% of incidents may enter through a known, open exposure. This is the measure that best proves the operation is unified, and it is hidden in a high step of another metric.
2. **There are no metrics of the service itself**: cost per case, analyst effort or alert load. A SOC transformation is also justified by efficiency, and ODM 5 (resolution without a human) is only a partial proxy.

## 5.2 Behavior: does it move when it should?

| Configuration | Trajectory | Posture (start → end) | COI (start → end) | Spearman |
| --- | --- | --- | --- | --- |
| no agreement | transform | 25 → 97 | 25 → 30 | 0.92 |
| no agreement | stalled | 40 → 40 | 25 → 25 | — |
| no agreement | degrade | 85 → 24 | 26.7 → 25 | 0.66 |
| agreement (w8) | transform | 25 → 97 | 25 → 82.3 | 1.00 |
| agreement (w8) | stalled | 40 → 40 | 25 → 31.3 | — |
| agreement (w8) | degrade | 85 → 24 | 26.7 → 25 | 0.19 (0.98 from w10) |

**Without agreement, the index does not see the transformation.** The order is preserved (Spearman 0.92), but the scale disappears: a year of improvement, from 25 to 97 in posture, raises the COI by 5 points, and those 5 points come from the only ODM with a fixed target, ODM 6. The rule "L3 requires agreement" is good for a contractual commitment, but it turns the index into a record of signed agreements, not of protection achieved.

**The index has a floor at 25.** A SOC degrading from 85 to 24 and one stalled at 40 both end at 25: a measured ODM never falls below L2.

**Agreement moves the index on its own.** In the degrading trajectory, signing targets in week 8 lifts the COI to 40.6 while posture falls. That is why the correlation over the whole series is 0.19. From week 10 onward it is 0.98 again.

## 5.3 Dead bands

With targets agreed and thresholds set, the interval of the primary metric that stays at L2 is very wide for metrics that are fractions:

| ODM | Values that give L2 |
| --- | --- |
| 3 Tier-0 coverage | 0.00 to 0.89 |
| 12 Identities | 0.00 to 0.89 |
| 8 Controls · 13 Agents | 0.00 to 0.79 |
| 9 Visibility | 0.00 to 0.69 |
| 5 Resolution without a human | 0.00 to 0.49 |

For ODM 5 the L3 threshold is 0.40, but the band reaches 0.49 because L3 also requires a reversal rate ≤ 5%, which in the simulation only holds from *q* = 0.5.

An organization with 0% of its critical assets protected and another with 89% contribute the same 25 points. Without agreement, the whole 0-1 interval is L2 for the 12 ODMs that need one.

## 5.4 The index rewards measuring less

Because a component is the mean of its *present* ODMs, leaving out a weak ODM raises the mean. We compare an operator who reports every ODM with one who, in each component, reports only the best:

| Configuration | Trajectory | Mean gain | Maximum gain |
| --- | --- | --- | --- |
| agreement | transform | +10.0 | +21.0 |
| agreement | stalled | +5.3 | +6.3 |
| agreement | degrade | +7.7 | +13.1 |

The published coverage stays at 100%, because it is computed per component and each component keeps at least one ODM. The safeguard of publishing coverage does not detect this omission. With the *absent zero* variant, the same strategy loses between 14.6 and 23.2 points on average; with *continuous*, between 15.0 and 23.3.

## 5.5 Measuring more can lower the index

With posture constant at 40 (stalled trajectory, staggered arrival), ODM 12 starts being measured in week 18 and the COI drops from 35.6 to 31.3. Nothing changed in the operation: one more thing was measured. A team that widens its measurement sees its index get worse, a direct incentive not to widen it.

## 5.6 Noise near the thresholds

With posture constant at *q* = 0.9 for 39 weeks, levels oscillate around the L3 and L4 thresholds:

| Samples per proportion | Week-to-week changes (of 38) | COI standard deviation | COI range |
| --- | --- | --- | --- |
| 10 | 37 | 3.7 | 14.2 |
| 30 | 35 | 2.7 | 11.7 |
| 200 | 32 | 2.3 | 6.9 |

The index changes almost every week while nothing changes. More samples reduce the amplitude but not the frequency, which also depends on the noise in time metrics. Without hysteresis or a confidence interval, a 10-point swing cannot be told apart from noise. In a small organization with a dozen critical assets, that is the normal case.

## 5.7 Variants

| Configuration | Variant | Transform (start → end, ρ) | Stalled (end) | Degrade (start → end, ρ) |
| --- | --- | --- | --- | --- |
| no agreement | reference | 25 → 30 (0.92) | 25 | 26.7 → 25 (0.66) |
| no agreement | continuous | 25.4 → 53.3 (0.99) | 34.8 | 49.3 → 24.4 (1.00) |
| agreement, staggered | reference | 25 → 82.3 (0.99) | 31.3 | 25 → 25 (0.43) |
| agreement, staggered | absent zero | 9.4 → 82.3 (1.00) | 31.3 | 9.4 → 25 (−0.31) |
| agreement, staggered | continuous | 12.4 → 82.3 (1.00) | 34.8 | 18.6 → 24.4 (−0.09) |

The *continuous* variant recovers the scale without any agreement: it separates the three SOCs (53, 35 and 24) and tracks posture with ρ = 0.99-1.00. With staggered arrival, any variant that counts absence as zero rises as ODMs are added, even while posture falls (negative ρ in *degrade*). The trend can only be read over a fixed panel of ODMs.

# 6. Lessons from the rollout

The lessons from taking the framework to production are qualitative and include no figures from any organization:

- **The work was not in the formulas but in the evidence.** Most ODMs were born "not measured" because the proof they require did not exist in the tools: an asset's creation date, the last log event per host, MFA per asset, or the link between an alert and the rule that fired it. Each new ODM brought one or more new data producers with it.
- **Defining Tier-0 was the hardest decision, and the one that changed the figures most.** An inventory inherited from another tool filled the critical tier with assets that did not belong to the organization being measured. The scope had to be validated by hand.
- **Freezing with a version makes the series auditable.** A period that does not change after closing, with each row stating which definition computed it, avoided arguments over whether last month's number was the same one.
- **Different producers freeze at different paces.** If one product freezes a week later than another, a period's index mixes components from two moments.
- **Being unable to measure something is also a result.** Declaring "not measurable", with the reason, made it possible to request the missing readings instead of filling the gap with an improvised integration.

# 7. Discussion: can it transform a SOC?

**As a set of 13 metrics, yes.** They cover the parts of the operation that set it apart. Each has a data owner, a versioned definition and an honest way to say "not measured". Each ODM's series can steer the improvement of that capability.

**As a single number, not yet.** The results show four design flaws, all fixable without changing the ODMs:

1. **Absence must not weigh less than a bad value** (§5.4, §5.5). Proposal R1: an applicable ODM that is not reported, or is at L1, counts zero points, and coverage is published per ODM, not per component.
2. **Progress and commitment are two readings** (§5.2, §5.3). Proposal R2: a continuous progress index within each level, which needs no agreement, and a level-based commitment index, which does need it and is the one that goes into the contract.
3. **Trends need a fixed panel** (§5.7). Proposal R3: the change between periods is computed over the ODMs measured in both, and the arrival of a new ODM is recorded as a change of base.
4. **A level needs a margin** (§5.6). Proposal R4: hysteresis (dropping a level requires falling below the threshold minus a margin, or two periods in a row) and a minimum number of samples per step, as ODM 7 already does for reproducibility.

In addition, for the framework to transform a service and not only measure protection:

- **R5**: an ODM of its own for the exposure→incident bridge, instead of an L4 condition;
- **R6**: recovery and service-efficiency metrics (cost per resolved case, analyst effort) alongside the index, outside it.

# 8. Limitations

- The simulation is stylized: the mapping from *q* to time metrics, the trajectories and the noise are the author's assumptions. The structural results (bands, gaming, floor, effect of adding an ODM) follow from the rules and do not depend on those assumptions. The exact figures do depend on them.
- The NIST CSF 2.0 assignment was made by a single rater. A second person might, for example, assign more categories to ODMs 3 or 8.
- We publish no production data: the lessons in §6 are qualitative.
- The simulation's "true" posture uses the index's own weights. A posture with other weights would change the scale, not the order.

# 9. Conclusions

Thirteen well-defined ODMs measure what sets a unified operation apart, except recovery and communication. Their aggregate index, as it stands, cannot yet steer a transformation: without agreements it does not move, it does not separate 0% from 89%, it rewards measuring less and it oscillates with noise. The six proposed corrections are small and can be checked with the same simulation: with them, the index tracks posture with a rank correlation of 0.99 and omission no longer pays. The general lesson for any composite security index is that the rule for absent values is as important a design decision as the weights, and that an index must be tested against known trajectories before it is shown to management.

# Reproducibility

`experimento/reproducir.sh` runs `evaluar.py`, which uses `simular.py` and `coi_referencia.py` (Python 3 standard library only, seed 20261215, about 10 seconds). `resultados.json` contains every figure in the note and `mapa_csf.csv` the NIST CSF 2.0 assignment.

# References

- Gartner. *Outcome-Driven Metrics for Cybersecurity* (series of notes and Cybersecurity Business Value Benchmark), 2023-2025. https://www.gartner.com/en/articles/cybersecurity-metrics
- NIST. *The NIST Cybersecurity Framework (CSF) 2.0*. NIST CSWP 29, 2024. https://doi.org/10.6028/NIST.CSWP.29
- OECD, JRC. *Handbook on Constructing Composite Indicators: Methodology and User Guide*. OECD Publishing, 2008.
- van Os, R. *SOC-CMM: Designing and Evaluating a Tool for Measurement of Capability Maturity in Security Operations Centers*. Master's thesis, Luleå University of Technology, 2016.
- Jaquith, A. *Security Metrics: Replacing Fear, Uncertainty, and Doubt*. Addison-Wesley, 2007.
- Goodhart, C. *Problems of Monetary Management: The U.K. Experience*, 1975; Strathern, M. "Improving ratings: audit in the British University system", *European Review* 5(3), 1997.
- Campbell, D. T. "Assessing the impact of planned social change", *Evaluation and Program Planning* 2(1), 1979.
