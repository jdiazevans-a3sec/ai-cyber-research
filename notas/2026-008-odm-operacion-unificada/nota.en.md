---
title: "Do thirteen outcome metrics measure a unified cybersecurity operation? Content and behavioral validity of a composite index for transforming a SOC"
author: "Javier Díaz Evans"
date: "2026-12-31"
lang: en
abstract: |
  A SOC service that wants to transform needs to measure outcomes, not activity. This note evaluates a framework of 13 outcome-driven metrics (ODMs) and the index that aggregates them (COI, Cyber Operations Index). The framework was designed for an operation that joins exposure management, detection and response, and the governance of AI agents. We run two tests. The first is content validity: we map the 13 ODMs onto the 22 categories of NIST CSF 2.0. The second is behavioral validity: we simulate SOCs that transform, stall or degrade over 52 weeks and compute levels and index with a reimplementation of the rules, identical to the implementation in use on 20,000 level cases and 50,000 index cases. The 13 ODMs cover 14 of the 22 CSF categories: all of Identify and Detect, and none of Recover. As a set of metrics, the framework works. Definitions are versioned, periods are frozen, and "not measured" is not confused with zero. As a single number to steer a transformation, the index fails in four ways. Without agreed targets, a SOC whose posture goes from 25 to 97 out of 100 sees the index move only from 25 to 30. Very different situations fit inside the base level: 0% and 89% control coverage score the same. The index also rewards measuring less: reporting only the best ODM in each component raises it by up to 21 points, while the published coverage stays at 100%. Finally, adding a measured ODM can lower it even when the operation has not changed. We propose six corrections, among them counting unmeasured ODMs as zero and reading progress within a level on a continuous scale. With them, the rank correlation between index and true posture rises from 0.92 to 0.99 without any agreement, and the strategy of measuring less no longer pays.

  **Version 0.2 (2026-12-31).** The framework moved to 14 ODMs and adopted two of the corrections: unmeasured ODMs count as zero, and the change between periods compares only the ODMs measured in both. We repeat the tests with a reimplementation identical to the production code. Measuring less no longer pays: reporting only the best ODM loses between 16 and 23 points. But without agreements the index still does not see the transformation, the three thresholds that are still provisional set a ceiling of 86 out of 100, and the total rises when a new ODM starts being measured, so the comparable change is what must be read. The "not applicable" rule for weeks without critical incidents cuts the swing from 11 to 2 points, but ODM 14 still counts zero in those weeks. We propose that it should not apply either.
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

# 10. Version 0.2: the revised framework

Between 15 and 31 December 2026 the framework changed, partly because of this note. This section repeats the tests on the new framework, adds two more, and records what was learned while rolling it out. Sections 1 to 9 describe version 0.1 and have not been changed.

## 10.1 What changed

| Change | What it was (v0.1) | What it is (v0.2) | Origin |
| --- | --- | --- | --- |
| Number of ODMs | 13 | 14: ODM 10 leaves, ODMs 14 and 15 enter | coverage review |
| ODM 10, adaptation time | detection, 1/3 of 20% | retired; kept as a detail of ODM 9 | no data producer |
| ODM 14, validated exploitable exposure | L4 condition of ODM 2 | its own ODM in *risk*: incidents that came in through a known, open exposure, over the period's incidents | R5 |
| ODM 15, decision accuracy | did not exist | its own ODM in *improvement*: actions that did not turn out wrong (reverted by hand or marked wrong by the analyst) | agent governance |
| Absent | left out of its component's mean | counts 0 points; coverage is published ODM by ODM | R1 |
| Change between periods | difference of totals | only with the ODMs measured in both periods; anything else is a "change of base" | R3 |
| Thresholds of ODMs 8, 9, 12 and 13 | provisional (L2 at most) | fixed | two periods with data |
| Provisional thresholds | 8 to 13 | 11, 14 and 15 | |
| ODM 1 universe | Tier-0 and Tier-1 assets | all own assets; Tier-0/1 becomes an L4 condition | universe without a sample |
| ODM 2 universe | Tier-0 | Tier-0 and Tier-1; Tier-0 becomes an L4 and L5 condition | universe without a sample |
| Period without critical incidents | ODMs 6 and 11 unmeasured | ODMs 6 and 11 are "not applicable" and do not count | |
| Regulatory deadlines (NIS2, DORA) and recovery | — | indicators next to the index, with no weight | R6, in part |

Component weights do not change. R2 (two indices), R4 (hysteresis) and the part of R6 on service efficiency are still pending.

Retiring ODM 10 leaves no NIST CSF 2.0 category uncovered: its three categories (ID.RA, ID.IM and DE.AE) are also measured by other ODMs. ODMs 14 and 15 add no new categories either (`experimento/mapa_csf_v2.csv`). Coverage stays at 14 of 22, and Recover is still empty.

The weight of each ODM does change. ODM 2 goes from 17.5% to 11.7% of the index, because it now shares the risk component with ODMs 12 and 14. The three risk ODMs weigh the most (11.7% each). The three improvement ODMs weigh the least (3.3%).

## 10.2 Method

We repeat the tests of §4 with a reimplementation of the new framework (`experimento/coi_v5.py`). In 20,000 random level cases, 50,000 index cases and 20,000 cases of change between periods, it gives exactly the same result as the production code. Trajectories, configurations and seed are those of v0.1. The thresholds of ODMs 8, 9, 12 and 13 are fixed from the first week. The metrics of the new ODMs come from *q* like the others: ODM 14 is a fraction that falls with *q* (L3 from *q* ≈ 0.67) and ODM 15 rises from 0.80 to 1.00.

We add two tests:

- **Ceiling**: what index a perfect posture (*q* = 1) reaches with every target agreed.
- **Few incidents**: with posture constant at *q* = 0.9, the number of critical incidents each week follows a Poisson distribution with mean λ between 0.1 and 3, over 200 seeds. A week without incidents leaves ODMs 6, 11 and 14 without a sample. We compare three rules: the framework's (6 and 11 are not applicable, 14 stays unmeasured), no rule (all three count as absent), and ODM 14 also "not applicable".

## 10.3 Results

**Measuring less no longer pays.** Sending only the best ODM of each component now loses between 15.6 and 23.1 points on average, in all six combinations of configuration and trajectory. It never gains in any week. In v0.1 it added up to 21 points.

**Without agreement, the index still does not see the transformation.**

| Configuration | Trajectory | v0.1: COI start → end (ρ) | v0.2: COI start → end (ρ) |
| --- | --- | --- | --- |
| no agreement | transforms | 25 → 30 (0.92) | 25 → 32.5 (0.92) |
| no agreement | degrades | 26.7 → 25 (0.66) | 27.5 → 25 (0.66) |
| agreement (w8) | transforms | 25 → 82.3 (1.00) | 25 → 72.3 (1.00) |
| agreement (w8) | stalled | 25 → 31.3 | 25 → 29.8 |
| agreement (w8) | degrades | 26.7 → 25 (0.19) | 27.5 → 25 (0.50; 0.96 from w10) |
| agreement, staggered | transforms | 25 → 82.3 (0.99) | 7.9 → 72.3 (1.00) |
| agreement, staggered | degrades | 25 → 25 (0.43) | 7.9 → 25 (−0.53) |

R1 and R3 do not touch the L2 floor or the need for agreement. Without agreed targets, a year of improvement from 25 to 97 in posture raises the index by 7.5 points. The continuous variant (R2) on the new framework solves it as in v0.1: 26.4 → 55.0 in *transforms* and 49.5 → 25.6 in *degrades*, with ρ = 0.99-1.00 and no agreements.

**Provisional thresholds set a ceiling.** With a perfect posture and everything agreed, the v0.1 index reaches 100 and the v0.2 index 86.25. ODMs 11, 14 and 15 cannot go past L2 while their thresholds are provisional, and under R1 their L2 weighs in the mean. That is why *transforms* ends at 72.3 and not at 82.3. The ceiling goes away once those three thresholds are fixed. Until then, an index of 72 for a very mature SOC should not be read as 72 out of 100.

**With staggered arrival, read the comparable change, not the total.** Under R1, an ODM that starts being measured goes from 0 to 25 points or more. The total rises even if the operation does not change. In the three trajectories there are 8 weeks with a change of base. In them, the total rises 17.1 points in *stalled* and 22.1 in *degrades*, while the comparable change adds up to 0. In *degrades*, the total has a correlation of −0.53 with posture. An index rebuilt only from comparable changes raises it to 0.69. R3 works, but only if whoever reads the dashboard looks at the change and not at the total. In v0.1 the error went the other way: adding an ODM lowered the index.

**"Not applicable" removes almost all the swing of quiet weeks, but not the swing from ODM 14.**

| λ (criticals/week) | Weeks without criticals | No rule: mean (range) | Framework rule: mean (range) | ODM 14 too: mean (range) |
| --- | --- | --- | --- | --- |
| 0.1 | 90% | 47.1 (11.3) | 55.4 (2.1) | 62.0 (5.2) |
| 0.3 | 74% | 48.9 (11.3) | 55.7 (2.1) | 61.2 (5.2) |
| 1 | 37% | 53.2 (11.3) | 56.5 (2.1) | 59.2 (5.2) |
| 3 | 5% | 56.7 (11.3) | 57.2 (2.1) | 57.6 (5.2) |

Posture is the same in every row. Without the rule, an organization that almost never has critical incidents would score 10 points less than one that has them every week, and its index would swing 11 points depending on whether there was an incident. The framework's rule cuts the swing to 2 points. What is left comes from ODM 14: without incidents it has no sample, and since it is not among the "not applicable" ODMs, it counts 0. With λ ≤ 1, the quiet organization still loses between 3 and 7 points on average for having no incidents. If ODM 14 were not applicable either, the loss would disappear. The swing would then be 5 points, but only while ODM 14 stays provisional at L2. With λ ≤ 1, between 6 and 18 of the 38 weekly transitions are changes of base: in a small organization, the comparable change is the normal reading, not the exception.

**Noise has not changed.** With posture constant at *q* = 0.9, the index changes in 37, 35 and 32 of 38 weeks with 10, 30 and 200 samples per proportion. The typical range is 11.9, 9.6 and 5.4 points. Somewhat less than in v0.1 (14.2, 11.7 and 6.9), because fewer ODMs have a fixed threshold near *q* = 0.9. Without hysteresis (R4), a 10-point change still cannot be told apart from noise.

## 10.4 New lessons from the rollout

As in §6, they are qualitative and include no figures from any organization.

- **A new formula starts in a new period.** Periods already frozen are not recalculated, even if the new formula is better. The series shows a step that is recorded as a change of definition. It is awkward on a dashboard, but it is what makes the series auditable.
- **A universe that is too narrow leaves the ODM without a sample.** Measuring discovery latency only on critical assets gave weeks without a single new asset, and the exposure window only on Tier-0 gave weeks without a single closure. Widening the universe and turning the critical part into an L4 condition gave a sample without lowering the bar.
- **A source's first load is not discovery.** When a new inventory source comes in, assets that already existed look new. If their birth is dated by the load, discovery latency comes out in months. It has to be dated by the first time the source itself saw the asset.
- **A closure is not a remediation.** Cleanup closures (advisories the vendor declares fixed in its packaged version, false positives in the vulnerability database, removal of duplicates or administrative cut-offs) change the exposure window without anyone fixing anything. Excluding them requires storing the reason for each closure. Without it, they cannot be separated.
- **Sector comparison has no source yet.** Management asks to see, for each ODM, the target, the current state and the sector reference. We have not found a public source with values by sector and a definition comparable to each ODM. Until there is one, the sector cell is declared as having no data and is not filled with an estimate.

## 10.5 What is left

- **R2** (two indices) is now the pending correction with the largest effect: without it, the index still does not move when there are no agreements.
- **R4** (hysteresis and a minimum number of samples) is still needed: noise has not changed.
- **R7**, new: ODM 14 should be "not applicable" in a period without incidents, like 6 and 11. Its denominator is the period's incidents, and without incidents there is no sample.
- **Fixing the thresholds of ODMs 11, 14 and 15** removes the 86.25 ceiling.
- **The dashboard should show the comparable change** and flag changes of base, not just the total.
- **R6**: service efficiency metrics (cost per case, analyst effort) are still missing.


# Reproducibility

`experimento/reproducir.sh` runs `evaluar.py`, which uses `simular.py` and `coi_referencia.py`, and `evaluar_v2.py`, which also uses `coi_v5.py` (Python 3 standard library only, seed 20261215, about 25 seconds). `resultados.json` contains the figures of sections 5 to 9 and `resultados_v2.json` those of section 10. `mapa_csf.csv` and `mapa_csf_v2.csv` contain the NIST CSF 2.0 assignment for each version.

# Version history

- **0.1** (2026-12-15): 13 ODMs, COI with absent ODMs left out of the mean.
- **0.2** (2026-12-31): section 10, on the revised framework (14 ODMs, absent counts zero and comparable change), with two new tests and proposal R7. Sections 1 to 9 are unchanged.

# References

- Gartner. *Outcome-Driven Metrics for Cybersecurity* (series of notes and Cybersecurity Business Value Benchmark), 2023-2025. https://www.gartner.com/en/articles/cybersecurity-metrics
- NIST. *The NIST Cybersecurity Framework (CSF) 2.0*. NIST CSWP 29, 2024. https://doi.org/10.6028/NIST.CSWP.29
- OECD, JRC. *Handbook on Constructing Composite Indicators: Methodology and User Guide*. OECD Publishing, 2008.
- van Os, R. *SOC-CMM: Designing and Evaluating a Tool for Measurement of Capability Maturity in Security Operations Centers*. Master's thesis, Luleå University of Technology, 2016.
- Jaquith, A. *Security Metrics: Replacing Fear, Uncertainty, and Doubt*. Addison-Wesley, 2007.
- Goodhart, C. *Problems of Monetary Management: The U.K. Experience*, 1975; Strathern, M. "Improving ratings: audit in the British University system", *European Review* 5(3), 1997.
- Campbell, D. T. "Assessing the impact of planned social change", *Evaluation and Program Planning* 2(1), 1979.
