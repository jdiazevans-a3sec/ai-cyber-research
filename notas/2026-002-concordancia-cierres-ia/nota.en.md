---
title: "Measure before delegating: a protocol to evaluate agreement between AI alert closure and analyst verdicts"
author: "Javier Díaz Evans"
date: "2026-12-07"
lang: en
abstract: |
  Security operations centres are starting to delegate to AI systems the closure of alerts they consider false positives. The decision to grant them autonomy usually rests on a single figure, "agreement" with the analysts, which can mislead in four ways: through the prevalence of false positives, through the system's abstention, through poorly calibrated self-reported confidence, and through samples that are too small. With a reproducible synthetic simulation we show that closing everything as a false positive reaches 79% agreement with kappa 0; that a system that abstains in 97.5% of cases obtains 100% agreement on what it decides; and that 85% observed on 20 cases is compatible with a true accuracy of 64%. We propose a shadow-mode evaluation protocol that always reports four quantities (coverage, selective agreement with a confidence interval, kappa, and the rate of true positives closed in error), compares them with trivial baselines, and grants autonomy per event class only when the lower bound of the interval exceeds the target.
---

> English version of the Spanish original (`nota.md`). In case of discrepancy, the Spanish text prevails.

# 1. Introduction and research question

Alert volume and its high share of false positives are the most cited operational problem of SOCs. Triage systems built on language models and agents promise to close part of them automatically. Before letting them close without supervision, one has to show that their verdict matches the analysts' often enough, and that when it fails it does not let real incidents slip through.

Common practice is to measure a percentage of agreement and compare it with a threshold ("≥ 85%"). **Question**: which measurement protocol prevents that percentage from approving a system that should not have autonomy?

# 2. Related work

Measuring inter-rater agreement has a classic literature: Cohen's kappa corrects for chance agreement, and its paradoxes with imbalanced classes are well known. Learning with a reject option (*selective classification*) describes the trade-off between coverage and risk. Calibration of model confidence, measured for instance with the expected calibration error (ECE), shows that declared confidence is not the same as probability of being right. Wilson intervals are the reference for proportions with small samples. This note contributes no new technique: it brings these tools together into a concrete protocol for evaluating automatic closures in a SOC, a use for which we have not found a practical guide.

# 3. Method

**Simulation**. 2,000 synthetic alerts with 80% false positives (an illustrative value, within the range usually cited for SOCs). Four scenarios are compared with the analyst's "true" verdict:

- **S1**: trivial baseline, close everything as a false positive.
- **S2**: a system that almost always hesitates (decides 3% of cases) and is always right when it decides.
- **S3**: a useful system: decides 60%, gets 95% of false positives and 85% of true positives right.
- **S4**: a system whose declared confidence (0.6 to 0.9) overstates its real accuracy.

In addition (**S5**) we compute how many cases are needed for the lower bound of the 95% Wilson interval to exceed a target of 0.85, depending on the true accuracy.

**Metrics**. Coverage (fraction of cases in which the system decides); agreement on decided cases, with its Wilson 95% CI; agreement on all cases, counting hesitation as an error; Cohen's kappa on decided cases; and the rate of true positives closed as false, the harm metric.

# 4. Results

| Scenario | Coverage | Agreement on decided (95% CI) | Agreement on all | Kappa | TPs closed as FP |
| --- | --- | --- | --- | --- | --- |
| S1 always FP | 100% | 79.3% (77.5–81.1) | 79.3% | 0.00 | 100% |
| S2 massive abstention | 2.5% | 100% (92.9–100) | 2.5% | 1.00 | 0% |
| S3 useful system | 61.6% | 92.6% (91.0–93.9) | 57.1% | 0.76 | 10.4% |

**Trap 1, prevalence.** S1 knows nothing and has almost 80% agreement, the same order as many acceptance thresholds. Its kappa is 0 and it closes every real incident. Raw agreement without a baseline or kappa says nothing.

**Trap 2, abstention.** S2 has perfect agreement and kappa on what it decides, but it decides only 1 in 40 cases. If only "accuracy when it decides" is reported, a system that contributes nothing looks excellent. Coverage must always be reported alongside.

**Trap 3, self-reported confidence.** In S4, cases with declared confidence 0.9 are right 81% of the time and those at 0.6, 57% (ECE 0.058). Using "confidence ≥ 0.6" as a closure gate lets through decisions that are barely better than a coin toss.

**Trap 4, sample size.** 17 hits out of 20 is 85%, but the 95% CI runs from 64% to 95%. For the lower bound to exceed 0.85, about 175 cases are needed if the true accuracy is 90%, 91 if it is 92%, 45 if it is 95% and 22 if it is 98%.

# 5. Lessons from the field

When applying this kind of measurement to a triage system in production, four problems appeared that the simulation does not show, and which we recommend checking before measuring anything:

- **The human verdict is not where you expect it.** In the ticketing tool, the closure status did not distinguish false from true positives; the verdict lived in a team-specific field. A naive extraction yields zero labels or wrong labels.
- **The measurement window shrinks silently.** A record limit in the query turned "30 days" into much less without any visible error.
- **Abstention can come from outside the model.** When almost everything ends in hesitation, it is worth measuring *why*: a degraded upstream input (for instance, evidence that does not arrive) produces systematic abstention that is wrongly attributed to the model.
- **The analyst may see the suggestion.** If the analyst closes while seeing the system's proposal, agreement partly measures its influence. A blind sample is needed.

# 6. Proposed protocol

1. **Shadow mode**: the system decides and records, but does not act. The human verdict is taken from its real source, validated by hand on a sample.
2. **Blind sample**: a fraction of cases is assigned to analysts who do not see the proposal.
3. **Four quantities always together**: coverage, selective agreement with Wilson 95% CI, kappa, and the rate of true positives closed as false.
4. **Baselines**: compare with "always false positive" and with the current rule.
5. **Hesitation funnel**: distribution of abstention reasons, to separate model failures from data failures.
6. **Calibration**: real accuracy per band of declared confidence; do not use confidence as a gate until it is calibrated.
7. **Autonomy per event class**: granted only for a class when the lower bound of the 95% CI exceeds the target, the rate of true positives closed in error is below its cap, and an accountable person approves it. It is revoked automatically if a later measurement falls below.

# 7. Limitations and threats to validity

- The scenarios are synthetic; their parameters are illustrative and do not come from any specific organisation.
- The analyst's verdict is treated as truth, but analysts also make mistakes; a complete study would need double reviews to estimate their own error.
- A binary problem is assumed; in practice there are more categories (duplicate, true positive without impact) that change the metrics.
- The field lessons are qualitative and come from a single deployment.

# 8. Conclusions and future work

An isolated agreement percentage is not enough to give autonomy to a system that closes alerts: it can approve a trivial rule, a system that decides nothing, or a small sample. The proposed protocol avoids those errors with well-known statistical tools.

Future work: (1) apply it to real aggregated data from several organisations, with enough cases per event class; (2) incorporate asymmetric costs and risk-coverage curves to choose the threshold; (3) study the effect of blind versus non-blind sampling on measured agreement.

# Reproducibility

`experimento/simulacion.py` (standard Python, no dependencies) generates `experimento/resultados.json` with seed 7.

# References

- J. Cohen. *A coefficient of agreement for nominal scales*. Educational and Psychological Measurement, 1960.
- A. R. Feinstein and D. V. Cicchetti. *High agreement but low kappa: I. The problems of two paradoxes*. Journal of Clinical Epidemiology, 1990.
- E. B. Wilson. *Probable inference, the law of succession, and statistical inference*. Journal of the American Statistical Association, 1927.
- R. El-Yaniv and Y. Wiener. *On the foundations of noise-free selective classification*. Journal of Machine Learning Research, 2010.
- C. Guo, G. Pleiss, Y. Sun and K. Q. Weinberger. *On calibration of modern neural networks*. ICML, 2017.
