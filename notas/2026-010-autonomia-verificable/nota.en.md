---
title: "Verifiable autonomy: how many cases and which test it takes to grant (and revoke) autonomy to a security agent"
author: "Javier Díaz Evans"
date: "2026-12-17"
lang: en
abstract: |
  When a SOC decides to let an AI agent close alerts or act unsupervised, the usual practice is to look at its error rate every week and grant autonomy on the day the confidence interval falls below the target. This note shows with a reproducible simulation that this practice does not control the error it promises. If the agent's true error sits right at the limit, checking the exact Clopper-Pearson interval every 50 decisions grants autonomy in 24–30% of cases, not the stated 5%. We compare four rules: fixed sample, repeated interval, Wald's sequential test (SPRT) and an anytime-valid mixture martingale. We measure how many cases they need and how often they grant in error. The martingale keeps undue grants below 3.3% even when checked after every batch. In exchange it needs more cases: about 450 reviewed decisions to show a severe error below 5% when the true one is 2.5%, and at least 88 even with no errors at all. In addition, a global gate approves, in 100% of simulations, an agent that fails 15% on a minority alert type; the per-type gate never approves it. Reviewing only low-confidence cases gives a biased error estimate, which can be double or half the true value depending on the agent's calibration. Finally, a monthly review takes about 1,100 decisions to detect that the agent has gone wrong, against 64 with a CUSUM. We propose an autonomy-ladder protocol with per-type granting, an anytime-valid test, a permanent random audit and automatic revocation.
---

# 1. Introduction and questions

A triage agent that closes false positives, or an agent that isolates a host, earns autonomy with data: for a while it decides in shadow mode or under human review, its errors are counted and, if they are few, it is allowed to act alone. Note 2026-002 proposed what to measure in that phase (coverage, selective agreement with an interval, kappa and the rate of severe errors) and concluded that autonomy should be granted per event class when the interval bound passes the target. This note answers what was left open: **with which rule, how many cases, and how autonomy is revoked**.

There are four questions:

1. **Peeking.** If the SOC checks the figure every week and grants autonomy on the day the interval falls below the target, does the 95% confidence still hold?
2. **Cost.** How many reviewed decisions does each valid rule need to grant autonomy to a good agent?
3. **What is reviewed.** Does it matter whether autonomy is granted per alert type or globally, and whether review is random or only of doubtful cases?
4. **Revoking.** If the agent gets worse after the grant, how long does each kind of monitoring take to notice, and how many errors get through?

# 2. Related work

Wald's sequential probability ratio test (1945) is the reference for deciding between two simple hypotheses with the fewest observations. Anytime-valid inference generalizes that idea: with non-negative martingales and Ville's inequality (1939) one builds tests and confidence sequences that keep the type I error even when checking after every data point and stopping at will (Robbins, 1970; Howard et al., 2021; Ramdas et al., 2023). The problem of "peeking at the data until it becomes significant" is well known in clinical trials (Armitage et al., 1969) and in A/B testing (Johari et al., 2017). Page's CUSUM (1954) is the classic change detector for a process. In AI for security, tiered autonomy frameworks describe *what* to allow at each level, but we know of no work that specifies the statistical rule for promotion and revocation or evaluates it against the usual practice of checking an interval every week.

# 3. Model

Each agent decision that a human reviews produces a binary outcome: correct or **severe error**. A severe error is what the SOC never wants to see, for example closing a real incident as benign or isolating a host that should not have been isolated. The agent's true severe-error rate is *p* and the target is *p0*. We use three targets: 5% (the critical-leak limit that service-level agreements often set), 2% and 1%. Granting autonomy means claiming "*p* < *p0*" with 95% confidence. An **undue grant** is granting it when *p* ≥ *p0*.

Decisions arrive in batches of 50, a plausible weekly volume for one alert type in a mid-sized SOC. Everything is simulated with a fixed seed (20261217). No data from any organization is used.

## 3.1 Granting rules

- **Fixed sample.** *n* is chosen in advance to give 80% power if *p* = *p0*/2. It is checked only once, with the exact Clopper-Pearson upper bound.
- **Repeated interval.** This is the usual practice: after each batch the Clopper-Pearson bound is computed on everything accumulated, and autonomy is granted the first time it falls below *p0*.
- **SPRT.** Wald's test of *p* = *p0* against *p* = *p0*/2, with α = 0.05 and β = 0.2, case by case. If it crosses the lower boundary, it stops and does not grant.
- **Mixture.** A likelihood martingale with a uniform distribution over the alternatives *q* < *p0*, against the hypothesis *p* ≥ *p0*. It grants when the martingale exceeds 1/α = 20. By Ville's inequality the undue grant is at most 5%, whoever checks and whenever they choose.

Each configuration is simulated 2,000 times, capped at ten times the fixed *n*.

## 3.2 Usage scenarios

- **Strata.** Three alert types with 60%, 30% and 10% of the volume and errors of 1%, 1.5% and 15%. We compare a global gate with a per-type gate, both using the mixture.
- **Partial audit.** After the grant only part of the decisions is reviewed. We compare reviewing a random 10% with reviewing the 30% with the lowest confidence. We use two agents with the same true error (4.5%): one calibrated, which errs more when it is unsure, and one miscalibrated, which errs more when it is sure.
- **Drift.** An agent granted with 1% error starts failing 10%, with the target at 5%. We compare three kinds of monitoring: a monthly review of 1,000 decisions, a sliding window of 200 and a Bernoulli CUSUM. The CUSUM threshold is calibrated to give at most 5% false alarms over 20,000 good decisions.

# 4. Results

## 4.1 Checking every week breaks the 95%

With the true error right at the target (*p* = *p0* = 5%), repeatedly checking the Clopper-Pearson interval over 5,000 decisions grants in error in this share of simulations:

| Checked every … decisions | 1,000 | 500 | 200 | 100 | 50 | 10 |
| --- | --- | --- | --- | --- | --- | --- |
| Undue grant | 11.9% | 15.6% | 20.4% | 24.7% | 25.2% | 31.7% |

The "95% confidence" of someone who checks every week is really 75%, and the more often one checks, the worse it gets. Each week's interval is correct on its own. The problem is using it to decide when to stop.

## 4.2 Cost of each rule

Severe-error target of 5%:

| True error | Fixed sample (n = 386) | Repeated interval | SPRT | Mixture |
| --- | --- | --- | --- | --- |
| 1.25% (*p0*/4) | 99.9% · 386 | 100% · 100 | 99.3% · 171 | 100% · 200 |
| 2.5% (*p0*/2) | 83.3% · 386 | 100% · 200 | 85.2% · 282 | 100% · 450 |
| 4% (0.8·*p0*) | 22.1% · 386 | 95.7% · 800 | 24.1% · 337 | 58.5% · 1,900 |
| **5% (= *p0*)** | **5.0%** | **24.1%** | **4.1%** | **2.7%** |
| 7.5% (1.5·*p0*) | 0.1% | 0.6% | 0.1% | 0.1% |

Each cell gives the share of simulations that grant and, after the dot, the median number of reviewed decisions until the grant. The bold row is the undue grant.

With 2% and 1% targets the pattern is the same and the number of cases scales with 1/*p0*. With a true error of *p0*/2, the mixture grants after a median of 1,050 decisions for a 2% target and 2,050 for a 1% target. The fixed sample needs 979 and 1,970. The undue grant of the repeated interval rises to 28% and 30%, while the mixture's stays at 2.8% and 3.3%.

Even if the agent makes **no errors at all**, there is a minimum number of cases. With Clopper-Pearson and a single check it takes 59, 149 and 299 decisions for the 5%, 2% and 1% targets (the "rule of three"). With the mixture, which allows checking at any time, it takes 88, 224 and 449.

The three valid rules split like this:
- **Fixed sample:** the cheapest if the single check is respected, but a good agent (*p0*/2) is left without autonomy 17% of the time and has to start over.
- **SPRT:** saves cases compared with the fixed sample, but shares its 80% power.
- **Mixture:** always grants autonomy to a good agent and tolerates checking whenever one wants. In exchange it needs more cases: 17% more than the fixed sample at *p0*/2, and many more when the true error is close to the target.

That last difference is reasonable. An agent with 4% error against a 5% target is too close to the limit to be granted autonomy quickly.

## 4.3 Granting globally hides the failing type

In the strata scenario the global error is 2.55%. The global gate grants in 100% of simulations, even though the agent fails 15% on the minority alert type: three times the target, in one decision out of ten. The per-type gate never grants that type (0%), and does grant the other two. It is the same effect that note 2026-002 described for prevalence, now in the granting rule.

## 4.4 Reviewing doubtful cases does not measure the error

After the grant, with 2,000 decisions per period:

| Agent (true error 4.5%) | Errors that come with high confidence | Estimate reviewing a random 10% (P5–P95) | Estimate reviewing the 30% with lowest confidence |
| --- | --- | --- | --- |
| Calibrated | 47% | 4.5% (2.0–6.9) | 8.0% (6.4–9.7) |
| Miscalibrated | 87% | 4.4% (2.4–6.9) | 2.0% (1.1–3.1) |

Reviewing only doubtful cases gives a figure with a bias whose direction depends on something that is not observed, the agent's calibration:
- **Calibrated agent:** the estimate comes out at double the true value (8.0% against 4.5%), and a valid agent would lose its autonomy.
- **Miscalibrated agent:** it comes out at less than half (2.0%), and an agent failing almost twice the allowed rate would keep its autonomy without any figure showing it.

Random review is noisier, but it has no bias. Reviewing doubtful cases helps correct specific errors, but not measure the agent's error.

## 4.5 Revoking in time

An agent going from 1% to 10% severe error, with the target at 5%:

| Monitoring | Decisions until revocation (median · P90) | Severe errors that get through (median) | False alarm over 20,000 good decisions |
| --- | --- | --- | --- |
| Monthly review of 1,000 | 1,083 · 1,488 | ≈ 108 | 0% |
| Sliding window of 200 | 151 · 216 | ≈ 15 | 0% |
| CUSUM (threshold h = 8.6) | 64 · 109 | ≈ 6 | 4.5% |

The monthly review lets about a hundred severe errors through before reacting. The CUSUM reduces them to about six, at the cost of one false alarm per twenty "lifetimes" of 20,000 decisions. With an autonomy ladder, a false alarm only sends the agent back to human review, so it is a small cost.

# 5. Proposed protocol: a ladder with a promotion rule and a revocation rule

| Level | The agent… | It moves up when… | It moves back down when… |
| --- | --- | --- | --- |
| 0 · Shadow | decides with no effect | the mixture grants for that type (e.g. ≥ 88 cases with no error, or about 450 with half the allowed error, for *p0* = 5%) | — |
| 1 · Proposes | acts if a human approves | the mixture grants on approved and rejected decisions, per type | the CUSUM on rejections fires |
| 2 · Acts and is audited | acts alone; a fixed share is reviewed at random | the error estimated with the random audit stays below the target | the CUSUM on the random audit fires |

The common rules:

1. **One gate per type** of alert or action, never only globally.
2. **An anytime-valid test**, such as the mixture or a confidence sequence, if the data will be checked more than once. If a fixed sample is used, the number of cases is written down before starting and checked only once.
3. **A permanent random audit** from level 2 on. Reviewing doubtful cases is added to the audit, but does not replace it.
4. **Automatic revocation** with a CUSUM, and a new grant with the rule of the level below.
5. **Severe error defined before starting.** It is the figure that governs the ladder. General agreement with the analyst helps to improve the agent, but not to grant it autonomy.

In terms of volume, with 50 reviewed decisions per type per week, a 5% target and an agent with half the allowed error, moving up one level takes about 9 weeks with the mixture and about 8 with a fixed sample. With a 1% target, about 40 weeks. Very demanding targets can only be demonstrated on high-volume alert types, or by grouping types that can be justified as equivalent.

# 6. Limitations

- **Independent observations.** We assume independent decisions with a constant error within each phase. In a real SOC alerts arrive in bursts and are correlated, which reduces the effective number of cases.
- **Reviewer truth.** We take the human review as correct. In practice the reviewer also errs, and what is measured is disagreement with the reviewer, not error.
- **Lag.** Ground truth arrives late: a wrong closure may be discovered weeks later. Sequential rules remain valid, but the lag adds to the detection delay.
- **Chosen parameters.** The mixture's distribution, the SPRT's alternative hypothesis and the CUSUM threshold are choices, and others change the case counts. They do not change the qualitative result: the repeated interval does not control the error.
- **Simulation only.** There is no real data.

# 7. Conclusions

Granting an agent autonomy because this week's interval is already below the target grants in error between a quarter and a third of the time when the agent sits right at the limit. An anytime-valid test, such as the mixture martingale, keeps the 95% promise even when checked every week. It costs about 450 reviewed cases per type for a 5% target with a good agent, and at least 88 with no errors at all. Autonomy has to be granted per type, because the global gate approves agents that fail 15% on a minority type. The audit has to be random, because reviewing doubtful cases skews the estimate in a direction that depends on calibration. And autonomy has to be revoked with a change detector, because the monthly review lets dozens of severe errors through. Verifiable autonomy is therefore a written rule for promotion and revocation, not an accuracy figure.

# Reproducibility

`experimento/reproducir.sh` regenerates `resultados.json` with `autonomia.py`, which uses only the Python 3.12+ standard library. It takes about 40 seconds. The seed is 20261217.

# Use of AI

The experiment code and the draft of the note were written with the help of an AI assistant (Claude). The author reviewed the method, the figures and the text, and is responsible for the content.

# References

- Armitage, P., McPherson, C. K. and Rowe, B. C. (1969). Repeated significance tests on accumulating data. *Journal of the Royal Statistical Society A*, 132(2), 235–244.
- Clopper, C. J. and Pearson, E. S. (1934). The use of confidence or fiducial limits illustrated in the case of the binomial. *Biometrika*, 26(4), 404–413.
- Díaz Evans, J. (2026). Measure before delegating: a protocol to evaluate agreement between AI alert closure and analyst verdicts. Note 2026-002. https://doi.org/10.5281/zenodo.25042356
- Howard, S. R., Ramdas, A., McAuliffe, J. and Sekhon, J. (2021). Time-uniform, nonparametric, nonasymptotic confidence sequences. *Annals of Statistics*, 49(2), 1055–1080.
- Johari, R., Koomen, P., Pekelis, L. and Walsh, D. (2017). Peeking at A/B tests: why it matters, and what to do about it. *KDD 2017*.
- Page, E. S. (1954). Continuous inspection schemes. *Biometrika*, 41(1/2), 100–115.
- Ramdas, A., Grünwald, P., Vovk, V. and Shafer, G. (2023). Game-theoretic statistics and safe anytime-valid inference. *Statistical Science*, 38(4), 576–601.
- Robbins, H. (1970). Statistical methods related to the law of the iterated logarithm. *Annals of Mathematical Statistics*, 41(5), 1397–1409.
- Ville, J. (1939). *Étude critique de la notion de collectif*. Gauthier-Villars.
- Wald, A. (1945). Sequential tests of statistical hypotheses. *Annals of Mathematical Statistics*, 16(2), 117–186.
