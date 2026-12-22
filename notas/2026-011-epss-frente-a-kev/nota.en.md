---
title: "EPSS versus KEV: does the exploitation probability warn before a vulnerability enters the catalog of exploited ones?"
author: "Javier Díaz Evans"
date: "2026-12-22"
lang: en
abstract: |
  Many exposure management programs prioritize vulnerabilities with two public signals: the EPSS exploitation probability and CISA's KEV catalog of exploited vulnerabilities. A common assumption is that EPSS runs ahead of KEV: a CVE with a high EPSS today is tomorrow's KEV entry. This note measures that with dated public data. We reconstruct the score EPSS gave each of the 973 CVEs that entered KEV between March 2023 and December 2026, on the day before entry, and follow 198 weekly snapshots of the model. On the day before entering KEV, 28% of those CVEs had no EPSS score, and only 18% of the total were above 0.1. Among CVEs less than half a year old, EPSS ≥ 0.1 flagged 14–19% in advance; among older ones, 32–58%, depending on the model version. When it does warn, it does so early: a median of 69 days for recent CVEs. As a weekly prioritization rule, a 0.1 threshold flags between 12,000 and 21,000 CVEs outside KEV. It captures 27–46% of those that will enter in the next 90 days, with a precision between 1 in 1,600 and 1 in 2,100, 5 to 7 times the base rate. Moreover, KEV is one of the inputs of the EPSS model: measuring with today's score instead of the day-before score apparently almost triples the hit rate (from 29% to 79% at a 0.1 threshold). We propose using EPSS to rank the older inventory, not to anticipate KEV entries of new vulnerabilities, and always evaluating it with the score that existed before the fact.
---

# 1. Introduction and questions

Two public signals dominate vulnerability prioritization today. EPSS (Exploit Prediction Scoring System), maintained by FIRST, gives every published CVE a daily probability that exploitation activity will be observed in the next 30 days. CISA's KEV (Known Exploited Vulnerabilities) catalog lists CVEs with confirmed exploitation, and for many organizations it is an order to patch by a deadline. Prioritization guides combine them: KEV first, then EPSS above a threshold. Behind that lies an assumption that is rarely measured: that EPSS sees coming what KEV will confirm later.

There are four questions:

1. **Prior signal.** On the day before entering KEV, what EPSS score did the CVE have? How many would have passed a usual prioritization threshold?
2. **Lead time.** Among those above the threshold, since when had they been above it?
3. **Cost.** If a team prioritizes everything above the threshold every week, how many CVEs does it flag, what share of future KEV entries does it capture, and with what precision?
4. **The ones it misses.** What do KEV entries that EPSS scored below 0.01 have in common?

# 2. Related work

Jacobs et al. (2021) introduced EPSS, and its third version (Jacobs et al., 2023) describes its inputs: published exploit code, mentions in public lists (KEV among them), social media, offensive tools, CVSS metrics and vulnerability age. The target is not KEV but the exploitation activity observed by several commercial sensors in the following 30 days. Risk-based prioritization guides (for example, the Risk Based Prioritization project) compare the EPSS distribution of KEV CVEs and conclude that EPSS ranks KEV better than CVSS. They do so with the current score, which already includes the KEV entry. CISA's SSVC framework and NIST's guidance on likely exploitation metrics (NIST CSWP 41) propose combining the signals, but do not measure how far one leads the other. We are not aware of work that reconstructs the EPSS score prior to each KEV addition to measure lead time, cost and threshold precision.

# 3. Data and method

- **KEV.** Catalog 2026.12.18 (1,861 CVEs), official mirror `cisagov/kev-data` at commit b1ef003. We use each entry's `dateAdded`. We study the 973 additions between 8 March 2023 and 18 December 2026.
- **EPSS.** Public daily score files (CVE, probability and percentile). We take a snapshot every Tuesday from 7 March 2023 to 15 December 2026 (198 snapshots) and, in addition, the one for the day before each KEV addition date (440 days). The snapshots span three model versions: v2023.03.01 (106 snapshots), v2025.03.14 (65) and v2026.06.15 (27). Scores from different versions are not comparable, so we report results by version.
- **No leakage.** Because KEV is a model input, a CVE's score rises as soon as it enters the catalog. Every measure uses only scores dated **before** `dateAdded`. §4.5 measures what happens otherwise.
- **Thresholds.** Probability 0.01, 0.05, 0.1 and 0.5, and percentiles 90, 95 and 99.
- **Age.** A CVE is **recent** if we saw it appear in EPSS within the window and it had been scored for 26 weeks or less when it entered KEV. The rest are **older**.
- **Weekly cost.** In each snapshot with 90 days of observable future (171 snapshots), we count the CVEs not yet in KEV that are above the threshold (*flagged*), and how many of the CVEs entering KEV in the next 90 days were flagged. *Coverage* is computed over the entries that already had a score in the snapshot. The *base rate* is the share of scored CVEs that enter KEV within those 90 days.

Intervals are 95% Wilson intervals. Everything is computed with the Python standard library.

# 4. Results

## 4.1 The day before entering KEV

Of the 973 additions, **270 (28%) had no EPSS score on the previous day**: they are CVEs published, or picked up by EPSS, practically at the same time as their exploitation was confirmed. For the remaining 703, the day-before score was:

| Threshold | Over the 703 scored | Over all 973 additions |
| --- | --- | --- |
| EPSS ≥ 0.01 | 40% | 29% |
| EPSS ≥ 0.05 | 28% | 20% |
| EPSS ≥ 0.1 | 25% | 18% |
| EPSS ≥ 0.5 | 16% | 12% |
| Percentile ≥ 99 | 11% | 8% |

The median EPSS on the day before entering KEV was 0.0047. **Four out of five KEV entries were not above 0.1 the day before.**

## 4.2 Recent and older CVEs

The age of the CVE is what separates the results most. Using the last weekly snapshot before entry:

| Model | Age | n | EPSS ≥ 0.1 (95% CI) | Percentile ≥ 99 (95% CI) |
| --- | --- | --- | --- | --- |
| v2023.03.01 | recent | 125 | 14% (9–21) | 3% (1–8) |
| v2023.03.01 | older | 130 | 36% (28–45) | 19% (13–27) |
| v2025.03.14 | recent | 108 | 19% (13–28) | 4% (1–9) |
| v2025.03.14 | older | 99 | 58% (48–67) | 30% (22–40) |
| v2026.06.15 | recent | 93 | 14% (8–23) | 2% (1–8) |
| v2026.06.15 | older | 41 | 32% (20–47) | 17% (9–31) |

Recent CVEs, which are most of the 2025 and 2026 additions, almost never reach KEV with a high EPSS. For older ones EPSS does much better: up to 58% with the 2025 model. The June 2026 model flags fewer older CVEs in advance than the 2025 one, with intervals that barely touch. With only 41 cases we cannot separate a model effect from a cohort effect.

## 4.3 Lead time when it warns

For CVEs that did exceed the threshold before entering KEV, we measure the days between the first weekly snapshot above it and the addition date:

| Threshold | Group | Flagged | p25 | Median | p75 | Under 8 days |
| --- | --- | --- | --- | --- | --- | --- |
| 0.1 | recent, birth observed | 98 of 424 | 20 | 69 | 198 | 14% |
| 0.1 | all | 185 of 596 | 44 | 202 | 561 | 9% |
| 0.5 | recent, birth observed | 51 of 424 | 20 | 58 | 244 | 10% |

When EPSS warns, it does so weeks or months ahead, not days. The problem is not the lead time but how few it warns about.

## 4.4 Cost of using it as a weekly rule

Mean per weekly snapshot, with the 90-day window:

| Model | Rule | CVEs flagged outside KEV | Coverage of scored additions | Precision | Times the base rate |
| --- | --- | --- | --- | --- | --- |
| v2023.03.01 | EPSS ≥ 0.1 | 12,140 | 27% | 0.048% | 5.2 |
| v2023.03.01 | percentile ≥ 99 | 1,967 | 13% | 0.14% | 15.3 |
| v2025.03.14 | EPSS ≥ 0.1 | 20,606 | 46% | 0.064% | 6.7 |
| v2025.03.14 | EPSS ≥ 0.5 | 6,007 | 30% | 0.15% | 15.2 |
| v2025.03.14 | percentile ≥ 99 | 2,325 | 21% | 0.26% | 26.9 |
| v2026.06.15 | EPSS ≥ 0.1 | 15,981 | 30% | 0.061% | 6.6 |
| v2026.06.15 | percentile ≥ 99 | 2,749 | 10% | 0.11% | 12.3 |

Each week, between 50 and 105 CVEs enter KEV within the following 90 days, on average depending on the period. Of these, only between 22 and 33 already had an EPSS score in the snapshot. **More than half of future KEV additions did not yet exist for EPSS on the day the decision would have been made.** Among those that existed, a 0.1 threshold captures between a quarter and almost half, at the cost of tens of thousands of flagged CVEs. If the goal is to predict the KEV entry, this gives a precision between 1 in 1,600 and 1 in 2,100. EPSS concentrates the signal 5 to 27 times above chance, but the base rate is so low (one in 10,000 scored CVEs enters KEV in a quarter) that this is still little in absolute terms.

## 4.5 Today's score is misleading

KEV is an EPSS input. If EPSS is evaluated with the current score of KEV CVEs, as many comparisons do, the result changes completely (575 additions with a snapshot before and after):

| Threshold | Last snapshot before entry | First snapshot after | Snapshot of 2026-12-15 |
| --- | --- | --- | --- |
| EPSS ≥ 0.01 | 42% | 74% | 96% |
| EPSS ≥ 0.1 | 29% | 51% | 79% |
| EPSS ≥ 0.5 | 18% | 31% | 57% |

Within a week, the share above 0.1 almost doubles. With today's score, it almost triples. An "EPSS versus KEV" evaluation that does not fix the date of the score largely measures KEV against itself.

## 4.6 The ones EPSS did not see

Of the scored entries, 340 were below 0.01 in the last prior snapshot and 168 above 0.1. Low-score ones had been in EPSS for a median of 6 weeks when they entered KEV, against 45 weeks for high-score ones. Known use in ransomware campaigns does not distinguish them (16% and 14%). The most frequent vendors among low-score entries include Microsoft, Linux, Apple, Cisco, Samsung and Google. They are mostly zero-day vulnerabilities in operating systems, browsers and mobile devices, exploited before public code exists, which is what EPSS observes.

# 5. Implications for prioritization

1. **EPSS does not replace watching KEV and vendor advisories for new vulnerabilities.** 28% of additions have no score the day before, and of the recent ones that do, over 80% are below 0.1. For a CVE under six months old, the useful signal is the vendor advisory, threat intelligence and KEV itself, which must be watched daily.
2. **EPSS does rank the older inventory well.** For CVEs older than half a year, EPSS ≥ 0.1 flagged in advance between a third and more than half of those that ended up in KEV, months ahead. It is the right tool to rank the backlog of old vulnerabilities.
3. **The threshold is a capacity decision, not a truth.** With 0.1, between 12,000 and 21,000 CVEs are flagged each week. A team should choose the threshold or percentile by what it can handle, crossed with its inventory, and not expect "high EPSS" to mean "will enter KEV".
4. **Recalibrate at every model change.** With the same threshold, the three versions flag different amounts and capture different shares. A threshold set with the 2025 model does not simply carry over to the 2026 one.
5. **Evaluate with the score from before the fact.** Any internal measurement of EPSS value (for example, "how many of our KEV entries had a high EPSS") must use the score prior to the event date. With today's score, it is overestimated almost threefold.

# 6. Limitations

- **KEV is not exploitation.** KEV is a CISA selection, with its own criteria (confirmed exploitation and a clear remediation action), and its pace of additions depends on the team that maintains it. EPSS predicts exploitation activity observed by sensors, a much broader set. Low precision against KEV does not mean EPSS is wrong: flagged CVEs that do not enter KEV may be exploited all the same.
- **Weekly granularity.** Lead time and cost are measured with weekly snapshots. The day-before measure (§4.1) uses the daily file. Lead time may be underestimated by up to 6 days.
- **No CVSS or inventory.** We do not compare with CVSS or cross with any organization's software. A team's real coverage depends on which CVEs are in its estate.
- **June 2026 version.** There are only 14 snapshots with 90 days of future and 41 older CVEs, so its figures are the least firm.
- **Window.** We do not observe the birth of CVEs prior to March 2023. Those that entered KEV in the first months may appear as "recent" through truncation. The effect is small, because the recent condition requires that we saw them appear.

# 7. Conclusions

EPSS rarely runs ahead of KEV for new vulnerabilities, which are now most of the additions. Many do not even have a score the day before, and those that do almost never exceed 0.1. For older vulnerabilities EPSS does warn, and months ahead. As a weekly rule, a 0.1 threshold captures between a quarter and half of the future additions that already exist, at the cost of tens of thousands of flagged CVEs. EPSS and KEV are not the same signal at two points in time, but two different signals. Prioritization should use them as such: KEV and vendor advisories for what is new, and EPSS to rank what is old, recalibrated at every version and always evaluated with the score that existed before the fact.

# Reproducibility

`experimento/reproducir.sh` downloads the pinned KEV catalog and the EPSS snapshots (about 1.1 GB, into `experimento/datos/`, outside the repository) with `descargar.sh`. It then regenerates `resultados.json` and `resultados-altas.json` with `epss_kev.py`, which uses only the Python 3.12+ standard library. It takes about 3 minutes after the download. EPSS files are not redistributed: they are downloaded by date from their public source.

# Use of AI

The experiment code and the draft of the note were written with the help of an AI assistant (Claude). The author reviewed the method, the figures and the text, and is responsible for the content.

# References

- CISA (2026). *Known Exploited Vulnerabilities Catalog*, version 2026.12.18. https://github.com/cisagov/kev-data
- CISA (2022). *Stakeholder-Specific Vulnerability Categorization (SSVC) Guide*.
- FIRST (2026). *Exploit Prediction Scoring System (EPSS)*, daily data. https://www.first.org/epss/
- Jacobs, J., Romanosky, S., Edwards, B., Adjerid, I. and Roytman, M. (2021). Exploit Prediction Scoring System (EPSS). *Digital Threats: Research and Practice*, 2(3).
- Jacobs, J., Romanosky, S., Suciu, O., Edwards, B. and Sarabi, A. (2023). Enhancing vulnerability prioritization: data-driven exploit predictions with community-driven insights. *IEEE EuroS&P Workshops*. arXiv:2302.14172.
- Mell, P. and Spring, J. (2025). *Likely Exploited Vulnerabilities: A Proposed Metric for Vulnerability Exploitation Probability*. NIST CSWP 41.
- Risk Based Prioritization (2024). *EPSS and CISA KEV*. https://riskbasedprioritization.github.io/epss/EPSS_and_CISA_KEV
- Wilson, E. B. (1927). Probable inference, the law of succession, and statistical inference. *Journal of the American Statistical Association*, 22(158), 209–212.
