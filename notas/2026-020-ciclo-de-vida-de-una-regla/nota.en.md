---
title: "How long does a rule last? The life cycle of 11,560 public detection rules in Sigma, Splunk ESCU and Elastic"
author: "Javier Díaz Evans"
date: "2026-12-31"
lang: en
abstract: |
  A detection team writes rules, but the longest-lasting part of its work is maintaining them: tuning, fixing and retiring them. This note measures that maintenance in the public history of the three most widely used rule repositories, without reading any internal rule. We follow in git the 11,560 rules born in Sigma, Splunk ESCU and Elastic, from creation to their last change or retirement, one change per PR and excluding mass formatting changes. One in five Elastic rules, and more than one in four in Sigma and ESCU, has already been retired, after a median life of 7 to 15 months. Of the rules with at least one year of life, 48% in Sigma and ESCU and 74% in Elastic changed after creation. The first change arrives after a median of 4–6 months, and only 34% to 44% arrive in the first 90 days, so tuning does not end with a burn-in period. Elastic, the only one that labels tuning in the PR title, tuned 60% of its rules at some point, after a median of 7 months. In a manually reviewed sample of 30 tunings, 28 changed the rule's logic, but only 7 said it was because of false positives. Over the last two years, every 100 live rules received between 1 (Sigma) and 3.8 (Elastic) changes per month. On the other side, 73% of Sigma's live rules and 48% of ESCU's have not been touched for more than two years, against 15% in Elastic. We conclude that a detection rule is a product under continuous maintenance, not a delivery: teams should budget 1 to 4 changes per month per 100 rules, review each one at least once a year, have a retirement policy, and measure the age of the last review as part of detection quality.
---

# 1. Introduction and questions

Notes 2026-016 to 2026-019 measured what SIEM, EDR and NDR rules see today. This one looks at how they change over time, because continuous improvement of a detection operation is decided there: a rule nobody reviews ages with the environment, with log formats and with the attacker. We use the only public record of that work at scale: the git history of the rule repositories. We ask four questions:

- **Q1.** How many rules are retired, and how long do they live before that?
- **Q2.** How many change after creation, when does the first change arrive, and how much of that tuning fits in a burn-in period?
- **Q3.** What maintenance load does this mean, in changes per month per 100 rules?
- **Q4.** How many live rules have gone years without anyone touching them?

# 2. Related work

The detection engineering literature insists on treating rules as code (*detection as code*): with version control, tests and review. The coverage of public rule repositories against ATT&CK has been measured, and so has alert fatigue in operations centres, but we know of no published measurement of their maintenance: how much they change, when, and how many are abandoned. Notes 2026-016 and 2026-017 used these same repositories to measure their fragility and their scheduling.

# 3. Data and method

## 3.1 Sources

Three public repositories, at pinned commits: Sigma (`SigmaHQ/sigma`, 7421f5e, of 2026-12-30), Splunk ESCU (`splunk/security_content`, f6a6e42, of 2026-12-21) and Elastic (`elastic/detection-rules`, ac02ecf, of 2026-12-23). Only the history (commits and trees) is downloaded, not the file contents.

## 3.2 Following each rule

We walk the main branch of each repository, one change per PR (the first parent of each merge). A rule is born when its file appears in the rule folders (`rules*/` in Sigma, `detections/` in ESCU, `rules/` and `rules_building_block/` in Elastic). We follow it across moves (identical or, if changed, paired by file name in the same commit) and count it as retired when it moves to the retired folder (`deprecated/`, `detections/deprecated/`, `rules/_deprecated/`) or is deleted. A commit that touches more than 20 rules is treated as a mass change (formatting, metadata, migrations) and does not count as a change to any of them. Since that threshold affects some figures, we also give the results with 10 and 50.

## 3.3 Measures

- **Retirement (Q1):** percentage of retired rules and their median life.
- **Change (Q2):** of the rules born before 2026 (at least one observable year), the percentage that changed after creation, days to the first change, and the percentage of first changes within 90 days.
- **Tuning (Q2):** Elastic labels adjustments with `[Rule Tuning]` in the PR title, and Sigma sometimes names them ("false positive", "filter", "noise"). ESCU does not label them, so it is not measured there. We manually reviewed 30 tunings drawn at random (seed 20) to see what they change.
- **Load (Q3):** non-mass changes per month per 100 live rules, median of the last 24 months.
- **Abandonment (Q4):** percentage of live rules whose last change (or creation) is more than two years old.

# 4. Results

## 4.1 One in five or four rules is retired, within one or two years (Q1)

| | Sigma | ESCU | Elastic |
|---|---|---|---|
| Rules born | 5,344 | 3,121 | 3,095 |
| Retired | 1,545 (28.9%) | 862 (27.6%) | 566 (18.3%) |
| Median life of retired rules | 450 days | 222 days | 408 days |

Retiring is a normal part of the work: between 18% and 29% of everything written is no longer in use, and what is retired lives a median of 7 to 15 months.

## 4.2 Rules change, and not only at the start (Q2)

| Rules born before 2026 | Sigma | ESCU | Elastic |
|---|---|---|---|
| Changed after creation | 47.6% | 48.1% | 73.9% |
| Days to first change (median) | 168 | 127 | 187 |
| First change within 90 days | 38.8% | 43.9% | 34.3% |
| Changes per rule per year (75th percentile) | 0.43 | 0.52 | 1.04 |
| With some labelled tuning | 8.2% | not labelled | 60.4% |
| Days to first tuning (median) | 413 | — | 217 |

Between half and three quarters of the rules are modified after publication. The first change arrives after a median of 4–6 months, and only 34% to 44% arrive in the first 90 days: a shadow burn-in period catches part of the tuning, not all of it. In Elastic, which labels tuning, 60% of the rules were tuned at some point, after a median of 7 months.

The manual review of 30 tunings shows what "tuning" is: 18 changed the logic without saying why, 7 said it was to remove false positives, 3 extended coverage to another source or an evasion, and 2 only changed metadata or field names. Tuning almost always means touching the logic, and the reason is rarely written down.

## 4.3 The maintenance load (Q3)

Over the last 24 months, every 100 live rules received each month a median of 1.0 changes in Sigma, 2.0 in ESCU and 3.8 in Elastic. In Elastic, 2.6 of those changes were labelled tunings. For a team with 2,000 rules, that is 20 to 76 changes a month just to maintain what it already has, before writing anything new.

## 4.4 Forgotten rules (Q4)

| Live rules | Sigma | ESCU | Elastic |
|---|---|---|---|
| Live today | 3,799 | 2,259 | 2,529 |
| Untouched for more than 2 years | 72.7% | 47.5% | 15.3% |
| Days since last change (median) | 1,262 | 696 | 261 |

The three repositories maintain very differently. Elastic reviews almost its whole catalogue every few months; in Sigma, three in four live rules have gone more than two years without changes. An untouched rule is not necessarily wrong, but nobody has checked that it still sees what it used to.

## 4.5 Sensitivity to the mass-change threshold

| Threshold (rules per commit) | 10 | 20 | 50 |
|---|---|---|---|
| Changed after creation, Sigma / ESCU / Elastic | 38 / 35 / 61% | 48 / 48 / 74% | 65 / 66 / 85% |
| Changes per month per 100 rules | 0.6 / 1.2 / 3.6 | 1.0 / 2.0 / 3.8 | 1.3 / 4.9 / 6.3 |
| Live, untouched for more than 2 years | 77 / 54 / 19% | 73 / 48 / 15% | 65 / 30 / 11% |

The threshold moves the figures, but not the ranking or the conclusion: even with the strictest one, more than a third of the rules change after creation, and Elastic maintains much more than the other two. Retirements do not depend on the threshold.

# 5. Implications for operations

- **Budget for maintenance.** Between 1 and 4 changes per month per 100 rules is the public reference. A team that only measures new rules measures half its work, and the half that lasts least.
- **Burn-in is not enough.** Only 34% to 44% of first adjustments arrive within 90 days. Shadow mode when publishing a rule helps, but the review has to be repeated.
- **Reviews with a date.** Measuring the age of each rule's last review, and not letting it exceed one year, is a cheap way to know which part of the catalogue holds up on its own. It is the figure where the three repositories differ most.
- **A retirement policy.** If between 18% and 29% of what is written ends up retired, retiring has to be a planned step, with its reason, not an occasional clean-up.
- **Write down the reason.** Only 7 of 30 tunings said why they were made. Noting whether a change is due to false positives, coverage or a format change turns the history into continuous improvement data: it tells which rules are noisy and which break with the environment.

# 6. Limitations

- **Public repositories, not deployments.** We measure how authors maintain their rules. Each organisation that uses them may tune them separately, and that is not visible.
- **The message is not the content.** We classify tunings by PR title, not by what changed inside the file. That is why ESCU is left out of that measure, and Sigma's figure is a lower bound.
- **Mass changes.** The 20-rules-per-commit threshold is a method choice; we give the sensitivity with 10 and 50.
- **Rule identity.** We follow the file, not an internal identifier. A move with changes that also renames the file counts as a retirement and a new rule.
- **Merges.** We count one change per PR; a PR that touches a rule several times counts as one.

# 7. Conclusions

In the three most widely used public repositories, a detection rule behaves like a product under maintenance: half or more change after publication, tuning keeps arriving months after burn-in, between one in five and one in four end up retired, and maintaining what exists costs 1 to 4 changes per month per 100 rules. The difference between repositories lies in abandonment: where reviews are methodical, almost nothing goes two years untouched; where they are not, most rules do. For an operation that wants to improve continuously, the age of the last review, the retirement rate and the reason for each change are three simple indicators, measurable from version control itself.

# Reproducibility

`experimento/reproducir.sh` downloads the history of the three repositories at the pinned commits (about 80 MB in `experimento/datos/`, outside the repository, without file contents) and regenerates `resultados.json` and the tuning sample with `ciclo.py`, which it compares with `muestra_afinados_revisada.csv`. It takes less than a minute plus the download and needs Python 3.11 or later and git 2.36 or later. The PR titles in the sample are published without the username of whoever submitted them.

# Use of AI

The experiment code and the draft of the note were written with the help of an AI assistant (Claude). The author reviewed the method, the figures and the text, and is responsible for the content.

# References

- Díaz Evans, J. (2026). Does detection fall short against a swarm of agents? Fragility, thresholds and visibility of 8,320 public SIEM and EDR rules. Note 2026-016. https://doi.org/10.5281/zenodo.25752555
- Díaz Evans, J. (2026). Does the SIEM arrive in time? The speed of an agent-driven attacker against the scheduling of 4,314 public rules. Note 2026-017. https://doi.org/10.5281/zenodo.25759372
- Elastic (2026). *detection-rules*. https://github.com/elastic/detection-rules
- SigmaHQ (2026). *Sigma rule repository*. https://github.com/SigmaHQ/sigma
- Splunk (2026). *Enterprise Security Content Update (security_content)*. https://github.com/splunk/security_content
