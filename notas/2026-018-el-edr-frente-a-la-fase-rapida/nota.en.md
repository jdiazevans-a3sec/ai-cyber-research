---
title: "Does the EDR stop the fast phase? What Elastic Defend, CrowdStrike and SentinelOne block, according to their public rules and the ATT&CK evaluations"
author: "Javier Díaz Evans"
date: "2026-12-30"
lang: en
abstract: |
  Note 2026-017 concluded that a scheduled SIEM search does not reach the fast phase of an attack in time, and that this phase has to be stopped by the EDR on the host itself. This note checks what the EDR stops, using two public sources and without running anything. The first is the 1,341 behavior rules that Elastic publishes for its EDR, Defend. 99% of them kill the process when they fire, so they act at once. But their memory is short: the 472 sequence rules with a window require the steps to happen within a median of 60 seconds and never more than 5 minutes. Moreover, only 3% cover discovery, 8.5% credential access and 2.4% lateral movement, the steps an attacker takes to leave the first host. The second source is MITRE's public ATT&CK evaluation results. In the Turla round (2023), 23 products, including CrowdStrike, SentinelOne and Elastic, each went through 13 protection tests and blocked 85% of them. But 76% of the blocks happened at the first step of the test, and almost half (49%) when the attacker's tool reached the host. In a manual review of 20 blocks, 19 acted on a file the attacker brought. Only 9% of the blocks were at credential access or lateral movement, and none at discovery. CrowdStrike and SentinelOne blocked all 13 tests, and Elastic 11. In detection, 16% of CrowdStrike's steps in that round had an alert delayed by later processing, while SentinelOne and Elastic had none. In the 2024 (SentinelOne) and 2025 (CrowdStrike) rounds, each detected every step of the attack at the technique level, against a median of 73% and 68% for the rest. We conclude that the EDR does act at the speed of the fast phase, but mostly against the attacker's binary: an agent that works with the system's own tools and waits more than a few minutes between steps falls outside what the EDR usually stops.
---

# 1. Introduction and questions

Note 2026-017 measured that the SIEM's batch scheduling arrives late for breakout (the move from the first host to others), which in 2025 took 29 minutes on average and 27 seconds in the fastest case (CrowdStrike, 2026). Its conclusion was that the fast phase has to be stopped by the EDR, which acts on the host itself and at once. This note puts that conclusion to the test. An attacker using agents does not need to bring its own binary, because it can work with the system's tools, and it can wait between steps at no cost. We ask three questions:

- **Q1.** In an EDR's public rules, how many act at once, how long do they remember and which phases of the attack do they cover?
- **Q2.** In MITRE's public evaluations, at what point of the attack do EDRs block, and on what kind of step?
- **Q3.** Do their alerts arrive at once or late, and how much of the attack do they detect at the technique level?

The user asked to include CrowdStrike and SentinelOne as well as Elastic. Neither publishes its rules, so for them we use only MITRE's evaluations.

# 2. Related work

MITRE's ATT&CK evaluations emulate a real adversary step by step and publish, per product, what was detected, at what level of detail and what was blocked (MITRE, 2023–2025). Vendors usually summarise them as a detection or protection percentage. Here we do not compare vendors: we look at which step of the attack they block on and what kind of step it is, which is what matters against an adversary that avoids bringing its own binaries. Note 2026-016 showed that SIEM process rules depend on literal text, and note 2026-017 that their windows are short. This note asks the same question about the EDR.

# 3. Data and method

## 3.1 Sources

- **Elastic Defend** (`elastic/protections-artifacts`, commit d9ef7f6): the 1,341 behavior rules (`behavior/rules`), with their operating system, EQL query, actions (`actions`, `optional_actions`) and ATT&CK tactics.
- **MITRE ATT&CK evaluations** (`evals.mitre.org/api/results`, downloaded on 2026-12-30): all public products of Turla (2023, 29 products, 23 with a protection test), Enterprise 2024 (19) and Enterprise 2025 (11). CrowdStrike, SentinelOne and Elastic only coincide in Turla; SentinelOne did not take part in 2025 and CrowdStrike did not take part in 2024. The API does not version its data, so we pin the sha256 hash of each file.

## 3.2 Defend rules (Q1)

We count the rules whose action is to kill the process (`kill_process`), those that offer an optional rollback (`rollback`), their tactics and, in sequence rules, their `maxspan` window. We group three tactics as "leaving the first host": discovery, credential access and lateral movement.

## 3.3 Blocks in the evaluations (Q2)

Each Turla protection test is a part of the attack that is replayed until the product blocks it; the steps after the block do not run. We sort the steps of each test by number (the API does not return them in order) and record the first blocked one: its position in the test, its tactic and its technique. We only count products that took the protection test. To check what is being blocked, we manually reviewed 20 blocks drawn at random (seed 18) and noted whether the blocked step was a file the attacker brought (downloading, writing or running it) or a tool of the system itself.

## 3.4 Delay and detection level (Q3)

In Turla, MITRE marks as `Delayed` a detection that was not available at once because it depended on later processing. For each product we count the attack steps with some delayed analytic detection (technique, tactic or general), and the steps detected at the technique level. In 2024 and 2025 we leave out the benign-activity steps MITRE mixes in to measure noise.

# 4. Results

## 4.1 Defend acts at once, but remembers little and barely watches the breakout (Q1)

| Measure | Value |
|---|---|
| Rules | 1,341 (Windows 803, macOS 304, Linux 270) |
| Kill the process when they fire | 99.3% |
| Offer an optional rollback | 35.2% |
| Sequence rules with a window | 472 of 488 |
| Sequence window | median 60 s; 79% one minute or less; maximum 5 min |
| Most covered tactics | defense evasion 47%, execution 36%, command and control 16% |
| Discovery / credentials / lateral movement | 3.0% / 8.5% / 2.4% |

Almost all Defend rules act on their own, without waiting for anyone: exactly what the fast phase needs. But their memory lasts seconds or minutes. Sequences, which join several attacker steps, require them to happen within one minute in four out of five cases, and never allow more than five. The same agent that note 2026-017 left below the SIEM's sequences by waiting one minute between steps breaks 79% of them here by waiting the same. And what the attacker does to leave the first host (look around, take credentials, jump to another host) has few rules, compared with defense evasion and execution.

## 4.2 EDRs block early, and mostly the attacker's tool (Q2)

| Turla, 2023 | All (23 with protection) | CrowdStrike | SentinelOne | Elastic |
|---|---|---|---|---|
| Tests blocked | 255 of 299 (85%) | 13 of 13 | 13 of 13 | 11 of 13 |
| Block at the first step of the test | 76% | 12 of 13 | 12 of 13 | 11 of 11 |
| Block when the tool arrives (T1105) | 49% | 8 | 8 | 8 |
| Block when the user runs a file (T1204) | 16% | 2 | 2 | 2 |
| Block at credentials or lateral movement | 9% | 1 | 0 | 0 |
| Block at discovery | 0% | 0 | 0 | 0 |

The products block early: in three out of four tests, at the first step. But that first step is usually the adversary's binary, arriving on the host or being run by the user. Almost half of all blocks (124 of 255) happen when the tool arrives, and only 24 at credential theft or lateral movement. None is at discovery. In the manual review, 19 of 20 blocks acted on a file the attacker brought; the only exception was WMIC, part of the system, launching a script on another host. The three products we focus on follow the same pattern: CrowdStrike and SentinelOne block all 13 tests, almost all when the binary arrives or runs; Elastic misses two (the phishing link and the password spray) and blocks the other 11 at the first step.

## 4.3 Delay and detection level (Q3)

In Turla, 10 of the 29 products had some detection delayed by later processing. For CrowdStrike, 16.1% of the 143 attack steps had some delayed detection, and in 10.5% all of them were delayed; SentinelOne and Elastic had none. At the technique level, CrowdStrike detected 95.8% of the steps, SentinelOne 76.9% and Elastic 31.5%, against a median of 56.6%.

In the following rounds, SentinelOne (2024, 80 steps) and CrowdStrike (2025, 90 steps) detected 100% of the steps at the technique level, against medians of 72.5% and 67.8% for the other products. In those rounds MITRE marked none of their detections as delayed (in 2024 it did so only for two other products).

# 5. Implications for the EDR, the SIEM and the NDR

- **The EDR does cover the fast phase, but against the binary.** Blocks come at the first step and within seconds, which no scheduled search can match. But what gets blocked is mostly a tool arriving or running. An agent that works with PowerShell, `ssh`, the cloud API or the system's own admin tools does not offer that first step.
- **Breakout needs its own rules on the host.** Discovery, credentials and lateral movement are 3%, 8.5% and 2.4% of Defend's rules, and 9% of the blocks in the evaluations. If the EDR has to stop the fast phase, it needs more prevention rules on those steps, even at the cost of more false positives, or a decision to contain as soon as they are seen, with autonomy limited to those actions.
- **Another component has to make up for the EDR's short memory.** With one-minute sequences, the EDR is the fastest component and the most forgetful one. What an agent does slowly can only be joined by something with a long horizon: the case in the SIEM or the orchestrator, or the NDR for traffic. It is the same remedy note 2026-017 proposed.
- **Look at the delay as well as the percentage.** A detection that depends on cloud processing can be good and arrive late. The evaluations marked it for 10 products in 2023, 2 in 2024 and none in 2025; it is worth asking for it and measuring it in one's own tests.

# 6. Limitations

- **Only Defend publishes rules.** For CrowdStrike and SentinelOne we only see their behavior in the evaluations, not their logic. We cannot say how many of their rules cover breakout.
- **The evaluations are not an agent-driven attack.** They emulate a human adversary with its own tools, which favours blocks when the binary arrives. An emulator working only with system tools might give a different split.
- **Different rounds.** Only Turla brings the three products together. The 2024 and 2025 rounds use another adversary and another methodology, so their figures are not comparable with each other.
- **Evaluation configuration.** Each vendor configures its product for the evaluation; it need not match what each customer has installed.
- **Data that may change.** MITRE's API does not version its results. We pinned their hashes on 2026-12-30, and the script warns if they change.

# 7. Conclusions

The EDR is the only component that acts at the speed of the fast phase: 99% of Defend's rules kill the process and, in the evaluations, products block 85% of the tests, almost always at the first step. But that first step is, in half the cases, the attacker's binary arriving, and its rules barely watch what the attacker does to leave the first host and remember, at most, five minutes. Against an agent that uses the system's tools and is in no hurry, the EDR is necessary but not enough: it needs prevention rules for discovery, credentials and lateral movement, and a component with a long memory to join what it forgets.

# Reproducibility

`experimento/reproducir.sh` downloads the Defend rules at the pinned commit and MITRE's results for the products listed in `evals_lista.txt` (about 20 MB in `experimento/datos/`, outside the repository), checks the results against `huellas_evals.txt` and regenerates `resultados_defend.json` with `defend.py`, `resultados_evals.json` with `evals.py` and the block sample with `muestra.py`, which it compares with `muestra_bloqueos_revisada.csv`. It takes less than a minute and needs Python 3.11 or later, git 2.36 or later and curl. No rule, test or attack is run.

# Use of AI

The experiment code and the draft of the note were written with the help of an AI assistant (Claude). The author reviewed the method, the figures and the text, and is responsible for the content.

# References

- CrowdStrike (2026). *2026 CrowdStrike Global Threat Report*. Press release, 24 February 2026. https://www.crowdstrike.com/en-us/press-releases/2026-crowdstrike-global-threat-report/
- Díaz Evans, J. (2026). Does detection fall short against a swarm of agents? Fragility, thresholds and visibility of 8,320 public SIEM and EDR rules. Note 2026-016. https://doi.org/10.5281/zenodo.25752555
- Díaz Evans, J. (2026). Does the SIEM arrive in time? The speed of an agent-driven attacker against the scheduling of 4,314 public rules. Note 2026-017. https://doi.org/10.5281/zenodo.25759372
- Elastic (2026). *protections-artifacts*. https://github.com/elastic/protections-artifacts
- MITRE (2023–2025). *ATT&CK Evaluations: Turla (2023), Enterprise 2024, Enterprise 2025*. https://evals.mitre.org/
