---
title: "Does the SIEM arrive in time? The speed of an agent-driven attacker against the scheduling of 4,314 public rules"
author: "Javier Díaz Evans"
date: "2026-12-29"
lang: en
abstract: |
  An attacker who uses AI agents can go much faster than a person, and also much slower, because waiting costs it nothing. This note measures how that fits the way SIEM rules are scheduled, without running any attack: it only reads when each rule runs, what time window it looks at and how many events it needs to gather. We study 1,963 Splunk ESCU detections and 2,351 Elastic rules. All ESCU detections ship with the same schedule: one run per hour over the window from 70 to 10 minutes ago. An event therefore takes between 10 and 70 minutes to become an alert, 40 on average. Against the mean breakout time CrowdStrike reported for 2025 (29 minutes), the alert arrives before the attacker moves to another host in only 32% of cases, and never before the fastest breakout observed (27 seconds). The 890 ESCU detections that only add risk need a second search to reach the analyst, which doubles the wait: 80 minutes on average, and only a 38% chance of alerting before the 72 minutes the fastest attackers needed to exfiltrate in 2025 according to Unit 42. Elastic runs every 5 minutes in 86% of its rules and alerts in 3.6 minutes on average. The other side is slowness. In 392 threshold rules the median window is 15 minutes and a single entity can perform up to 19 actions per hour without an alert. At that pace, 100 actions fit into one day without an alert in 70% of the rules, and with 20 agents in 98%. Of Elastic's 198 sequence rules, half require the steps to happen within 30 seconds or less, and in 77% waiting a little over one minute between steps breaks the sequence. ESCU's 16 correlation searches gather risk in a single 60-minute window, with a median threshold of 4 signals. A manual review found 19 of 20 threshold rules read correctly and 9 of 10 sequences in which the attacker controls the wait. We conclude that batch scheduling leaves the SIEM late against the fast attacker and blind to the slow one, and that it needs streaming detection for the fast phase and long windows, accumulating by entity and by target, for the slow one.
---

# 1. Introduction and questions

The espionage campaign Anthropic described in November 2025 made thousands of requests, often several per second, with the AI doing 80% to 90% of the work (Anthropic, 2025). CrowdStrike reported for 2025 a mean breakout time (how long the attacker takes to move from the first host to others) of 29 minutes, with one case of 27 seconds, and an 89% increase in activity by adversaries using AI (CrowdStrike, 2026). Unit 42 measured that in the fastest cases 72 minutes passed from initial access to exfiltration, four times faster than the year before (Unit 42, 2026).

A SIEM does not see events as they arrive: most of its rules are scheduled searches that run every so often over a window in the past. That sets a minimum delay for the alert and, at the same time, a horizon: what does not fall in the same window is not added up. Note 2026-016 showed that a swarm of agents can split its work across many entities to stay under thresholds. Here we look at the other axis of splitting, time, with three questions:

- **Q1.** How long does a published rule take, just because of how it is scheduled, to turn an event into an alert, and how does that compare with the published speed of attackers?
- **Q2.** How fast can an attacker go without a threshold rule gathering the events it needs, and how long does it take at that pace to perform 100 actions?
- **Q3.** How long must one wait between steps to break sequence and correlation rules?

# 2. Related work

Low-and-slow attacks that stay under detectors' rates have been known for decades, and Javed and Paxson (2013) showed that distributed SSH brute forcing escapes per-address thresholds and is better detected by aggregating on the target. Note 2026-016 classified 415 public threshold rules by their grouping key; this one uses the same parser to also read their window. CrowdStrike and Unit 42 publish attacker speed, and vendors document how their rules are scheduled, but we know of no measurement that crosses the two over public rules.

# 3. Data and method

## 3.1 Sources

We use the same pinned commits as note 2026-016:

- **Splunk ESCU** (`splunk/security_content`, commit f6a6e42): the 1,963 production detections of type TTP, Anomaly and Correlation (we leave out the 199 hunting searches, which are not scheduled), and the default schedule the repository applies to all of them (`schedules/default_eventbaseddetection.yml`).
- **Elastic** (`elastic/detection-rules`, commit ac02ecf): the 2,351 production rules, with their period (`interval`) and window (`from`).

## 3.2 Latency (Q1)

A search that runs every P minutes over the window ending L minutes before it runs sees an event between L and L + P minutes after it happens, depending on where in the cycle it falls. We assume the event is equally likely to fall anywhere in the cycle and we do not count ingestion time, which only adds delay. For ESCU detections that only add risk, the alert also needs a correlation search with the same schedule to gather that risk: we add two independent delays. We compare against three published figures: the mean breakout (29 minutes) and the fastest one (27 seconds) from CrowdStrike (2026), and the fastest exfiltration (72 minutes) from Unit 42 (2026). Treating the event as if it happened at the start of the attack favours the rule.

## 3.3 Thresholds over time (Q2)

We reuse the parser from note 2026-016 to extract from each threshold rule the number of events N it needs and its key. The window W is the coarsest time grouping in the search (`span` or `bucket` in ESCU, `BUCKET` or `DATE_TRUNC` in ES|QL) or, if it does not group by time, the run's window (60 minutes in ESCU, `from` in Elastic). To never reach N it is enough to space one key's events W/(N − 1) apart; so A actions split across k keys take ⌈A / (k·(N − 1))⌉ · W. We compute that time for A = 100 and k = 1, 5 and 20. We leave out rules with N = 1, which alert on a single event.

## 3.4 Sequences and correlations (Q3)

In Elastic's EQL sequence rules, the steps must happen within `maxspan` or, if there is none, within the rule's window: waiting a bit longer than that between two steps breaks the sequence. In ESCU's correlation searches we read how many distinct signals they need to gather within the run's window.

## 3.5 Manual review

We reviewed a sample of 20 threshold rules (seed 17) to check N and W, and one of 10 sequence rules to see whether the attacker controls the wait between steps or whether another system triggers the second step.

# 4. Results

## 4.1 How long the alert takes (Q1)

| | ESCU, detection with a finding (1,073) | ESCU, risk only + correlation (890) | Elastic (2,351) |
|---|---|---|---|
| Schedule | every 60 min, window from −70 to −10 min | two such searches | every 5 min in 86% |
| Minimum / mean / maximum delay | 10 / 40 / 70 min | 20 / 80 / 140 min | median of the mean: 2.5 min; mean 3.6 min |
| Alert before the mean breakout (29 min) | 32% | 1% | 99% |
| Alert before the fastest breakout (27 s) | 0% | 0% | 9% |
| Alert before the fastest exfiltration (72 min) | 100% | 38% | over 99% |

In ESCU all detections share one schedule: one run per hour that leaves ten minutes of margin for ingestion. With it, a detection that creates a finding warns before the average attacker jumps to another host only one time in three. The 890 Anomaly detections do not create a finding: they add risk, and the analyst only sees them when a correlation search gathers it. That doubles the delay, and in the fastest exfiltration case the alert is in time in a little over a third of cases. Elastic nearly always runs every 5 minutes and beats the mean breakout, but no scheduled search beats the fastest one. That phase can only be stopped by something that acts at once, such as EDR prevention on the host itself.

## 4.2 Going slowly under the thresholds (Q2)

The 392 threshold rules with N ≥ 2 look at short windows: the median is 15 minutes, 48% look at 10 minutes or less and 91% at one hour or less. Per key, the median of what can be done without reaching the threshold is 19 actions per hour.

| 100 actions split across… | Median time without an alert | Fits in 1 h | Fits in 8 h | Fits in 24 h |
|---|---|---|---|---|
| 1 key | 5.4 h | 30% | 55% | 70% |
| 5 keys | 1.1 h | 49% | 78% | 94% |
| 20 keys | 0.5 h | 69% | 93% | 98% |

A single patient agent that keeps to the allowed pace performs 100 actions in one day without an alert in 70% of the rules. If it also splits them across 20 identities or addresses, as in note 2026-016, half an hour is enough in half of them. Not even the 51 rules that count by something the attacker cannot multiply (the target, the total or the risk object) withstand time: a single agent gets past them in a median of 25 hours, and in under a day in 39%. The review found 19 of 20 rules with N and W read correctly; the other counts repeated headers within a single request, where going slowly changes nothing.

## 4.3 Waiting between steps (Q3)

Of Elastic's 198 sequence rules, 189 set `maxspan`. The wait that breaks the sequence has a median of 30 seconds: 10 seconds suffice in 31%, one minute in 77% and ten minutes in 94%. In 9 of the 10 sequences reviewed the attacker controls the wait (its own script or tool can pause between one step and the next); in the other, the attacked system triggers the second step. For a person, waiting a minute between every step is tedious; for an agent it costs nothing.

ESCU's 16 correlation searches gather the risk from several detections with the same hourly schedule, so they only add up what falls in the same 60-minute window. The 13 that have a threshold need a median of 4 signals: spacing the stages a little over 20 minutes apart is enough for 4 never to meet in the same window. Elastic's 257 new-terms rules, by contrast, look at a median of 7 days of history (between 1 and 30), so here time works in the defender's favour.

# 5. Implications for SIEM, EDR and NDR

- **A scheduled search does not stop the fast phase.** With one run per hour the SIEM is late for the mean breakout; with one every 5 minutes it beats the mean but not the fastest. What must act in seconds is EDR prevention on the host and, in the SIEM, streaming detection (on each event as it arrives) for the few signals that justify containing without waiting.
- **Lowering ESCU's default schedule has a cost, but one hour is a chosen value, not a law.** Detections that feed correlations lose the most: two one-hour hops. Running low-volume ones more often, or correlating in a stream, cuts the wait by half or more.
- **The slow phase needs long windows.** A rule that only looks at 15 minutes does not see an agent doing 19 actions an hour for a whole day. The answer is not to lengthen every window but to add to each short threshold a long one (24 hours or 7 days) that accumulates by entity and, above all, by target, as Splunk Enterprise Security's 24-hour and 7-day risk rules already do. It is the same remedy note 2026-016 proposed against splitting across entities.
- **Sequences should have a second, unhurried version.** The same chain of steps with a `maxspan` of hours, even if noisier and sent to risk instead of to an alert, closes the gap of waiting a minute.
- **On the network, slowness shows better than on the host.** An agent that waits between steps still talks to its infrastructure. Beacon and rare-connection analysis over days, which is what an NDR does, withstands a low pace better than rules of a few minutes. We have not measured it here.

# 6. Limitations

- **Published schedule, not deployed.** Each organisation can change the ESCU and Elastic schedules, and many do. We measure what the starting content ships with.
- **No ingestion or queue.** We do not add the delay of ingestion, data model acceleration or the search queue, which can only increase the wait.
- **Third-party speed figures.** Breakout and exfiltration come from vendor reports on their own cases, and they do not separate attackers who use agents from the rest.
- **Simple window model.** We treat each action as one event for the key, and overlapping windows with the W/(N − 1) spacing, which is sufficient but not always necessary. Some rules add up bytes or tokens instead of counting events.
- **Single-event detections.** Going slowly does not evade rules that alert on a single event; a slow agent still trips them if its action matches.

# 7. Conclusions

Batch scheduling puts the SIEM in a bad spot against an attacker who uses agents, on both sides. On the fast side: with ESCU's default schedule the alert beats the mean breakout only one time in three, and detections that go through a correlation take twice as long. On the slow side: windows are minutes long, so an agent that keeps to about twenty actions per hour, or waits a minute between steps, neither reaches thresholds nor completes sequences. Streaming detection and on-host prevention are needed for the fast phase, and long-horizon thresholds and sequences, by entity and by target, for the slow one.

# Reproducibility

`experimento/reproducir.sh` downloads the pinned sources (about 40 MB into `experimento/datos/`, outside the repository) with `descargar.sh` and regenerates `resultados.json` with `velocidad.py`, which uses `umbrales.py` (copied from note 2026-016) and checks that the manually reviewed samples (`muestra_umbrales_revisada.csv` and `muestra_secuencias_revisada.csv`) are the ones the seed produces. It takes under a minute and needs Python 3.11 or later with PyYAML, and git 2.36 or later. No rule or attack is run: only how the rules are scheduled is read.

# Use of AI

The experiment code and the draft of the note were written with the help of an AI assistant (Claude). The author reviewed the method, the figures and the text, and is responsible for the content.

# References

- Anthropic (2025). *Disrupting the first reported AI-orchestrated cyber espionage campaign*. November 2025. https://www.anthropic.com/news/disrupting-AI-espionage
- CrowdStrike (2026). *2026 CrowdStrike Global Threat Report*. Press release, 24 February 2026. https://www.crowdstrike.com/en-us/press-releases/2026-crowdstrike-global-threat-report/
- Díaz Evans, J. (2026). Does detection fall short against a swarm of agents? Fragility, thresholds and visibility of 8,320 public SIEM and EDR rules. Note 2026-016. https://doi.org/10.5281/zenodo.25752555
- Elastic (2026). *detection-rules*. https://github.com/elastic/detection-rules
- Javed, M. and Paxson, V. (2013). Detecting stealthy, distributed SSH brute-forcing. *ACM CCS 2013*.
- Splunk (2026). *Enterprise Security Content Update (security_content)*. https://github.com/splunk/security_content
- Unit 42 (2026). *2026 Unit 42 Global Incident Response Report*. Palo Alto Networks, February 2026. https://www.paloaltonetworks.com/blog/2026/02/unit-42-global-ir-report
