---
title: "Does the NDR see the agent? What the 53,332 active ET Open rules for Suricata and Zeek's detections look at"
author: "Javier Díaz Evans"
date: "2026-12-31"
lang: en
abstract: |
  Notes 2026-017 and 2026-018 concluded that the SIEM arrives late for the fast phase of an attack, and that the EDR stops it mostly when the attacker brings its own binary. Both pointed to the NDR, detection on the network, as the component to see what an agent does between hosts and slowly. This note measures what public NDR content looks at today, without capturing traffic or running anything. We study the 53,332 active ET Open rules for Suricata (version 11367) and the detections Zeek ships in its distribution. 52% of the rules only look for a known indicator: a domain in DNS or in the SNI, an address or a TLS fingerprint. Another 52% need to read the payload in cleartext (HTTP, custom protocols over TCP) and stop seeing the traffic if it is encrypted and not decrypted. Of the rules that declare an ATT&CK tactic, 54% are command and control and 36% initial access; discovery is 1%, lateral movement 0.6% and credential access almost 0%. Only 25 rules require both source and destination to be internal hosts, and 186 look at lateral movement protocols (SMB, RDP, SSH, DCE/RPC). The 382 rate rules count over a median window of 2 minutes and never more than one hour, so at the median a single key can perform 120 actions per hour without an alert. Zeek ships three rate detections (SSH, FTP and SQL injection), which tolerate 58 to 588 attempts per hour, and none for scanning or beacons. Only 3 rules flag the use of a legitimate AI service, and only one the DNS lookup of a model provider's API. We conclude that public NDR content mostly watches the known command and control channel of known malware: it sees little of the traffic between internal hosts, nothing of periodicity and almost nothing of an agent that uses the cloud and a model's API. For it to be the long-memory component the earlier notes call for, it needs behavior-based detection: east-west flows, beacons and rate accumulated over hours.
---

# 1. Introduction and questions

Note 2026-017 measured that the SIEM, because of its batch scheduling, arrives late for breakout (the move from the first host to others) and that its windows are short for a patient attacker. Note 2026-018 measured that the EDR stops the fast phase at once, but mostly when the attacker brings its own binary, and that it remembers five minutes at most. Both left the same gap: what an agent does between hosts, with system tools and in no hurry. The component that, in principle, sees that traffic is the NDR. We ask four questions about public NDR content:

- **Q1.** How many rules look for a known indicator, and how many for a behavior?
- **Q2.** How many still see the traffic if it is encrypted and not decrypted?
- **Q3.** Which attack phases do they cover, and how much do they watch traffic between internal hosts?
- **Q4.** At what pace can an attacker go without a rule firing, and what is there for beacons and for the use of an AI model?

# 2. Related work

Suricata and Zeek are the most widely used open network detection engines, and ET Open is the reference public rule set for Suricata (Proofpoint, 2026). It is well known that network signatures depend on cleartext payload, and that encryption pushes detection towards metadata (DNS, SNI, JA3 and JA4 fingerprints) and flow analysis. Periodicity-based beacon detection exists in separate tools, not in signature rules. This note does not compare engines or measure their accuracy: it counts what the published rules look at, asking the same question notes 2026-016 to 2026-018 asked of the SIEM and the EDR.

# 3. Data and method

## 3.1 Sources

- **ET Open for Suricata 7.0.3**, version 11367 (published on 2026-12-30, downloaded on 2026-12-31): 72,860 rules, of which 53,332 are active by default. ET Open does not version its downloads, so we pin the sha256 hash of the package.
- **Zeek** (`zeek/zeek`, commit 13366d6): the 499 scripts in its distribution.

## 3.2 Classifying the ET Open rules

For each active rule we read its protocol, its source and destination addresses, the buffers in which it looks for content (for example `dns.query`, `tls.sni`, `http.uri`) and its metadata.

- **Anchor (Q1).** It is an *indicator* if all it looks for is a name, an address or a fingerprint (DNS, SNI, HTTP Host, certificate, JA3/JA4, or IP addresses in the header); it is *content* if it looks for anything else in the payload.
- **Visible under encryption (Q2).** A rule still sees encrypted traffic without decrypting it if its protocol is DNS, TLS, QUIC, SSH or IP, or if it only looks at TLS or DNS metadata. Rules that search HTTP, TCP content or other application protocols need the cleartext payload.
- **Tactics and internal (Q3).** We use the ATT&CK tactic ET declares in its metadata (53% of the rules carry one). We count as internal a rule whose source and destination are both `$HOME_NET`, and as lateral one that looks at SMB, DCE/RPC, RDP, Kerberos, LDAP, NTLM, NFS, Telnet, SNMP or SSH.
- **Rate (Q4).** In rules with a threshold-type `threshold` or with `detection_filter`, the maximum rate without an alert is (N − 1) actions per window, as in note 2026-017. Rules of type `limit` only suppress repeated alerts and do not count.

We manually reviewed 20 active rules drawn at random (seed 19) to check the anchor and visibility under encryption.

## 3.3 Zeek

We read the thresholds of the rate detections Zeek ships and look for scripts about scanning or that mention beacons.

# 4. Results

## 4.1 Half the rules look for a known indicator (Q1)

52.0% of the 53,332 active rules only look for an indicator: almost always a domain in a DNS query or in the TLS SNI. 26.2% declare a specific malware family. By category, malware rules (19,623), rules for specific web applications (6,117) and dynamic DNS rules (6,107) are 60% of the total. An attacker with new infrastructure, or one that uses legitimate cloud services, does not match these rules until someone publishes its indicator.

## 4.2 The other half needs cleartext payload (Q2)

52.3% of the rules search the payload of HTTP, TCP or another application protocol, and stop seeing the traffic if it is encrypted and not decrypted. Only 47.7% still see something under encryption, and 96% of those are indicators in DNS or in the SNI. The manual review confirmed the classification of all 20 rules in the sample.

## 4.3 Command and control and initial access; almost nothing between hosts (Q3)

| Tactic (rules that declare one: 28,347) | % |
|---|---|
| Command and control | 53.7 |
| Initial access | 35.7 |
| Resource development | 2.6 |
| Defense evasion | 2.3 |
| Exfiltration | 2.3 |
| Discovery | 1.0 |
| Lateral movement | 0.6 |
| Credential access | 0.0 (2 rules) |

Only 25 rules require both source and destination to be internal hosts, and only 186 look at lateral movement protocols. Public NDR content watches the perimeter: what comes in and what goes out to command and control. East-west traffic, which is where the attacker moves after breakout, has hardly any rules.

## 4.4 Rate, beacons and AI (Q4)

| Measure | Value |
|---|---|
| Rate rules in ET Open | 382 |
| Window | median 2 min; 44.5% one minute or less; maximum 1 h |
| Actions per hour without an alert (median) | 120 |
| Zeek, SSH brute force | 30 attempts in 30 min (58 per hour without an alert) |
| Zeek, FTP brute force | 20 in 15 min (76 per hour) |
| Zeek, SQL injection over HTTP | 50 in 5 min (588 per hour) |
| Zeek, scanning or beacons | no detection in its distribution |
| Rules on the use of a legitimate AI service | 3 (one, the DNS lookup of a provider's API) |

Network rate rules are even shorter than the SIEM's (a 15-minute median in note 2026-017): with two-minute windows, spacing actions out is enough never to reach the threshold. No rule looks at periodicity: a beacon calling a domain with no history every ten minutes does not fire unless the domain is on a list. Of the 29 rules that name an AI service, 26 are malware, AI-named lures, an exploit or name coincidences. Only 3 flag the use of a legitimate service, and only one looks at a model provider's API (the DNS lookup of OpenAI's); none looks at the others.

# 5. Implications for the NDR, the SIEM and the EDR

- **Public NDR content is a list of what has already been seen.** Half its rules look for a published indicator. Against an agent that builds new infrastructure or hides in legitimate services, those rules arrive after the first report. Behavior-based detection is needed: young domains, unusual destinations for that host, volume and time of day.
- **Watch east-west.** What notes 2026-017 and 2026-018 left uncovered (discovery, credentials, lateral movement) is traffic between internal hosts, and it is what has fewest rules here. An NDR useful against the agent has to see that traffic and learn what is normal between each pair of hosts.
- **Beacons and accumulated rate.** The long memory the SIEM and the EDR lack is not in the network rules either. Separate analytics over flows is needed: periodicity per destination and counting over hours or days, not minutes.
- **The model's API as a signal.** An agent acting from inside calls a model's API. Knowing which hosts and accounts talk to which AI providers, and when that is new, is today a single rule; it can be a useful and cheap signal.
- **Encryption.** Without decryption, the network mostly sees DNS, SNI and flows. It is another argument for network detection to rely on metadata and behavior, not on payload.

# 6. Limitations

- **A single rule set.** ET Open is the reference public set, but commercial NDRs use their own signatures and, above all, behavior models that are not published. We do not measure what they do.
- **Counting is not accuracy.** We do not measure whether the rules detect well, only what they look at.
- **Classification by the shape of the rule.** A rule with a domain in the SNI counts as an indicator even if the domain is generic; one with HTTP content counts as cleartext even though that traffic is often unencrypted.
- **Declared tactics.** Only 53% of the rules carry an ATT&CK tactic; the proportions refer to them.
- **Data that changes daily.** ET Open is published every day and does not version its downloads. We pinned the hash of the 2026-12-31 package and the script warns if it changes.

# 7. Conclusions

Public NDR content mostly watches the perimeter and what is already known: half its rules look for a published indicator, half need cleartext payload, and more than half of those that declare a tactic are command and control. What an agent does inside, between hosts and in no hurry, has hardly any rules, and none looks at periodicity or accumulates rate beyond one hour. If the NDR is to be the long-memory component the SIEM and the EDR lack, it will not be through signatures: it needs analytics over east-west flows, beacons and accumulated rate, and to watch which hosts talk to a model's API.

# Reproducibility

`experimento/reproducir.sh` downloads ET Open and the Zeek scripts at the pinned commit (about 10 MB in `experimento/datos/`, outside the repository), checks the ET Open hash and regenerates `resultados.json` with `ndr.py` and the reviewed sample with `muestra.py`, which it compares with `muestra_reglas_revisada.csv`. It takes less than a minute and needs Python 3.11 or later, git 2.36 or later, curl and tar. Neither Suricata nor Zeek is run and no traffic is captured.

# Use of AI

The experiment code and the draft of the note were written with the help of an AI assistant (Claude). The author reviewed the method, the figures and the text, and is responsible for the content.

# References

- Díaz Evans, J. (2026). Does the SIEM arrive in time? The speed of an agent-driven attacker against the scheduling of 4,314 public rules. Note 2026-017. https://doi.org/10.5281/zenodo.25759372
- Díaz Evans, J. (2026). Does the EDR stop the fast phase? What Elastic Defend, CrowdStrike and SentinelOne block, according to their public rules and the ATT&CK evaluations. Note 2026-018. https://doi.org/10.5281/zenodo.25788963
- Proofpoint (2026). *Emerging Threats Open ruleset* (ET Open). https://rules.emergingthreats.net/
- Zeek Project (2026). *Zeek network security monitor*. https://github.com/zeek/zeek
