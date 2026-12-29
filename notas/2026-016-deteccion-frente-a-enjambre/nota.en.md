---
title: "Does detection fall short against a swarm of agents? Fragility, thresholds and visibility of 8,320 public SIEM and EDR rules"
author: "Javier Díaz Evans"
date: "2026-12-29"
lang: en
abstract: |
  An attacker using AI agents can vary every command at no cost, split the work across many identities and addresses, and operate through the APIs of the cloud, of SaaS and of AI services themselves. This note measures how much of public detection withstands those three things. First we evaluated 1,547 Sigma process-creation and PowerShell rules on the events that 2,000 Atomic Red Team tests would produce, and on seven variants of each that preserve what the test does. With no variation, a rule for the same ATT&CK technique fires on 41% of Windows tests, 14% of Linux tests and 21% of macOS tests. On Windows each variant on its own keeps between 82% and 99% of those detections, but all of them together keep only 47%, and in half of the detected tests a single simple variant is enough to lose the specific rule. On Linux and macOS copying the binary to another path is enough: the specific rule survives in 13% and 19% of cases. On Windows the disguise often gives itself away (77% of detected tests still trigger some rule with all variants), mostly through rules that check the binary's internal name or the encoded PowerShell command line. A manual review of 20 losses found 15 valid, 2 doubtful and 3 artifacts of the generator. Next we analysed 415 threshold rules from Splunk ESCU and Elastic: in 80% the count is kept per an entity the attacker can multiply (source address, acting identity or the host it acts from), with a median threshold of 5. With 100 actions split evenly, 20 agents are enough to stay under the threshold in half of those rules. On the other hand, 83% of Elastic's 257 new-terms rules key on those same entities, and there every new agent is a new value to alert on. Finally, of 8,320 public rules, 71% need endpoint telemetry, 18% look at cloud, identity or SaaS, and only 207 (2.5%) deal with AI services or agents, 81% of them created in 2026. Those rules cite 38 of the 101 MITRE ATLAS techniques, and none of the reconnaissance, resource development or attack staging tactics. We conclude that public detection is not designed for an adversary who varies, splits and never touches the endpoint, and that what holds up best are rules on fields the attacker does not control, rules that detect the disguise itself, and rules that aggregate by target or by novelty.
---

# 1. Introduction and questions

In November 2025 an espionage campaign was described in which an AI model, orchestrated by the attackers, carried out most of the intrusion tasks, with many instances working in parallel (Anthropic, 2025). Academic work had already shown agents that exploit websites and vulnerabilities without help, and teams of agents that divide the work (Fang et al., 2024; Zhu et al., 2024). For defenders this changes three assumptions of detection. An agent can rewrite every command at no cost, so a rule that looks for a specific string can be evaded by trying variants. A swarm can split its work across many identities, addresses or hosts, so a rule that counts per entity may never reach its threshold. And an agent that steals a token can work only through cloud and SaaS APIs, where the EDR sees nothing.

This note measures the three effects on the public rules that SIEMs and EDRs use, without running any attack:

- **Q1.** Do rules keep firing when the same command is varied in ways that preserve what it does?
- **Q2.** What share of threshold rules counts per an entity the attacker can multiply, and how many agents are needed to stay under?
- **Q3.** What telemetry do public rules look at, and how much do they cover of AI services and MITRE ATLAS?

# 2. Related work

Command-line obfuscation to evade signatures has been known for years: public tools such as Invoke-Obfuscation generate PowerShell variants, and the Sigma format itself has a modifier (`windash`) to accept dashes and slashes on Windows. Javed and Paxson (2013) showed that distributed SSH brute forcing, spread over many addresses, escapes per-address threshold detectors and is better detected by aggregating on the target. Note 2026-009 measured the coverage of 7,028 public rules over the ATT&CK techniques of each sector, without asking how well they hold up. We know of no published measurement that evaluates Sigma rules at scale against variants of Atomic Red Team tests, or that classifies public threshold rules by their grouping key.

# 3. Data and method

## 3.1 Sources

All are public and pinned by commit:

- **SigmaHQ/sigma** (commit 7e5653f). For Q1 we use the rules in `rules/` of the `process_creation` and `ps_script` categories on Windows, Linux and macOS (1,548). For Q3 we use all `rules*` folders without deprecated rules (3,807).
- **Atomic Red Team** (commit a0e3f9b). The definitions of the tests with a `command_prompt` or `powershell` executor on Windows and `sh` or `bash` on Linux and macOS: 2,000 test and platform combinations (1,322 Windows, 423 Linux and 255 macOS). We only read the text of the commands.
- **Splunk ESCU** (splunk/security_content, commit f6a6e42): 2,162 production detections.
- **Elastic detection-rules** (commit ac02ecf): 2,351 production rules.
- **MITRE ATLAS** (atlas-data, commit 779ecb9, version 5.6.0): 170 techniques, 101 of them top-level.

## 3.2 Synthetic events and variants (Q1)

For each test we build the events Sysmon or an EDR would record: the interpreter process that launches the test, one child process per executable it invokes and, for PowerShell, the script block. Each event carries the image, the binary's internal name (`OriginalFileName`), the command line and the parent process. Arguments are replaced by their default values. We then apply seven variants an agent can produce without changing the effect:

1. **rename**: copy the binary to another path with another name. On Windows the internal name does not change; on Linux and macOS Sigma has no equivalent.
2. **dashes**: swap `/option` and `-option` on Windows.
3. **quotes**: put each argument in quotes on Windows.
4. **spaces**: two spaces between arguments.
5. **obfuscate the launcher**: escape the `cmd` line with `^`, pass the PowerShell script as `-EncodedCommand`, or pass the `sh` script in base64 to another `sh`. Child processes do not change, because the interpreter undoes the obfuscation before launching them.
6. **obfuscate PowerShell**: insert a backtick in the verb of each cmdlet (``G`et-Process``). Script block logging records the text that way, without undoing it.
7. **all**: the six at once.

We evaluate the rules with our own interpreter of the Sigma detection language (selections, modifiers, wildcards and conditions). One rule uses a modifier we do not implement and is left out. Four rules fire on a harmless command because they look at the test launcher rather than the technique; we remove them. A rule is **specific** if it shares the ATT&CK technique (without sub-technique) with the test.

## 3.3 Threshold and novelty rules (Q2)

In ESCU we look for searches that aggregate (`stats`, `tstats`, `transaction`) and then filter on a count greater than a number. In Elastic we take `threshold` rules and ES|QL rules with `STATS … BY` and a filter on the aggregate. That leaves 415 rules (185 from ESCU and 230 from Elastic). If a rule has several thresholds we take the largest. We classify the fields of the grouping key as network source, acting identity, host where the action happens, attacked target or resource, and others. In failed-authentication rules the user is the attacked account, and outside the endpoint `dest` is the attacked host. We call a key **multipliable** if it includes the attacker's source, identity or host.

For a swarm that splits N actions evenly across k values of the key, a rule with threshold T does not fire if each part stays below it, that is, if k ≥ N/(T−1). With T = 1 splitting does not help. This is the best case for the attacker: it assumes they can obtain k identities, addresses or hosts, and that all actions fall in the same window.

Novelty rules (Elastic `new_terms`, 257) alert the first time a value of their key appears, and we classify them the same way.

## 3.4 Coverage (Q3)

We assign each rule to a domain by its data source: endpoint, network, web, cloud, identity, SaaS or AI. A rule is an **AI** rule if its name or source names an AI service or agent (Bedrock, OpenAI, Anthropic, Vertex AI, Copilot, MCP, Ollama…) or if it cites an ATLAS technique. We count the ATLAS techniques cited by at least one rule.

## 3.5 Manual review

We drew at random (seed 16) 20 detection losses from Q1, that is, a test, a simple variant and a specific rule that fired on the original and stops firing. For each we checked whether the variant preserves what the command does and whether the loss would happen with real events. Before that, two review rounds found five generator bugs (a variant that reordered arguments without their values and changed the command, child processes not extracted inside loops and blocks, the internal name of some binaries, and a copy path that gave the disguise away by its location rather than by the disguise). We fixed them and dropped the reordering variant. For Q2 we reviewed two batches of 20 threshold rules (seeds 16 and 161) against their text.

# 4. Results

## 4.1 Do rules withstand a variant? (Q1)

| Atomic tests | Windows (1,322) | Linux (423) | macOS (255) |
| --- | --- | --- | --- |
| With a specific rule on the original | **40.6%** | **14.2%** | **20.8%** |
| With any rule (excluding launcher rules) | 66.0% | 61.0% | 42.0% |
| One simple variant is enough to lose the specific rule | **48.6%** | **95.0%** | **84.9%** |

Share of tests with a specific rule in which it still fires:

| Variant | Windows | Linux | macOS |
| --- | --- | --- | --- |
| spaces | 99.3% | 100% | 100% |
| dashes | 93.9% | — | — |
| rename | 91.2% | **13.3%** | **18.9%** |
| obfuscate the launcher | 89.6% | 91.7% | 96.2% |
| quotes | 84.4% | — | — |
| obfuscate PowerShell | 82.3% | — | — |
| **all** | **47.3%** | **3.3%** | **11.3%** |

Each variant on its own does little damage on Windows, but they add up: with all of them at once more than half is lost. On Linux and macOS copying the binary is enough, because rules can only look at the path.

Of the 409 specific rules that fire at least once, 26% keep firing with all variants in all their tests. What sets them apart is the field they check: 63% of those that hold up use `OriginalFileName`, against 27% of those that always fail. The PowerShell script block also helps against the encoded command line, but not against the backtick.

**The disguise gives itself away on Windows.** With all variants, 77% of the Windows tests that triggered some rule still trigger one, and in 262 only through rules that did not fire on the original: the encoded PowerShell command line and the binary whose name differs from its internal name. On Linux and macOS this does not happen (5 tests and none).

**Manual review.** Of the 20 losses, 15 are valid, 2 doubtful (we did not check that `odbcconf` accepts the quoted switch or that DISM accepts dashes) and 3 are generator artifacts: a backtick inside a quoted path, quotes that split a string with escaped quotes, and a child process launched from a variable the generator does not resolve. The losses in the table may be overestimated by up to a quarter.

## 4.2 Thresholds: what the attacker counts (Q2)

| Key of the 415 threshold rules | Rules | % |
| --- | --- | --- |
| Acting identity | 121 | 29.2% |
| Source and target together | 82 | 19.8% |
| Network source | 78 | 18.8% |
| Host where the action happens | 53 | 12.8% |
| **Multipliable by the attacker** | **334** | **80.5%** |
| Attacked target or resource | 33 | 8.0% |
| Risk object (alert aggregation) | 14 | 3.4% |
| No key | 7 | 1.7% |
| Others | 27 | 6.5% |

The median threshold is 5 (quartiles 2 and 20), and 5.5% of rules alert from the first action. In the 334 multipliable rules, this is what it takes for no part to reach the threshold:

| Campaign actions | Agents (median) | Escapes with 5 agents | With 20 | With 100 |
| --- | --- | --- | --- | --- |
| 10 | 2 | 78.7% | 95.2% | 95.2% |
| 100 | 20 | 24.3% | 54.2% | 95.2% |
| 1,000 | 200 | 3.0% | 10.5% | 34.7% |

4.8% cannot be evaded by splitting, because they alert from the first action. With 10 actions, a single agent already stays under the threshold in 35% of the rules.

The other side is **novelty rules**. 83% of Elastic's 257 `new_terms` rules key on an identity, source or host of the attacker, and there splitting makes things worse for them: each agent with a new address or identity is a new value. Only a swarm that reuses identities and sources already seen evades them. The same holds for rules that count distinct sources against a single target, such as password spraying against one account.

**Manual review.** In the two batches the classifier got the class right in 15 of 20, and whether the key belongs to the attacker in 16 and 18 of 20. We fixed the errors of the first batch before the second, and those of the second afterwards (three field names). The remaining errors went almost always towards "others", that is, towards underestimating multipliable keys.

## 4.3 What rules look at (Q3)

| Domain | Sigma (3,807) | ESCU (2,162) | Elastic (2,351) | Total (8,320) |
| --- | --- | --- | --- | --- |
| Endpoint (processes, files, registry) | 84.6% | 71.5% | 49.2% | **71.2%** |
| Cloud | 3.6% | 10.0% | 19.7% | 9.8% |
| Identity | 3.1% | 5.2% | 9.4% | 5.4% |
| Network | 3.5% | 4.0% | 3.1% | 3.5% |
| SaaS | 1.3% | 3.0% | 5.1% | 2.8% |
| Web | 2.4% | 4.6% | — | 2.3% |
| **AI services and agents** | **0.1%** | **1.7%** | **7.2%** | **2.5%** |

Seven in ten rules need endpoint telemetry. An agent working with a stolen token through the APIs of the cloud, SaaS or AI services faces about one in five.

The 207 AI rules are new and almost all from a single project: 10 are from 2024, 30 from 2025 and 167 from 2026, and 169 are Elastic's. They look at the use of the services (model invocations from many countries, content filters disabled, API keys created, conversations containing credentials, prompt injection detected by the platform itself) more than at the activity of an attacking agent.

**ATLAS.** 139 rules cite ATLAS techniques (138 of them Elastic's). They cover 38 of the 101 top-level techniques (37.6%); the most cited are valid accounts, AI agent tool invocation, prompt injection and jailbreak. No rule cites reconnaissance (8), resource development (13) or AI attack staging (6) techniques, which mostly happen outside the victim's network. Of the 73 techniques with no ATT&CK equivalent, which are what is specific to ATLAS, 30 have some rule. Two cited identifiers are not yet in version 5.6.0.

# 5. Implications for detecting an adversary who uses agents

1. **Detect on fields the attacker does not control.** Rules that hold up check the binary's internal name and the script block, not the literal command line. On Linux and macOS a file identity (hash, signature, inode) is needed, which Sigma does not collect in process creation.
2. **Detect the disguise.** On Windows, obfuscation itself is a strong signal: encoded PowerShell, binaries whose name differs from the internal one, `cmd` escapes. An agent that varies to evade one rule falls into another if these rules exist.
3. **Count by target and by campaign, not by source.** Four in five threshold rules count by something a swarm multiplies. Aggregating by the attacked account, host or resource, grouping sources that behave alike and looking at novelty turns splitting into a signal instead of a hiding place (Javed and Paxson, 2013).
4. **Take detection to where the agent works.** With 71% of rules on the endpoint, public detection sees little of what an agent does with a token. Audit logs from the cloud, SaaS and AI services (including the tool calls of one's own agents) are the missing telemetry, and the rules that exist for them are less than a year old.

# 6. Limitations

- **Synthetic events.** We did not run the tests. Real events carry fields we do not generate (hash, signature, real user, deeper process relationships), and some commands do not launch the processes we assume. The review found 15% artifacts and 10% doubtful cases.
- **Public rules only.** Commercial EDRs also detect by behaviour, by models and by unpublished rules of their own. This note measures the public detection that SIEMs use and that many SOCs reuse, not that of a product.
- **Limited variants.** An agent can do much more (other binaries, other APIs, its own code). The seven variants are a floor, not a ceiling.
- **Own evaluator.** It implements the subset of Sigma those rules use; it leaves out correlations and network modifiers.
- **Ideal splitting.** The Q2 calculation assumes the attacker obtains k identities, addresses or hosts and splits evenly within the same window. It does not measure what those k entities cost, which is very different for addresses (cheap) than for compromised identities or hosts.
- **Classification by field names.** The key and the domain are inferred from field names and the rule path; the review estimates an error of 10% to 20%.
- **ATLAS by tags.** We only count rules that cite ATLAS; others may cover a technique without saying so.

# 7. Conclusions

Public detection falls short against a swarm of agents in three places. Process rules depend on literal text: on Windows they withstand one variant but not several combined, and on Linux and macOS they do not even withstand copying the binary. Threshold rules almost always count by an entity the attacker multiplies, and some twenty agents are enough to hide 100 actions from half of them. And seven in ten rules look at the endpoint, while an agent with a token may never touch it. What holds up best already exists: rules on the internal name and the script block, rules that give the disguise away, novelty rules and aggregations by target. What is missing is taking them to the cloud, SaaS and AI services, where rules are few and recent.

# Reproducibility

`experimento/reproducir.sh` downloads the pinned sources (about 80 MB in `experimento/datos/`, outside the repository) with `descargar.sh`, generates the events and evaluates the rules with `parte1.py` (which uses `atomicos.py` and `sigma_eval.py`), checks with `muestra.py` that the reviewed samples come out the same, and regenerates `resultados.json` with `analisis.py` (which uses `umbrales.py` and `cobertura.py`). It takes about 5 minutes and needs Python 3.11 or later with PyYAML, and git 2.36 or later. The manual review is in `muestra_perdidas_revisada.csv` and `muestra_umbrales_revisada.csv`. No test or attack is run: only the text of the tests and rules is read.

# Use of AI

The experiment code and the draft of the note were written with the help of an AI assistant (Claude). The author reviewed the method, the figures and the text, and is responsible for the content.

# References

- Anthropic (2025). *Disrupting the first reported AI-orchestrated cyber espionage campaign*. November 2025. https://www.anthropic.com/news/disrupting-AI-espionage
- Díaz Evans, J. (2026). Does each sector have its own detection gaps? Coverage of 7,028 public rules over the techniques of the ATT&CK groups that target each sector. Note 2026-009. https://doi.org/10.5281/zenodo.25287488
- Elastic (2026). *detection-rules*. https://github.com/elastic/detection-rules
- Fang, R., Bindu, R., Gupta, A., Zhan, Q. and Kang, D. (2024). LLM agents can autonomously hack websites. arXiv:2402.06664.
- Javed, M. and Paxson, V. (2013). Detecting stealthy, distributed SSH brute-forcing. *ACM CCS 2013*.
- MITRE (2026). *ATLAS: Adversarial Threat Landscape for Artificial-Intelligence Systems*, version 5.6.0. https://github.com/mitre-atlas/atlas-data
- Red Canary (2026). *Atomic Red Team*. https://github.com/redcanaryco/atomic-red-team
- SigmaHQ (2026). *Sigma rules*. https://github.com/SigmaHQ/sigma
- Splunk (2026). *Enterprise Security Content Update (security_content)*. https://github.com/splunk/security_content
- Zhu, Y., Kellermann, A., Gupta, A., Li, P., Fang, R., Bindu, R. and Kang, D. (2024). Teams of LLM agents can exploit zero-day vulnerabilities. arXiv:2406.01637.
