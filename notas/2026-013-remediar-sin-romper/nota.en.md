---
title: "Closing without breaking: how much autonomy vulnerability remediation can take on servers, endpoints, cloud and OT"
author: "Javier Díaz Evans"
date: "2026-12-24"
lang: en
abstract: |
  Automating the closure of vulnerabilities looks like the easy part of autonomous security: the fix already exists and only has to be applied. In practice, what holds autonomy back is the fear of breaking operations, and that fear is well founded. This note uses public data to measure three sources of that risk and simulates how to spread it. In Debian's security advisories from 2016 to 2026, 2.3% of stable-release advisories (77 of 3,296) and 3.4% of long-term-support advisories (151 of 4,507) later needed a "regression update". The fix arrived after a median of 7 and 8 days, and 10% took more than 31 and 88 days. For network servers the rate rises to 5–6%. In CISA's 2,862 industrial control system advisories from 2020 to 2026, 28% of affected products have no patch for all their vulnerabilities, and the share has grown from 13–17% (2020–2022) to 46% (2026). What is recommended instead is mostly restricting network access. Across ComplianceAsCode's 1,421 automated configuration remediations (excluding SELinux booleans), their authors declare 26% as medium or high disruption or as requiring a reboot, and disabling a service is the most delicate strategy (38% medium disruption). A simulation with those rates shows that ring deployment costs about 2.3 more days of exposure per host and patch than deploying everywhere at once, but cuts broken host-days by a factor of 6 to 77. Waiting seven days for others to test is worse on both counts. A random ring lets through regressions that break only one uncommon configuration. A ring 0 with one host per configuration stops them, provided the fleet has a fast health signal. In OT, with monthly windows, rings push exposure to 66–87 days: there, reasonable autonomy lies in compensating controls at the network boundary, not in the patch. We propose a protocol that decides what runs on its own, what runs in rings with an automatic brake, and what is only proposed.
---

# 1. Introduction and questions

An exposure management program finds more vulnerabilities than a human team can close. The natural answer is to automate the closure: apply the patch, change the configuration or, if there is no patch, put a compensating control in place. The technology has existed for years (patch managers, Ansible, cloud policy as code). What does not exist is the trust of operations teams, because every change to a live system can break it. Google's SRE book estimates that roughly 70% of outages are due to changes in a live system (Beyer et al., 2016). The worldwide outage of July 2024, when a content update for a security agent left about 8.5 million Windows devices unusable (Weston, 2024; CrowdStrike, 2024), showed that a change made for security, pushed to the whole fleet at once, can itself become the incident.

The tension runs both ways. If closure waits for someone to approve and schedule it, exposure lasts for weeks. If it is automated without a brake, a regression reaches the whole fleet before anyone notices. This note uses public data to measure how much risk of breakage each kind of closure carries and how to spread it across environments. It answers four questions:

1. **Patches.** How often does a security patch break something badly enough that another patch has to be published, and how long does the fix take?
2. **OT.** In industrial systems, how many vulnerabilities have no patch, and what is recommended instead?
3. **Configuration.** How disruptive do their own authors say automated configuration fixes are?
4. **Strategy.** With those rates, how do deploying at once, waiting and deploying in rings compare, in days of exposure and in broken hosts, on own servers, endpoints, cloud and OT?

# 2. Related work

NIST's patch management guide (Souppaya and Scarfone, 2022, SP 800-40 Rev. 4) treats patching as planned preventive maintenance, by groups of assets with their own schedule, and considers mitigating the risk when patching is not possible. The OT security guide (Stouffer et al., 2023, SP 800-82 Rev. 3) and the technical report IEC TR 62443-2-3 (2015) add what is specific to industry: the control system vendor has to validate the patch, it is installed during scheduled outages, and meanwhile the zone is protected with network controls. Google's SRE workbook (Beyer et al., 2018) describes ring deployment with canaries as the reference practice for production changes.

On when to apply a patch, Beattie et al. (2002) studied how many security patches were withdrawn or corrected after release, and concluded that waiting about 10 or 30 days after release balanced the risk of a bad patch against the risk of exposure. That recommendation predates exploitation within days and ring deployments, and the simulation in this note revisits it. Tiered autonomy, with statistical evidence before each level is granted, is the subject of note 2026-010 in this series. Prioritization by known exploitation (KEV, EPSS) is the subject of 2026-011, and "not measurable" as an explicit tool state, of 2026-012. We know of no work that measures, together, the regression rate of a distribution's patches, the lack of patches in OT and the declared disruption of configuration remediations in order to derive an autonomy protocol per environment.

# 3. Method

## 3.1 Regressions in Debian patches

The Debian security team publishes each advisory in `data/DSA/list` (stable release) and `data/DLA/list` (long-term support, LTS) of its public repository (commit 3ff14e7). Each advisory has a number and a revision: DSA-6727-1 is the security advisory and DSA-6727-2, if it exists, a revision. We take as base advisories the -1 revisions titled "security update" from 2016 to 2026. We count a regression when a later revision of the same number has "regression" in its title, and measure the days between the base advisory and the first regression. We group packages by function (browsers, kernel, cryptography, network servers, base system) with a list of prefixes that is in the code.

## 3.2 Industrial advisories without a patch

CISA publishes its industrial control system (ICS) advisories in CSAF format in a public repository (commit e3f8515). We use the 2,862 TLP:WHITE advisories from 2020 to 2026. The unit is the affected product within an advisory, counted once even if the advisory lists hundreds of CVEs, because some vendors group all the vulnerabilities of a device's third-party components in one advisory. A product **has a patch** if, for all its vulnerabilities, there is a `vendor_fix` remediation or a `mitigation` that asks to install a specific version (for example "update to version 3.2" or "implement release 5.35.2"), because some advisories classify the update that way. If any vulnerability is left with only `none_available`, `no_fix_planned` or generic mitigations, the product **has no patch**. In advisories with at least one unpatched product, we use regular expressions to classify the mitigation text into seven families of compensating control. We checked 14 random products by hand (8 unpatched and 6 patched through a mitigation): 13 were classified correctly, and the error was an advisory that said "corrected in Version 14.3" without an install verb.

## 3.3 Declared disruption of configuration remediations

ComplianceAsCode (the SCAP Security Guide project, commit d03edcc) maintains more than two thousand secure configuration rules for Linux, many with automated remediation in Ansible or Bash. Each remediation declares in its header whether it requires a reboot (`reboot`), its strategy (`restrict`, `configure`, `enable`, `disable`), its complexity and its disruption (`low`, `medium`, `high`), either its own or inherited from the template that generates it. We count per rule. We exclude the kernel build configuration rules, which are not applied at runtime, and give the figures without the 296 SELinux booleans, which are near-identical rules that would weigh too much.

## 3.4 Simulation of deployment strategies

We simulate 100,000 patches per environment and strategy (seed 20261224, standard library only). A patch is bad at the rate measured for Debian stable (2.34%), and its fix arrives after a number of days drawn from the distribution measured in §3.1. The fleet has 20 configurations of unequal size, following a Zipf distribution: a few dominate and there is a long tail. A bad patch breaks each configuration with probability *q*, and at least one. We try *q* = 0 (it breaks a single configuration, the hardest case to see), 0.2 and 1 (it breaks everything). A broken host is noticed each day with a probability that depends on the environment. Once noticed, deployment stops and what was deployed is rolled back. When the fix arrives, the remaining hosts get the good version.

| Environment | Hosts | Daily detection of a broken host | Rollback | When it can be changed |
| --- | --- | --- | --- | --- |
| own servers | 400 | 0.8 | 12 h | any day |
| endpoints | 2,000 | 0.3 | 1 day | any day |
| immutable cloud | 200 | 0.95 | ~1 h | any day |
| OT | 60 | 0.5 | 3 days | window every 30 days |

The strategies are: everything on day 0; wait 7 days and deploy everything; rings of 1, 10, 50 and 100% with one day between them; rings of 5, 25 and 100% with two days; and stratified rings, like the first but with a ring 0 that holds one host of each configuration. In OT we do not try stratified rings, because 20 hosts would be a third of the fleet. We measure the days of exposure per host and patch (without the security fix, either not installed or rolled back), the broken host-days per 100 patches and 1,000 hosts, and the share of bad patches that reach more than 10% of the fleet.

# 4. Results

## 4.1 One patch in 30 to 40 needs another

| | Base advisories | With regression | Median (days) | p75 | p90 | Fixed in ≤ 7 days | in ≤ 30 days |
| --- | --- | --- | --- | --- | --- | --- | --- |
| DSA (stable) | 3,296 | 77 (2.3%) | 7 | 14 | 31 | 51% | 90% |
| DLA (LTS) | 4,507 | 151 (3.4%) | 8 | 24 | 88 | 49% | 79% |

The rate depends on what is patched. Network servers (Apache, nginx, BIND, Samba, Postfix, Dovecot…) reach 5.7% in stable and 5.2% in LTS. Browsers, which are updated to whole new versions after extensive prior testing, 1.2% and 1.0%. The kernel, 2.9% and 1.8%. Cryptography and TLS, 2.0% and 6.2%. In other words, what produces the most regressions is precisely what serves others: a change to a network server breaks its clients, which are not on the same host.

Two caveats. First, this is a lower bound: it only counts the regressions Debian published as a revision of the same advisory; those fixed in a minor update or under another advisory do not appear. Second, volume is growing: 641 stable advisories were published in 2026, 2.4 times the 2016–2025 average. At a similar rate, that means more regressions in absolute numbers, even though the 2026 rate (1.7%) is below the average.

## 4.2 In OT, almost half of 2026's products have no patch

Of 22,646 affected products in 2,862 advisories, 6,413 (28%) have no patch for all their vulnerabilities. 29% of advisories (836) have at least one such product. The trend is clear:

| Year | 2020 | 2021 | 2022 | 2023 | 2024 | 2025 | 2026 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Products | 1,675 | 1,971 | 4,048 | 3,293 | 3,663 | 3,888 | 4,108 |
| No patch | 15% | 13% | 17% | 34% | 20% | 38% | 46% |

Siemens accounts for 61% of products (13,780) and has 26% without a patch. Mitsubishi Electric, which appears under two names, adds up to 2,257 products with 55% without a patch. Part of the rise is due to how advisories are written (more advisories on third-party components with an explicit `none_available`), but the operational conclusion does not change: in OT, for almost a third of vulnerabilities, closure cannot be a patch.

What is recommended instead, in advisories with at least one unpatched product:

| Compensating control | Advisories mentioning it |
| --- | --- |
| restrict access (firewall, access lists, trusted personnel or networks only) | 31% |
| disable the function or port | 15% |
| credentials and authentication | 12% |
| VPN or controlled remote access | 11% |
| segment or isolate | 9% |
| physical protection | 8% |
| monitor logs | 4% |

8% of those advisories (68) carry no mitigation text of their own, only CISA's general recommendations. And when there is a patch, 5.9% ask the user to contact the vendor to get it: it cannot be downloaded and therefore cannot be automated.

## 4.3 One configuration fix in four is disruptive, according to its authors

| | All | Without SELinux booleans |
| --- | --- | --- |
| Rules | 2,080 | 1,784 |
| With automated remediation | 1,717 (83%) | 1,421 (80%) |
| Low / medium / high disruption | 85 / 13 / 2% | 82 / 15 / 2.5% |
| Requires reboot | 13% | 16% |
| Medium or high disruption, or reboot | 22% | 26% |

Strategy matters more than topic. Restricting (permissions, owners, stricter parameters) has 5.5% medium or high disruption. Configuring, 16%. Disabling a service or module, 38%, the most delicate strategy. There are two things this measure does not say. "Disruption" is declared by whoever writes the rule, with the operating system in mind, not the application running on top of it: disabling a service may be trivial for the system and break the business. And one rule in five has no automated remediation: its closure is necessarily a ticket.

## 4.4 Rings: a few more days of exposure, far fewer broken hosts

Days of exposure per host and patch (the same for any *q*, to within tenths) and broken host-days per 100 patches and 1,000 hosts, on own servers:

| Strategy | Exposure (days) | Broken, *q* = 0 | *q* = 0.2 | *q* = 1 | Bad patch on > 10% of fleet (*q* = 0) |
| --- | --- | --- | --- | --- | --- |
| everything on day 0 | 0.3 | 60 | 230 | 1,169 | 99% |
| wait 7 days | 7.2 | 33 | 119 | 575 | 49% |
| rings 1-10-50-100 | 2.6 | 10 | 14 | 15 | 26% |
| rings 5-25-100 | 3.6 | 9 | 17 | 63 | 37% |
| stratified rings | 2.6 | 7 | 15 | 61 | 1.8% |

Three results repeat across the four environments.

**Rings buy stability with little exposure.** Compared with deploying everything on day 0, they cost about 2.3 more days of exposure per host and patch, and cut broken host-days by a factor of 6 (if the bad patch breaks a single configuration) to 77 (if it breaks everything). On endpoints, the reduction ranges from 10 to 85 times. In the cloud, from 2 to 24 times, because there rolling back is almost free and deploying at once already breaks little.

**Waiting seven days is the worst option.** It exposes for 7.2 days, almost three times as long as rings, and leaves half of the breakage, because half of the fixes take more than seven days. Beattie et al.'s (2002) advice to wait made sense without rings or health signals. With them, waiting is only reasonable where there is no way to know whether something broke.

**A random canary does not see the rare.** When the bad patch breaks only one configuration, a randomly chosen 1% ring rarely includes it, and the patch reaches more than 10% of the fleet in 26% of cases on servers, 13% on endpoints and 39% in the cloud. A ring 0 with one host of each configuration brings this down to 1.8% on servers and 0% in the cloud. On endpoints it only drops to 8.9%, because there a broken host is noticed late (daily detection of 0.3) and the ring moves on before anyone reports it. Stratification only helps when paired with a fast health signal.

**In OT, rings do not fit.** With a window every 30 days, deploying everything in the next window leaves 15 days of exposure on average and deploying in rings between 66 and 87, because each ring waits for its window. Deploying at once in the window breaks between 8 and 41 times more than rings. Neither option is acceptable for an exploited vulnerability, and for 28% of products there is not even a patch. In OT, fast closure has to be something else: a compensating control that does not touch the process equipment.

# 5. Protocol: what runs on its own, what runs in rings, and what is only proposed

The useful question is not "do we automate closure?" but what properties each change and each environment have. We propose deciding the level of autonomy with four questions, in this order:

1. **Can it be rolled back, and how fast?** If rolling back takes minutes (immutable cloud, a network rule change), the change can run on its own. If it takes days or an outage (firmware, OT), it is only proposed.
2. **Is there a health signal?** If nobody finds out that a host broke (a service without a probe, endpoints without crash telemetry), rings are theater, because the brake is never pulled. Without a health signal, the change does not run on its own, and the first thing to build is the signal.
3. **How many configurations does it touch?** Ring 0 holds one host of each configuration (image, application version, role), not a random percentage. A configuration that is not in ring 0 is not deployed automatically.
4. **How urgent is it?** For a vulnerability in KEV that is exposed to the Internet, the waits between rings are shortened (hours, not days), but ring 0 is not skipped. The 2.3 days between rings and deploying at once are the exposure being negotiated, and only in that case is it worth compressing.

Applied to the environments:

| Environment | Patch | Configuration change | Compensating control |
| --- | --- | --- | --- |
| immutable cloud | on its own, in rings stratified by image; automatic rollback | on its own, if the policy rule declares low disruption | on its own, with an expiry date |
| own servers | on its own, in rings stratified by role; brake on a health probe; those needing a reboot, in a window | restrict and configure with low disruption: on its own, in rings. Disable or reboot: proposed, with a date | on its own at the network (firewall, segmentation), with an expiry date |
| endpoints | on its own, in rings with longer waits or with crash telemetry that speeds up detection | on its own, in rings | on its own, with an expiry date |
| OT | proposed; installed in the window, with vendor validation | proposed | at the zone boundary (IT/OT conduit), first in observation mode and then enforced, without touching the process equipment |

Five rules complete the protocol:

- **A closure is verified.** The change counts as closed when an independent measurement (rescan, version query) confirms it. A rollback reopens the finding, with its reason.
- **Every compensating control expires.** It has an owner and a date, and is removed when the patch arrives. Otherwise the temporary mitigation becomes a configuration nobody understands.
- **The first mode is observation.** A new network rule in OT is first applied in logging mode, to see what it would have blocked, and only then in blocking mode. It is the equivalent of ring 0 for a control that does not admit canaries.
- **What has no automated remediation is a ticket.** The 20% of configuration rules and the 5.9% of OT patches that require contacting the vendor cannot be closed automatically: they are proposed with the evidence and the deadline.
- **Autonomy is granted per class of change and earned with data.** A class of change moves from "proposed" to "runs in rings" when it accumulates enough verified closures without regression, using the sequential procedure of note 2026-010, and loses it if its rollback rate exceeds the threshold.

# 6. Limitations

- **Debian is not all infrastructure.** The regression rate of a Windows system, a firmware or a vendor package may be very different. Debian is one of the few sources that publishes its regressions systematically and openly, which is why we use it as a reference.
- **Lower bound.** We count the regressions Debian published as a revision of the advisory. Those fixed another way, or that nobody reported, are not included.
- **Keyword classification.** The ICS advisory classification is right in 13 of 14 hand-checked cases, a small sample. The compensating control percentages are a lower bound, because a mitigation may describe a control in words the expressions do not capture.
- **Declared, not measured, disruption.** ComplianceAsCode's disruption is estimated by whoever writes the rule, for the operating system and not for the applications.
- **Simulation.** Detection probabilities, rollback times, the configuration distribution and fleet sizes are assumptions, chosen to represent each environment. The absolute figures are not from any organization. What is stable when they vary is the ordering: rings versus all at once, waiting as a dominated option, stratification useful only with fast detection, and rings unworkable with monthly windows.
- **Exposure is not compromise.** We measure days without the fix, not attacks. What a day of exposure is worth depends on whether the vulnerability is exploited and whether the host is exposed, which is what the prioritization in note 2026-011 measures.

# 7. Conclusions

The fear of breaking operations is well founded: one patch in 30 to 40 from a mature distribution needs another patch, one automated configuration change in four is disruptive according to its authors, and in OT almost a third of vulnerabilities have no patch. But the answer is not to wait. Waiting a week exposes almost three times as long as deploying in rings and leaves half of the breakage. Rings, with a first ring that covers every configuration and a brake triggered by a health signal, cut broken hosts by up to two orders of magnitude in exchange for about two days of exposure. What decides how much autonomy a closure can take is whether it can be rolled back fast and whether anyone notices when it fails, not the severity of the vulnerability. In OT, where neither holds, autonomy lies at the network boundary and in controls that expire, and the patch is proposed.

# Erratum

The expression that recognizes a mitigation asking to install a version did not match "updating", "upgrading", "migrating" or "has released … version", and those products were counted as unpatched. Corrected, the share of unpatched products goes from 28.3% to 27.5%, the 2020–2022 share from 13–17% to 11–16% and the 2026 share from 46% to 45%. The conclusions do not change. Details in note 2026-014, §6.

# Reproducibility

`experimento/reproducir.sh` downloads the three sources at their pinned commits (`descargar.sh`, about 150 MB, only the paths used) and runs the four analyses: Debian regressions (`regresiones_debian.py`), ICS advisories (`avisos_ot.py`), ComplianceAsCode remediations (`remediaciones_cac.py`) and the simulation (`anillos.py`, seed 20261224). It uses only the Python 3.12 standard library and git, and takes about two minutes. A second run from scratch produced the same result files.

# Use of AI

The experiment code and the draft of the note were written with the help of an AI assistant (Claude). The author reviewed the method, the figures and the text, and is responsible for the content.

# References

- Beattie, S., Arnold, S., Cowan, C., Wagle, P., Wright, C. and Shostack, A. (2002). Timing the application of security patches for optimal uptime. *16th Systems Administration Conference (LISA '02)*, USENIX.
- Beyer, B., Jones, C., Petoff, J. and Murphy, N. R. (eds.) (2016). *Site Reliability Engineering: How Google Runs Production Systems*. O'Reilly.
- Beyer, B., Murphy, N. R., Rensin, D. K., Kawahara, K. and Thorne, S. (eds.) (2018). *The Site Reliability Workbook*. O'Reilly. Chapter 16, "Canarying releases".
- CISA (2026). *CSAF advisories* (ICS advisories, TLP:WHITE). https://github.com/cisagov/CSAF
- ComplianceAsCode (2026). *SCAP Security Guide / content*. https://github.com/ComplianceAsCode/content
- CrowdStrike (2024). *Channel File 291 incident: root cause analysis*. 6 August 2024.
- Debian Security Team (2026). *Debian security tracker* (data/DSA/list, data/DLA/list). https://salsa.debian.org/security-tracker-team/security-tracker
- Díaz Evans, J. (2026). Verifiable autonomy (note 2026-010). https://doi.org/10.5281/zenodo.25480035
- Díaz Evans, J. (2026). EPSS versus KEV (note 2026-011). https://doi.org/10.5281/zenodo.25528782
- Díaz Evans, J. (2026). When failure looks like "nothing found" (note 2026-012). https://doi.org/10.5281/zenodo.25576078
- IEC (2015). *IEC TR 62443-2-3: Security for industrial automation and control systems — Part 2-3: Patch management in the IACS environment*.
- Souppaya, M. and Scarfone, K. (2022). *Guide to Enterprise Patch Management Planning: Preventive Maintenance for Technology*. NIST SP 800-40 Rev. 4.
- Stouffer, K., Pease, M., Tang, C., Zimmerman, T., Pillitteri, V., Lightman, S., Hahn, A., Saravia, S., Sherule, A. and Thompson, M. (2023). *Guide to Operational Technology (OT) Security*. NIST SP 800-82 Rev. 3.
- Weston, D. (2024). Helping our customers through the CrowdStrike outage. Microsoft, 20 July 2024.
