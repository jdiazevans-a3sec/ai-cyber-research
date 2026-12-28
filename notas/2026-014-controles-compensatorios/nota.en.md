---
title: "Do they cut the attack vector or only appear to? The compensating controls vendors publish, in industrial systems and in IT"
author: "Javier Díaz Evans"
date: "2026-12-28"
lang: en
abstract: |
  When a vulnerability has no patch, the usual advice is a compensating control: segment, filter a port, disable a function. Note 2026-013 proposed that, in OT, fast and autonomous protection should come from such controls. This note checks whether the published ones are fit for that. We use CISA's 2,862 industrial control system advisories from 2020 to 2026 (CSAF) and keep the vulnerabilities that have at least one product without a patch: 993 cases in 764 advisories from 259 vendors. We separate the vendor's text from CISA's general recommendations, discard sentences that are repeated from advisory to advisory and, for each case, check whether what remains cuts the attack vector declared by its own CVSS score. Only 41% of cases include a control that does: 13% disable the vulnerable function or port and 28% restrict access along the vector's path. Another 12% recommend concrete controls, but for a different vector, such as a firewall for a vulnerability that is exploited locally. 44% include no concrete control at all: the vendor did not respond and all that is left is to contact them (18%), the text points to another document or gives general advice (17%), there is no text (8%) or the product is end of life (2%). Only 14% of cases include a control that cuts the vector and also names the port or protocol, which is the minimum needed to write the rule without interpreting the text. And the temporary lasts: at the cut-off date, the median case had been without a patch for 919 days, and 43% for more than three years. Among exploited vulnerabilities (KEV catalog) that appear without a patch, only 5 of 14 cases include a control that cuts the vector. Part B repeats the measurement in IT with the advisories of Microsoft (12,606 CVEs), Red Hat (35,046 CVEs) and Cisco (1,917 advisories) from 2020 to 2026. There the patch almost always exists (only 0.6% of Microsoft CVEs and 4% of Cisco advisories ship without one), so almost nobody publishes a control for the bridge until patching. We estimate that a published measure cuts the vector in 1% of Microsoft CVEs, 13% of Cisco advisories and 19% of Red Hat CVEs. Among those already exploited, in 9%, 34% and 51%. Cisco writes "there are no workarounds" in 84% of its advisories. Red Hat is the exception: half of the CVEs that affect it remain unpatched in every product, mostly because they are out of support or pending, and one in five includes a concrete measure. We conclude that a product that applies compensating controls autonomously cannot read them from advisories: it has to maintain its own catalog by vector, with proof that the control cuts, its expiry and its rollback. We include an erratum for note 2026-013.
---

# 1. Introduction and questions

A compensating control is what goes in place of the patch when the patch does not exist, cannot be installed yet or is too risky. In IT it is a stopgap for a few days. In industrial systems (OT) it is the norm: note 2026-013 measured that 28% of the products in CISA's industrial advisories have no patch for all of their vulnerabilities, that the share grows every year, and that monthly maintenance windows mean that even an existing patch takes months to arrive. Its conclusion was that, in OT, reasonable autonomy lies in controls at the network boundary, not in the patch.

That conclusion takes for granted that the control applied works. A compensating control that does not cut the vector through which the vulnerability is exploited gives a feeling of closure without closing anything. PCI DSS demands this explicitly: a compensating control must meet "the intent and rigor" of the original requirement and address the risk it covered (PCI SSC, 2022, Appendix B). If the control is chosen automatically, the demand is higher, because nobody looks at it before it is applied.

There are four questions:

- **Q1.** When an industrial advisory has no patch, which control does the vendor recommend, and is it concrete or generic?
- **Q2.** Does that control cut the attack vector declared by the advisory itself?
- **Q3.** Can it be applied without interpreting the text, that is, does it name the port, protocol or function?
- **Q4.** How long does the control have to last, and what about vulnerabilities that are already exploited?
- **Q5.** Does anything change in IT (Windows, Linux, applications and network), where there is almost always a patch? This is Part B (§5).

# 2. Background

CISA's advisories in CSAF 2.0 format (OASIS, 2022) classify each remediation into a category: `vendor_fix` (patch), `mitigation` and `workaround` (measures without a patch), `none_available` and `no_fix_planned`. Each advisory also carries a section of CISA recommended practices (minimize Internet exposure, place control systems behind firewalls, use VPNs for remote access) that is nearly identical in all of them. Each vulnerability carries its CVSS v3.1 vector (FIRST, 2019), which says how the attacker gets in: over the network (`AV:N`), the adjacent network (`AV:A`), locally (`AV:L`) or with physical access (`AV:P`), and whether a user has to do something (`UI:R`), such as opening a file.

NIST SP 800-40 Rev. 4 (Souppaya and Scarfone, 2022) and SP 800-82 Rev. 3 (Stouffer et al., 2023) accept mitigating when patching is not possible, and IEC 62443-3-3 provides for compensating countermeasures when a component does not meet a security requirement. None of these documents says how to check that the mitigation cuts the vector. We know of no study that measures, over the corpus of advisories, whether the published mitigations do.

# 3. Method

## 3.1 Data and unit

We use the 2,862 TLP:WHITE advisories from 2020 to 2026 in CISA's CSAF repository, at the same commit as note 2026-013 (e3f8515), and CISA's KEV catalog of 18 December 2026 (commit b1ef003 of cisagov/kev-data, the one used in note 2026-011). A vulnerability is included if some affected product has no `vendor_fix` and no mitigation asking to install a specific version.

Some vendors group dozens or hundreds of CVEs from third-party components (kernel, libraries) in one advisory and give them the same mitigation text. So that they do not weigh hundreds of times, the unit is the **case**: one advisory, one vector (AV and UI) and one set of mitigation texts. This leaves 993 cases in 764 advisories from 259 vendors.

## 3.2 Which text counts

We take the vendor's text: the vulnerability's `mitigation` and `workaround` remediations and the document notes titled "Workarounds" or "Mitigating factors", where some vendors put their measures. CISA's general practices are left out. We split the text into sentences and mark as **generic** a sentence that appears in advisories from three or more vendors, or in ten or more advisories without naming a port or protocol. This discards the formulas each vendor repeats in all its advisories ("apply defense-in-depth", "do not click web links in emails"), but not "Limit access to port 102/tcp to trusted users", which is repeated because many products speak the same protocol. Of 9,224 distinct sentences, 58 are generic, but they appear in many cases.

## 3.3 Levels

We search the non-generic sentences for seven control families with regular expressions (network, trusted files, local access, credentials, physical, monitoring and disabling). Each case is assigned one level, in this order:

| Level | Criterion |
| --- | --- |
| **removes** | disables or removes the vulnerable function, service, port or interface |
| **cuts the vector** | control from the family that matches its vector: `AV:N` or `AV:A`, network control (segment, filter, restrict by IP, VPN); `AV:L` with `UI:R`, trusted files or inputs; `AV:L` without interaction, local access, privileges or credentials; `AV:P`, physical access |
| **other vector** | concrete controls, but from another family |
| no text | the vendor gives no measure |
| partial patch | the text mentions a version or update already released (a leftover of the selection) |
| replace | end of life or replace the product |
| contact only | only refers to the vendor, or says it did not respond to CISA |
| no concrete control | the rest: refers to another document, general advice |

The first two levels are the ones that **close**: they remove the surface or cut the attacker's path. We also flag whether the control's text names a port or protocol (`102/tcp`, `Modbus`, `HTTP`…), the minimum needed to write a rule without interpreting.

## 3.4 Manual review

We tuned the expressions on a first sample of 40 random cases. On a second sample of 40 (seed 14), labeled by hand by the author before seeing the automatic level, the exact level matches in 27 of 40 cases. Grouped into closes, other vector, no concrete control and patch, it matches in 32 of 40, and the proportions are similar: 18 cases close according to the machine and 18 according to the person, and 16 versus 15 have no concrete control. The figures in this note should therefore be read as proportions of the corpus, not as the level of a specific advisory. The labels are in `experimento/muestra_revisada.csv`.

# 4. Results

## 4.1 What is recommended when there is no patch (Q1)

| Level | Cases | % |
| --- | --- | --- |
| removes | 126 | 12.7 |
| cuts the vector | 282 | 28.4 |
| other vector | 115 | 11.6 |
| contact only | 174 | 17.5 |
| no concrete control | 170 | 17.1 |
| no text | 76 | 7.7 |
| partial patch | 28 | 2.8 |
| replace | 22 | 2.2 |
| **total** | **993** | |

Four out of ten cases close. Slightly more than four out of ten include no concrete control. In 17.5% of cases, all the advisory says is that the vendor did not respond to CISA or that users should contact it. Among the cases that remove, 41% concern the web server, which in many controllers and gateways is optional and can be turned off without affecting the process.

## 4.2 Does it cut the vector? (Q2)

| Vector | Cases | Closes | Other vector | No concrete control | Partial patch |
| --- | --- | --- | --- | --- | --- |
| network (`AV:N`) | 624 | 44.1% | 9.5% | 44.4% | 2.1% |
| adjacent network (`AV:A`) | 106 | 27.4% | 8.5% | 56.6% | 7.5% |
| local (`AV:L`) | 215 | 41.9% | 16.7% | 39.1% | 2.3% |
| · with interaction (`UI:R`) | 99 | 40.4% | 14.1% | 41.4% | 4.0% |
| · without interaction (`UI:N`) | 116 | 43.1% | 19.0% | 37.1% | 0.9% |
| physical (`AV:P`) | 48 | 29.2% | 22.9% | 43.8% | 4.2% |
| **total** | 993 | 41.1% | 11.6% | 44.5% | 2.8% |

Adjacent-network vulnerabilities (Bluetooth, Wi-Fi, the same segment) are the worst covered: only 27% include a control that closes. Among local ones, 21.5% of cases recommend a network control. That control reduces who can reach the device, but does not stop exploitation by someone who already has a session or opens a crafted file. User interaction, which in OT usually means opening a project on the engineering workstation, has its own control ("only open projects from trusted sources") in 40% of cases. It is a control that depends on a person and that no tool can apply.

## 4.3 Can it be applied without interpreting? (Q3)

Of the 314 cases with a network control, 39.5% name the port or protocol. The rest say "restrict access to trusted networks" without saying to what. Over the total, only 14.4% of cases (143 of 993) include a control that closes and also names the port or protocol. That is the ceiling of what a tool could translate into a rule by reading the advisory. In the remaining 86%, someone has to decide which port to close, which function to remove or whether any measure exists.

## 4.4 The temporary stays (Q4)

| | p25 | Median | p75 | p90 | > 1 year | > 3 years |
| --- | --- | --- | --- | --- | --- | --- |
| Days without a patch at the cut-off date | 434 | 919 | 1,585 | 2,047 | 78% | 43% |

We count age from the advisory's first publication to 18 December 2026. It is an upper bound on the real wait, because a vendor may have released the patch without CISA updating the advisory. Even so, the median is over two and a half years. A compensating control in OT is not a bridge of days: it is often the protection for the rest of the device's life. Cases that close are not more recent than those that do not (median 996 and 831 days).

By publication year, the share that closes stays between 40 and 51% from 2020 to 2025 and drops to 28% in 2026. Part of that drop is recent advisories that do not yet have mitigation text, and we do not know how many will get one.

## 4.5 The exploited ones

Nine CVEs from the KEV catalog appear in 14 cases without a patch. Twelve of the 14 are network-based. Only 5 include a control that closes, such as an access list for the web interface or disabling the vulnerable function and blocking it at the firewall. Of the other nine, eight refer to the vendor, to another document or to general advice, or have no text, and one recommends a control for another vector. A vulnerability that is already exploited, on a device that will not be patched, is exactly where a compensating control should be best defined, and it is not.

# 5. Part B: IT (Windows, Linux, applications and network)

## 5.1 Sources and method

We repeat the measurement with three vendors that publish their advisories in a structured format, all from 2020 to 2026:

- **Microsoft** (Windows, Office, Exchange, SQL Server and the rest of its software): the MSRC's monthly CVRF documents. We count the CVEs whose CNA is Microsoft and remove cloud services that Microsoft fixes without customer action. This leaves 12,606 CVEs. The measures are in the *workaround* and *mitigation* remediations.
- **Red Hat** (RHEL and the applications it ships, from Apache to OpenShift): the CSAF VEX archive of 27 December 2026. We count the CVEs that affect some Red Hat product: 35,046.
- **Cisco** (network, security, collaboration and their applications): its 1,917 CSAF advisories. Cisco gives *workarounds* per advisory, so the unit is the advisory, with the vector of its most severe vulnerability.

We flag as exploited the CVEs in the KEV catalog, plus those Microsoft marks "Exploited: Yes" and the advisories where Cisco says it is aware of exploitation. We apply the same classification as in Part A, with generic sentences computed within each source, and add one level: the vendor **declares there is no measure** ("There are no workarounds that address this vulnerability").

In IT the automatic classification falls short. The texts are longer and name objects the expressions do not capture ("disable the HQC algorithm family", "no trapflags client excluded"). In a sample of 40 units with their own text (10 from Microsoft, 15 from Red Hat and 15 from Cisco), reviewed by hand, 36 close, versus 22 according to the expressions. So we use the expressions for what is robust, which is whether there is an own text or not, and estimate the share that closes by multiplying the share with own text by the closing rate in each source's manual sample: 9 of 10 for Microsoft, 14 of 15 for Red Hat and 13 of 15 for Cisco. The samples are small and the 95% intervals range from 60 to 99%. The figures in this section are therefore order-of-magnitude estimates.

## 5.2 Results

| | OT (Part A) | Microsoft | Red Hat | Cisco |
| --- | --- | --- | --- | --- |
| Units | 993 unpatched cases | 12,606 CVEs | 35,046 CVEs | 1,917 advisories |
| No patch in any product | (27.5% of products) | 0.6% | 48.9% | 4.3% |
| Vendor declares there is no measure | — | 0% | 27% | 84% |
| Includes its own measure | — | 1.6% | 20.3% | 15.5% |
| **Cuts the vector** (estimated) | **41%** | **1%** | **19%** | **13%** |
| Among unpatched | 41% | 0 of 72 | 14% | 16% |
| **Among exploited** | **5 of 14** | **9%** (213) | **51%** (126) | **34%** (59) |

In IT, the patch almost always ships with the advisory: only 0.6% of Microsoft CVEs and 4.3% of Cisco advisories ship without one. With the patch available, the compensating control is only needed for the bridge between publication and installation, which note 2026-013 measured in days with a ring deployment. And for that bridge almost nobody publishes anything. Microsoft includes a structured measure in 1.6% of its CVEs, and in 9.9% of the exploited ones. If we also count the advisory FAQs that talk about mitigating, disabling or blocking, it reaches 18.8% of the exploited ones, which still leaves eight out of ten without a measure published in the advisory. Cisco states explicitly that there is no *workaround* in 84% of its advisories. When it gives one, it is usually disabling a feature with the exact command ("no feature mpls oam", "no ip http server"), the easiest form to automate in the whole corpus.

Red Hat is different. Half of the CVEs that affect it have no patch in any product: 8,850 are pending, 7,570 affect only out-of-support versions and 718 will not be fixed. Red Hat writes its own measure in one out of five CVEs, and in more than half of the exploited ones. In 27% of CVEs it writes its formula saying that no mitigation meets its criteria.

The published measure names its object (command, registry key, module, port) in 0.3% of Microsoft CVEs, 3.1% of Red Hat CVEs and 6.6% of Cisco advisories. These figures come from the expressions and are a lower bound, because in the manual sample most of the measures that close name their object.

## 5.3 What changes compared with OT

In OT the problem is that there is no patch, and the published control closes in four out of ten cases. In IT the problem is the bridge: the patch exists, but it takes days to reach the whole fleet, and that is where an exploited vulnerability does damage. For that bridge the vendor publishes a control that closes in one out of ten exploited Microsoft CVEs, one out of three Cisco ones and half of Red Hat's. With Windows, the catalog of an autonomous remediation product has to be built almost entirely on its own, with registry keys, group policies, host firewall rules and disabling services. With Cisco and Red Hat one can start from what the vendor publishes, which usually includes the command when it exists, but it needs the same additions as in OT: the vector it cuts, proof that it cuts and rollback. And in Linux there is a second, permanent use, out-of-support versions, which resembles OT more than IT.

# 6. Implications for autonomous remediation

If fast protection in OT has to come from a compensating control applied autonomously, the advisory is not enough as a source. What is published closes in four out of ten cases and can be translated into a rule without interpretation in one out of seven. We propose that each control in an autonomous remediation catalog declare six things before it can be applied on its own:

1. **The vector it cuts.** The control is linked to the vulnerability's `AV` and `UI`. A network control is not valid for a local vulnerability, even if it reduces exposure.
2. **Its concrete object.** Port, protocol, service or configuration parameter, with the product and version where it applies. Without an object, the control cannot be applied without a person.
3. **Proof that it cuts.** A check after applying it: the port does not answer from outside the zone, the function reports disabled. It is the compensating-control equivalent of the rescan that confirms a patch (note 2026-013, §5).
4. **Observation mode.** A network rule is first applied in logging mode, to see what legitimate traffic it would have cut.
5. **Rollback.** How it is undone and how long it takes, and which signal triggers it.
6. **Expiry and review.** With medians of two and a half years without a patch, expiry cannot mean removing the control. It means reviewing it: checking that it is still applied, that it still cuts and that the patch has not appeared.

Anything outside the catalog is proposed to a person, with the evidence, and declared "no control" instead of being treated as mitigated. It is the same distinction between "empty" and "not measurable" as in note 2026-012, applied to closure: an exposure with no known control is not closed even if it has a ticket.

# 7. Erratum for note 2026-013

While reviewing the selection for this note we found an error in the expression note 2026-013 used to recognize a mitigation that asks to install a version. It looked for "update", "upgrade" or "migrate" followed by a word boundary, so it did not recognize "updating", "upgrading" or "migrating". It also did not recognize "has released … version". Those products were counted as unpatched. With the corrected expression (`fe_de_erratas_013.py`, which runs the original analysis changing only the expression):

| Figure in 2026-013 | Published | Corrected |
| --- | --- | --- |
| Products without a patch, 2020–2026 | 28% (28.3) | 28% (27.5) |
| Without a patch in 2020–2022 | 13–17% | 11–16% |
| Without a patch in 2026 | 46% | 45% |
| Advisories with some unpatched product | 29.2% | 26.7% |

The conclusions of 2026-013 do not change: the unpatched share stays around 28% and quadruples from 2021 to 2026.

# 8. Limitations

- **Keyword classification.** The exact level is right in 27 of 40 reviewed cases, and the grouped level in 32 of 40. The aggregate proportions match the manual ones, but the level of a specific advisory is not reliable. The manual labels are the author's, without a second reviewer.
- **"Cuts the vector" is a rule, not a test.** A network control is accepted for a network vulnerability even if it leaves inside the attacker who is already in the allowed zone. We measure whether the control points at the right path, not whether it closes it completely.
- **The vector of third-party components.** The CVSS score of a kernel CVE describes the kernel, not the device. On a controller, a "network" kernel vulnerability may in practice be local. Grouping by case reduces its weight but does not correct the vector.
- **Age as an upper bound.** We count from the advisory's first publication. A patch released by the vendor without an update to the advisory is not seen.
- **OT sources.** In Part A we use only CISA's industrial advisories, the most complete public source for OT, and not what each vendor documents in its own manuals.
- **IT: three vendors and an estimator with small samples.** Microsoft, Red Hat and Cisco are not all of IT, and the share that closes is estimated with 10 to 15 hand-reviewed cases per source. Microsoft also publishes measures in blog posts and support articles that are not in the CVRF, and Cisco gives *workarounds* per advisory rather than per vulnerability. The units (case, CVE, advisory) differ between sources, so the comparison holds as an order of magnitude.
- **Severity at Red Hat.** We do not split by severity, and Red Hat leaves unfixed in older versions mainly what it considers lower impact. The unpatched figure should not be read as "half of serious Linux vulnerabilities have no patch".

# 9. Conclusions

When an industrial system has no patch, the advisory recommends a control that cuts the attack vector in four out of ten cases, and one that can be applied without interpretation in one out of seven. In the rest, the control either does not exist, is a general formula, or protects along another path. And since the patch takes years to arrive, if it arrives at all, that control is the device's real protection. For a product to apply compensating controls on its own, it has to carry its own catalog: each control with the vector it cuts, its object, proof that it cuts, observation mode, rollback and periodic review. Anything not in the catalog is not treated as mitigated.

In IT the patch almost always exists and the gap is the bridge until it is installed. There, vendors publish even less: we estimate that a published measure cuts the vector in 1% of Microsoft CVEs, 13% of Cisco advisories and 19% of Red Hat CVEs, and among the exploited ones, 9%, 34% and 51%. The own catalog is needed in IT too, and for Windows it has to be built almost from scratch.

# Reproducibility

`experimento/reproducir.sh` downloads CISA's CSAF advisories at their pinned commit and the KEV catalog with its sha256 (`descargar.sh`, about 120 MB), and runs `compensatorios.py` and `fe_de_erratas_013.py`. It uses only the Python 3.12 standard library, git and curl, and takes less than a minute. The results are in `resultados.json` and `erratas_013.json`. The second hand-reviewed sample is in `muestra_revisada.csv`. Part B is downloaded and summarized by `descargar_ti.sh` (about 820 MB more, requires zstd), with `resumir_msrc.py`, `resumir_redhat.py` and `resumir_cisco.py`, and measured by `ti.py`, with the manual sample in `muestra_revisada_b.csv`. Its result is in `resultados_ti.json`. The MSRC and Cisco update their documents and Red Hat publishes a new archive every day, so we keep in `huellas/` and in `descargar_ti.sh` the sha256 fingerprints of what we used on 28 December 2026, and the script warns if anything has changed.

# Use of AI

The experiment code and the draft of the note were written with the help of an AI assistant (Claude). The author reviewed the method, the labels, the figures and the text, and is responsible for the content.

# References

- CISA (2026). *CSAF advisories* (ICS advisories, TLP:WHITE). https://github.com/cisagov/CSAF
- CISA (2026). *Known Exploited Vulnerabilities Catalog*. https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- Cisco (2026). *Cisco Security Advisories, CSAF*. https://www.cisco.com/.well-known/csaf/
- Díaz Evans, J. (2026). EPSS versus KEV (note 2026-011). https://doi.org/10.5281/zenodo.25528782
- Díaz Evans, J. (2026). When failure looks like "nothing found" (note 2026-012). https://doi.org/10.5281/zenodo.25576078
- Díaz Evans, J. (2026). Closing without breaking (note 2026-013). https://doi.org/10.5281/zenodo.25596383
- FIRST (2019). *Common Vulnerability Scoring System v3.1: Specification Document*.
- IEC (2013). *IEC 62443-3-3: Industrial communication networks — Network and system security — Part 3-3: System security requirements and security levels*.
- Microsoft Security Response Center (2026). *MSRC CVRF API v3.0*. https://api.msrc.microsoft.com/cvrf/v3.0/
- OASIS (2022). *Common Security Advisory Framework Version 2.0*. OASIS Standard.
- PCI Security Standards Council (2022). *PCI DSS v4.0*. Appendix B, "Compensating Controls".
- Red Hat Product Security (2026). *CSAF VEX files*. https://security.access.redhat.com/data/csaf/v2/vex/
- Souppaya, M. and Scarfone, K. (2022). *Guide to Enterprise Patch Management Planning: Preventive Maintenance for Technology*. NIST SP 800-40 Rev. 4.
- Stouffer, K., Pease, M., Tang, C., Zimmerman, T., Pillitteri, V., Lightman, S., Hahn, A., Saravia, S., Sherule, A. and Thompson, M. (2023). *Guide to Operational Technology (OT) Security*. NIST SP 800-82 Rev. 3.
