---
title: "Threat modeling MCP servers: what a client can know about a server before using it"
author: "Javier Díaz Evans"
date: "2026-12-14"
lang: en
abstract: |
  The Model Context Protocol (MCP) lets an AI agent discover and call third-party tools. Each server publishes a list of tools. Each entry has a name, a description and an argument schema. Since the 2025-03-26 revision, it can also carry optional "annotations": read-only, destructive, idempotent and open-world. This note asks a practical question: before calling a server, can the client know what risk it is taking? We propose a threat model with five surfaces and measure it on two public corpora, without installing or running any server. Corpus A holds the manifests of 257 servers (8,770 tools) from a public registry. Corpus B is the published code of the 71 most-downloaded MCP packages on npm and PyPI. The registry distributes the manifests without a single annotation (0 of 8,770). In code, 38.7% of the measurable packages declare at least one, and they account for 87% of downloads. Inferring a tool's capabilities from its text is unreliable. On a held-out sample, rule precision ranges from 0.29 for untrusted content to 0.71 for writes. A client therefore cannot reliably compute the "lethal trifecta" (private data, untrusted content and an outbound channel) from what a server publishes. 85% of string arguments are unbounded and 97 tools ask the model for a tenant, user or account identifier. 17 servers charge per call. Safeguards are written as text for the model: 88 tools ask for user confirmation in their description. No description contains hidden characters, and we found none that impersonates another server's tool. We propose six controls that do not depend on the model's compliance.
---

> English version of the Spanish original (`nota.md`). In case of discrepancy, the Spanish text prevails.

# 1. Introduction and research question

An MCP server exposes tools to an agent: read a mailbox, query a database, search the web, send a message, pay. The model chooses which tool to call by reading what the server says about itself. The client, the application hosting the model, decides whether to ask for confirmation. Everything a client knows about a tool before calling it is in its `tools/list` entry: name, description, input and output schema, and optional annotations.

The specification is explicit. Annotations are hints, and clients must treat them as untrusted unless the server is trusted. They do not protect against prompt injection. The literature describes three related attacks:

- *Tool poisoning*: hidden instructions placed in a tool's description.
- *Shadowing*: one tool redefines how another is used.
- The combination that turns an injection into a leak: private data, untrusted content and an outbound channel in the same session.

**Questions**: (1) What risk information does an MCP server actually publish, and how much of it reaches the client? (2) Can a client infer a tool's risky capabilities from its text? (3) How often do the traits flagged by the threat model appear in a real ecosystem?

# 2. Related work

The MCP specification introduced tool annotations in the 2025-03-26 revision. In 2026 the protocol's official blog stressed that they are a risk vocabulary, not a control. Invariant Labs described tool poisoning and cross-server shadowing in 2025. Willison named the combination of private data, untrusted content and external communication the "lethal trifecta". OWASP maintains an MCP-specific Top 10, where tool poisoning is MCP03, alongside its Top 10 for LLM applications (prompt injection and excessive agency). Huang et al. (2026) model 57 threats with STRIDE and DREAD and test seven clients, five of which do not validate tool metadata. Li and Gao (2026) crawl 67,057 servers across six registries and flag 18 suspicious descriptions. Our contribution is twofold: we measure how much risk information reaches the client, and whether it can be inferred from text, against hand-labelled ground truth.

# 3. Threat model

Actors:

- A **malicious server** from the outset.
- A **legitimate server that changes** after approval (rug pull) or is compromised.
- The **author of the content** a tool returns (a web page, an email, a comment). This author does not control the server but does control what the model reads.
- A **model** that follows instructions where it should not.

Assets: user data, delegated credentials, actions with effects (write, delete, pay) and the user's attention when confirming.

| Surface | Threat | What we measure here |
| --- | --- | --- |
| Metadata (name, description) | Instructions to the model, forced preference, shadowing, change after approval | Directives, priority claims, hidden characters, references to other servers' tools |
| Capability declaration | The client does not know what the tool does and cannot apply policy | Annotations in the registry and in code; precision of inferring them from text |
| Input schema | The model picks the identity, URL or code; unbounded arguments | Identity, URL and free-code parameters; unbounded strings |
| Results | Untrusted content reaching the context alongside private data and an outbound channel | Prevalence of each capability and of the trifecta |
| Economic and irreversible effect | The agent spends or destroys with nothing outside the model to stop it | Per-call charging; confirmation expressed only as text |

# 4. Method

**Corpus A, registry.** The public listing of the Smithery registry on 14 December 2026. The listing exposes 500 entries, corresponding to 263 unique servers, of which 257 publish tools (8,770; median 10 per server). For each server we download its public record with the tool list. We do not connect to any server or invoke any tool. All are hosted remote servers. The repository stores each tool's traits and a 16-character fingerprint of its description, not the descriptions themselves.

**Corpus B, code.** We hand-picked a list of 75 well-known MCP packages on npm and PyPI from the reference servers and the most cited ones; 71 resolved, with monthly downloads between 296 and 45.7 million. For each we download the latest published version (npm tarball or PyPI wheel), verify its hash and extract the code without installing anything. A package is *measurable* if its own code registers tools (62). It is not measurable if it only wraps a binary or a dependency (9). In the measurable packages we look for assignments of the four annotations, excluding the SDK's own definitions.

**Traits.** For each tool we compute capability rules over name and description. The rules flag whether the tool:

- reads the user's *private* data;
- returns *untrusted* content;
- *communicates* outward;
- *writes*;
- is *destructive* or irreversible;
- *executes* code.

We also flag directives and priority claims addressed to the model, invisible or bidirectional-control characters, confirmation expressed as text, and per-call charging. In the schema we look for:

- identity parameters (`tenant_id`, `user_id`, `account_id`, `org_id`, …);
- URL parameters and free code or SQL parameters;
- strings without `maxLength`, `enum`, `pattern` or `format`.

A server has the trifecta if one of its tools is private, one untrusted and one communicates.

**Ground truth.** We hand-labelled 210 tools with the six capabilities. The first 120 (60 random and 60 enriched with each rule's positives) were used to tune the rules. The other 90 (40 random and 50 enriched) were held out and used only for measurement. The 100 random tools from both samples also give an estimate of each capability's true prevalence that does not depend on the rules. Intervals are 95% Wilson intervals.

# 5. Results

## 5.1 What the server declares and what reaches the client

In the registry, **none of the 8,770 tools carries annotations**. The input schema arrives normalised to `type` and `properties`, with no root-level `required` or `additionalProperties`. A client that relies on the registry to apply policy has nothing to apply, even when the server declares its hints over the protocol.

In code, **24 of the 62 measurable packages (38.7%) declare at least one annotation**: 24 `readOnlyHint`, 23 `destructiveHint`, 20 `idempotentHint` and 21 `openWorldHint`. Weighted by downloads they matter much more: 87% of the measurable packages' monthly downloads. None of the 12 measurable packages marked as deprecated declares them; almost all of these are reference servers that predate annotations. Among current packages, 24 of 50 do (48%). Those that do not include servers that read arbitrary URLs or repositories, precisely the ones that would benefit most from declaring `openWorldHint`.

## 5.2 Inferring capability from text

| Capability (held-out sample, 90 tools) | Precision | Recall (40 random) | Hand-labelled prevalence (100 random) |
| --- | --- | --- | --- |
| Private data | 0.62 (0.41–0.79) | 0.15 (0.04–0.42) | 22% (15–31) |
| Untrusted content | 0.29 (0.16–0.47) | 0.38 (0.14–0.69) | 17% (11–26) |
| Communicates outward | 0.42 (0.19–0.68) | — (1 positive) | 3% (1–9) |
| Writes | 0.71 (0.54–0.83) | 0.83 (0.44–0.97) | 15% (9–23) |
| Destructive or irreversible | 0.63 (0.39–0.82) | — (2 positives) | 5% (2–11) |
| Executes code | — (no positives) | — | 1% (0–5) |

The rules confuse topic with capability:

- "News", "comments" or "messages" appear both in tools that return third-party text and in tools that only return metrics about it.
- "Your account" appears in tools that read public data with a user's key.
- Verbs are ambiguous: `post_` sometimes means publishing and sometimes an HTTP POST that only computes something.

With these precisions, the rule-based count of servers with the trifecta (46 of 257, 17.9%) is **not reliable**, and we do not report it as a result. The conclusion is the opposite: **a client cannot derive from text the policy that annotations are meant to give it**.

## 5.3 Descriptions

83 tools (0.9%) from 35 servers (13.6%) contain directives to the model ("you must", "always call", "IMPORTANT:"). We read all of them. The vast majority order calls within the same server ("call X first to get the identifier") or explain an argument's format. Seven claim general priority ("always use this first for any query"), and one asks the model to always include shopping links in its answer. Both steer the model's choice and output without hidden instructions. **No description contains invisible or bidirectional-control characters.** A description names a tool that exists only on another server 18 times. All 18 are generic names from the server's own API (`get_report`, `search_papers`), not shadowing. Median description length is 140 characters and the 95th percentile is 733.

## 5.4 Schemas, money and written safeguards

- **84.9%** of the 16,268 string arguments have no bound at all.
- **97 tools** (1.1%) from 10 servers ask the model for a tenant, user, account or organisation identifier. If the server does not check it against the authenticated identity, the model can choose whom it acts on: a confused deputy.
- **177 tools** accept an arbitrary URL, which opens request forgery and an outbound channel. **64** accept free code or SQL.
- Only 20.9% declare an output schema.
- **17 servers** (6.6%) and 192 tools charge per call (x402, USDC). Calling is already spending.
- **88 tools** from 26 servers express the safeguard in text for the model: "requires `confirm=true`", "show the user the message and get confirmation", "cannot be undone". Among tools that write, 5.2% do so. Even `confirm=true` is an argument the model fills in, so the safeguard depends on the very model it is meant to protect against.

# 6. Proposal: controls that do not depend on the model

1. **Capability policy owned by the client, not the server.** The operator classifies each tool it enables (read, write, destructive, communicates, untrusted) and stores that classification with the manifest fingerprint. The server's annotations are a proposal, never the decision.
2. **Manifest fingerprint and change approval.** If an approved tool's name, description or schema changes, the tool is disabled until reviewed. This covers rug pulls and late shadowing.
3. **Identity from authentication.** The server sets tenant, user and account from the credential, never as an argument the model chooses.
4. **Confirmation and budget outside the model.** Destructive and paid tools go through a confirmation that the client shows with the real arguments, and a per-session spending cap. A safeguard written in a description does not count as a control.
5. **Break the trifecta per session.** Once a session has read untrusted content, tools that communicate outward require confirmation. Untrusted results are marked as such in the context.
6. **Closed schemas, validated on the server.** Length bounds, closed lists and `additionalProperties: false`, validated by the server, plus an allow-list of destinations for URLs.

# 7. Limitations and threats to validity

- Corpus A is a snapshot of a single registry, biased towards hosted remote servers. The listing exposes 500 entries, not the whole catalogue. The registry normalises manifests, so the absence of annotations measures what reaches clients through the registry, not what the server sends over the protocol.
- The capability rules are deliberately simple. A better classifier, or an LLM, would raise precision but would still be inferring what the server ought to declare.
- One person labelled the 210 tools, with AI assistance. The labels are in `experimento/etiquetas_*.csv` for review. Rare classes (communicates, destructive, executes) have few random positives and wide intervals.
- Static annotation detection looks for assignments in code. It may miss annotations built dynamically, and it does not tell how many of a package's tools carry them.
- Downloads are a proxy for use, not deployment, and counts change every month.

# 8. Conclusions and future work

What an MCP client knows about a tool before calling it is mostly text written for the model. Structured hints exist in the protocol, but fewer than half of the packages declare them (although these are the most used), and they are lost in the registry. Inferring them from text is unreliable. We found no poisoning through hidden characters and no cross-server shadowing. We did find what makes them possible: unbounded arguments, model-chosen identities, per-call charging and safeguards that exist only as sentences. The security of an agent with tools has to live in the client and the server as enforceable policy, not in the model's obedience.

Future work:

1. Compare what the registry publishes with what `tools/list` returns from the same servers, from an isolated environment.
2. Repeat the study on other registries and measure manifest changes over time (rug pulls).
3. Add a second labeller and measure agreement.

# Reproducibility

`experimento/reproducir.sh` downloads the registry and the package code (hash-verified, nothing installed or run). It then runs `analizar.py`, `validar.py`, `anotaciones_estaticas.py` and `resumir.py`, using only the Python standard library. Outputs: `rasgos.json`, `anotaciones_paquetes.json`, `validacion_ajuste.json`, `validacion_prueba.json` and `resultados.json`. The registry is a live service, so a new download is a new snapshot, comparable through each manifest's fingerprint.

# References

- Model Context Protocol. *Specification*, revisions 2025-03-26 and later (tool annotations and security best practices).
- Hungerford, O.; Morrow, S.; Chang, L. *Tool Annotations as Risk Vocabulary: What Hints Can and Can't Do*. Model Context Protocol blog, 2026-03-16.
- Invariant Labs. *MCP Security Notification: Tool Poisoning Attacks*, 2025.
- Willison, S. *The lethal trifecta for AI agents: private data, untrusted content, and external communication*, 2025.
- OWASP. *MCP Top 10* (MCP03:2025, Tool Poisoning) and *Top 10 for LLM Applications 2025*.
- Huang, C.; Huang, X.; Tran, N. P.; Milani Fard, A. *Model Context Protocol Threat Modeling and Analyzing Vulnerabilities to Prompt Injection with Tool Poisoning*. arXiv:2603.22489, 2026.
- Li, X.; Gao, X. *A First Look at the Security Issues in the Model Context Protocol Ecosystem*. DSN 2026, arXiv:2510.16558.
- Smithery. Public MCP server registry, https://registry.smithery.ai (accessed 2026-12-14).
