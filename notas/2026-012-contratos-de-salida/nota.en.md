---
title: "When failure looks like \"nothing found\": what an agent receives when its tool fails, and an output contract that tells them apart"
author: "Javier Díaz Evans"
date: "2026-12-23"
lang: en
abstract: |
  A security agent that queries a SIEM or an EDR and finds nothing usually concludes that there is nothing: it closes the alert, discards the indicator or clears the host. That conclusion only holds if the query actually ran in full. This note measures what the model receives when the tool fails, with no model in the loop. A synthetic MCP server answers in eight ways: with results, truly empty, exception, error returned as text, empty for lack of permission, timeout, truncated result, and error in a field. We capture what six public clients would hand to the model (the MCP SDK, LangChain, OpenAI Agents, Pydantic AI, LlamaIndex and smolagents) with their default configuration. Only three carry an error flag, and only for the exception. The permission-empty and truncated results arrive with the same shape as a success in all six. Four clients wait 45 seconds or more on a hung tool. A reader that only concludes "nothing found" when there is no error flag and no results takes 3 to 5 of the 6 failures as absence, depending on the client. Detecting failure from words does not work in security either: in Loghub's public OpenSSH logs, 100% of ten-line pages contain "failed", "error" or "invalid" as legitimate data. We propose an output contract, "salida/1": an envelope with a status (ok, empty, partial, error, not measurable), a reason from a closed list and coverage, plus a host rule: absence may only be asserted when the status is "empty". The envelope passes intact through all six clients, no failure is read as absence, and the timeout resolves in 2 seconds. In a triage simulation with 5% of queries failing, 15% of "no evidence" closures rest on a failure if the client passes only text, 9% if it honors the error flag, and none with the contract. In exchange, escalations rise from 17% to 29% of alerts, and that load measures the health of the tools.
---

# 1. Introduction and questions

In a SOC, "nothing found" is a weighty conclusion. A triage agent that queries a user's logons, a host's processes and an IP's connections, and finds nothing in any of the three, closes the alert as benign. That absence is only evidence if all three queries ran in full: with permission on the right indices, without timing out and without truncating results. If one failed and the failure reached the agent shaped like an empty list, the closure has no basis, even though the decision record says "SIEM queried, no results".

The problem is not new in distributed systems: it is the distinction between "does not exist" and "I do not know". But AI agents make it worse, because the tool's answer is interpreted by a language model from whatever the agent framework hands it. This note answers four questions:

1. **What arrives.** When a tool fails in the usual ways, what does each public client hand to the model? Is it distinguishable from success?
2. **Words.** Does searching the response for words like "error" or "failed" detect the failure?
3. **Contract.** What must a tool's output carry for absence to be provable, and does it survive existing clients?
4. **Effect.** In triage, how many "no evidence" closures rest on a failure under each way of reading, and what does preventing it cost?

# 2. Related work

The Model Context Protocol specification (MCP, revision 2025-11-25) separates two kinds of error: protocol errors, which travel as JSON-RPC errors, and execution errors, which are returned as a result with `isError: true` so the model can self-correct. It says clients *should* pass the latter to the model and apply timeouts, and it allows declaring an `outputSchema` for structured results. It does not define partial results, coverage, or the difference between "empty" and "not measurable". Among model provider APIs, Anthropic's `tool_result` block has an `is_error` field. OpenAI's function output is text only.

In security, tool output has mostly been studied as an attack vector: indirect prompt injection (Greshake et al., 2023) and what has since been called *promptware* (Nassi et al., 2025) show that the text a tool returns can steer the agent. An output contract with closed fields narrows that channel, but this note focuses on the other risk: that the output tells the truth in a format that gets misread. The design principle is old: when in doubt, fail closed (*fail-safe defaults*, Saltzer and Schroeder, 1975). Loghub (Zhu et al., 2023) is the public log collection we use to measure the vocabulary of security data. We are not aware of work that measures what agent frameworks hand the model when a tool fails, or that proposes a contract making absence provable.

# 3. Method

## 3.1 A server with eight answers

We wrote a synthetic MCP server with the official Python SDK. It has eight search tools over a fictitious SIEM, one per case:

| Case | What happens on the server |
| --- | --- |
| with results | returns two events |
| truly empty | the search runs in full and finds nothing: `[]` |
| exception | the tool raises an exception (a 403 from the provider); the SDK replies with `isError: true` |
| error as text | the tool catches the 403 and returns "Error: upstream HTTP 403 Forbidden" as a normal result |
| permission-empty | the index is not allowed and the filter returns `[]` without notice |
| timeout | the provider takes 45 s |
| truncated | there are 5,000 matches and two are returned, unmarked |
| error in field | returns `{"resultados": [], "error": "rate_limited"}` |

The last six are failures. None is exotic: they are how real connectors fail when credentials, permissions or provider load change.

## 3.2 Six clients, default configuration

We connected the server over stdio to six public clients, with versions pinned in the experiment: the MCP Python SDK 1.30.0, `langchain-mcp-adapters` 0.3.2, OpenAI Agents SDK 0.29.0, Pydantic AI 2.84.0, `llama-index-tools-mcp` 0.4.8 and smolagents 1.26.1. For each case we capture the object the client would put into the model's conversation, whether it carries an explicit error flag, and how long it takes. There is no model in the loop: we measure the model's input, not its response.

## 3.3 Two readers

To turn what arrives into a decision we use two deterministic readers. The **literal** reader concludes "nothing found" if there is no error flag and no result can be extracted. The **contract** reader only concludes "nothing found" if a valid "salida/1" envelope with status "empty" arrives. Anything else, including a missing or malformed envelope, is "not measurable".

## 3.4 Public logs

For the question about words we use Loghub's 16 samples of 2,000 lines (commit dd61d09). For each dataset we measure the share of lines, and of pages of ten consecutive lines, that match two detectors: a broad one (error, failed, failure, denied, forbidden, unauthorized, refused, timeout, exception, invalid) and one that only checks whether the message *starts* with error, failed, failure or exception, which is how a tool's error text starts.

## 3.5 Triage simulation

Each alert is investigated with three queries. A malicious alert (5%) leaves a trace in each working query with probability 0.5, and a benign one yields noise with probability 0.05. Each query fails with probability *f* (1%, 5%, 10% or 20%), split among the six modes: exception 30%, timeout 15%, error as text 15%, permission-empty 15%, error in field 15% and truncated 10%. A truncation hides the trace half the time. The agent closes as benign if no query shows anything, and escalates otherwise. We compare four reading regimes, taken from the client measurements: text only, honoring the error flag, flag plus a word detector, and contract. There are 200,000 alerts per configuration, with seed 20261223.

# 4. Results

## 4.1 What the model receives

| Case | MCP SDK | LangChain | OpenAI Agents | Pydantic AI | LlamaIndex | smolagents |
| --- | --- | --- | --- | --- | --- | --- |
| exception | flag | flag (`status=error`) | text only | flag (retry) | text (repr with `isError=True`) | text only |
| error as text | text | text | text | text | text | text |
| permission-empty | like success | like success | like success | like success | like success | like success |
| timeout | waits 45 s | waits 45 s | generic message at 5 s | waits 45 s (300 s limit) | exception to the host at 30 s | waits 45 s |
| truncated | like success | like success | like success | like success | like success | like success |
| error in field | as data | as data | as data | as data | as data | as data |

Three observations:

- **The error flag is the exception, not the rule.** Only three clients carry `isError` through to the model, and only in the case the server flagged. OpenAI Agents, LlamaIndex and smolagents turn it into text. Moreover, even if the client keeps the flag, it only reaches the model if the provider's API has one: Anthropic's `is_error` does, OpenAI's function output does not.
- **Two failures are invisible by construction.** Permission-empty and truncated have no way to be distinguished in the protocol: the server said nothing and no client can make it up.
- **The timeout is almost never set.** The specification asks clients to bound call time. By default, four of the six wait the full 45 seconds (Pydantic AI has a limit, but of 300 s). OpenAI Agents cuts at 5 s, but hands the model a generic message, "An error occurred while running the tool.", without saying what failed. LlamaIndex raises the exception to the host code.

With the literal reader, the failures read as "nothing found" are:

| Client | Failures read as absence (of 6) |
| --- | --- |
| MCP SDK | 3 |
| LangChain | 3 |
| Pydantic AI | 3 |
| LlamaIndex | 4 |
| smolagents | 4 |
| OpenAI Agents | 5 |

In all six clients, error as text, permission-empty and error in field are read as absence. Truncated is read as complete evidence.

## 4.2 Error words are data in security

| Dataset | Lines with an error word | Pages of 10 with one | Pages with a message starting with error/failed |
| --- | --- | --- | --- |
| OpenSSH | 70% | 100% | 99.5% |
| Apache | 30% | 95% | 0% |
| Zookeeper | 24% | 91% | 0% |
| BGL | 29% | 60% | 16% |
| Hadoop | 25% | 59% | 57% |
| Mac | 14% | 59% | 8% |
| Linux | 27% | 51% | 0.5% |
| Windows | 13% | 42% | 1% |

In 7 of the 16 datasets, half or more of the result pages contain an error word as legitimate data. In authentication logs it is almost always so: "Failed password for invalid user" is exactly what an analyst is looking for. A host, or a model, that treats "the response talks about errors" as "the tool failed" will take evidence for a failure. One that does not will take the failure for data. Words do not separate the two, and in security less than anywhere else.

## 4.3 The "salida/1" contract

Every tool answers with an envelope:

```json
{"contrato": "salida/1",
 "estado": "ok | vacio | parcial | error | no_medible",
 "motivo": null | "permiso | tiempo_agotado | limite | proveedor | cuota | sin_fuente | argumentos",
 "cobertura": {"fuentes_consultadas": [...], "fuentes_omitidas": [...], "devueltos": 2, "total": 5000},
 "resultados": [...]}
```

(`estado` = status: ok, empty, partial, error, not measurable; `motivo` = reason: permission, timeout, limit, provider, quota, no source, arguments; `cobertura` = coverage: sources queried, sources omitted, returned, total.) It has five invariants the host validates:

1. "empty" requires zero results, no omitted source and a total of zero. It is the only way to assert absence.
2. "ok" requires results, no omitted source, and that what was returned is the total.
3. "partial", "error" and "not measurable" require a reason from the closed list. The provider's free text does not travel to the model, which also closes an injection channel.
4. The returned count matches the number of results.
5. A missing or invalid envelope counts as "not measurable": it fails closed.

In addition, the server enforces its own deadline on the provider (2 s in the experiment) and returns "error / timeout" instead of hanging. The client timeout remains as a safety net.

We repeated the measurement with the server answering under the contract. The envelope arrives intact through all six clients, because it travels as text content, which they all pass on. With the contract reader, **no failure is read as absence in any of the six**. True emptiness is still read as absence, truncated arrives as "partial evidence", and the timeout resolves in 2 seconds in every client, against 5–45 without the contract.

## 4.4 Effect on triage

Per 10,000 alerts. With no failures, 8,203 are closed and 59.6 malicious ones are wrongly closed, because they leave no trace in any query.

| Failure per query | Reading | Closures with a failure behind | Malicious closed | Escalations | Escalations with no visible evidence |
| --- | --- | --- | --- | --- | --- |
| 1% | text only | 3.1% | 62 | 1,781 | 0 |
| 1% | error flag | 1.7% | 61 | 1,896 | 115 |
| 1% | contract | 0% | 59 | 2,037 | 256 |
| 5% | text only | 15.0% | 76 | 1,707 | 0 |
| 5% | error flag | 8.6% | 67 | 2,283 | 577 |
| 5% | flag + words (Linux) | 4.0% | 59 | 2,659 | 1,718 |
| 5% | contract | 0% | 57 | 2,949 | 1,243 |
| 10% | text only | 28.2% | 82 | 1,650 | 0 |
| 10% | error flag | 16.9% | 63 | 2,780 | 1,131 |
| 10% | contract | 0% | 45 | 4,002 | 2,352 |
| 20% | text only | 50.2% | 102 | 1,497 | 0 |
| 20% | error flag | 33.0% | 62 | 3,686 | 2,190 |
| 20% | contract | 0% | 31 | 5,768 | 4,272 |

With 5% of queries failing, one in seven closures by a text-only client rests on a query that did not run, and wrongly closed malicious alerts rise 28% above the baseline. Honoring the error flag halves that, but does not remove it, because three of the six modes carry no flag. The word detector brings unfounded closures down to 4%, but with logs like Linux's it turns real evidence into "tool failure": 1,718 escalations per 10,000 arrive with no visible evidence. With logs like OpenSSH's, practically all of them do. With the contract no unfounded closure remains, and wrongly closed malicious alerts even fall below the baseline, because a non-measurable query escalates the alert instead of closing it.

The price is visible. With 5% failures, escalations go from 1,707 to 2,949 per 10,000, and 1,243 of them reach the analyst only because a tool did not answer. That load is not a defect of the contract: it is the real cost of tools that fail, which was previously paid in unfounded closures nobody saw. Counted by reason, it is the best health indicator for connectors.

# 5. Recommendations

1. **On the server, the query's status is part of the response.** Every read tool declares whether the search was complete, partial, failed or not measurable, with a reason from a closed list and the coverage (which sources were queried and which were not). Permission-empty and truncation can only be declared by the server.
2. **On the host, absence must be proven.** The agent may only assert "nothing found" with status "empty". Everything else, including an envelope that does not validate, is "not measurable" and is escalated or retried. The decision record stores each query's status, not only its result.
3. **Deadlines on both sides.** The server bounds its wait on the provider and says so. The client sets its own timeout, because four of the six do not ship one.
4. **Do not detect failures by words.** In security data, "failed" and "denied" are the evidence.
5. **Measure the "not measurable" load by tool and reason.** It is the symptom of expired credentials, withdrawn permissions and exhausted quotas, which otherwise only shows up as a silent drop in detections.
6. **In MCP, the contract fits today.** It can be declared as an `outputSchema`, with `isError: true` set on "error" and "not measurable" for clients that keep the flag. Extending the protocol with a standard coverage status would make the envelope unnecessary.

# 6. Limitations

- **No model in the loop.** We measure what the model receives, not how it interprets it. A model may read "Error: 403" as a failure, although §4.2 shows that relying on words is costly in security data. Evaluating models on these same eight answers is the next step.
- **Default configuration.** All clients allow configuring timeouts and error functions. We measure what comes out untouched, which is most common in a first deployment.
- **Versions.** Clients change fast. Versions are pinned in `requisitos-a.txt` and `requisitos-b.txt`, and other versions may behave differently.
- **Simulation.** Trace, noise and failure rates are assumptions, and the split among modes is a choice. Orders of magnitude are stable when they vary, but the exact figures come from no real environment.
- **A literal reader.** It is a bound: a more careful host may recognize the error in a field, but not permission-empty or truncation, which leave no trace.

# 7. Conclusions

In the most widely used public MCP clients, most tool failures reach the model shaped like "nothing found" or like data. Only the exception carries a flag, and only in half the clients. Emptiness for lack of permission and truncated results are invisible in the protocol. Searching for error words does not fix it, because in security those words are the evidence. An output contract with status, reason and coverage, plus a rule that only admits absence with status "empty", removes unfounded closures in the simulation. It works today with all six clients without changing any of them. The price is more escalations, and those escalations say exactly which tool is failing.

# Reproducibility

`experimento/reproducir.sh` creates two environments with pinned versions (the clients require incompatible versions of the MCP SDK), runs the synthetic server against the six clients with and without the contract (`sondear.py`), applies the readers (`lectura.py`), downloads Loghub and counts the words (`registros.py`), and simulates triage (`simular.py`, standard library only). It takes about 8 minutes, because several clients wait out the 45 s timeout. Measured times vary by a few tenths between runs; readings, counts and simulation come out identical. Only counts from Loghub are published.

# Use of AI

The experiment code and the draft of the note were written with the help of an AI assistant (Claude). The author reviewed the method, the figures and the text, and is responsible for the content.

# References

- Anthropic (2026). *Tool use: tool_result content blocks* (`is_error` field). Messages API documentation.
- Greshake, K., Abdelnabi, S., Mishra, S., Endres, C., Holz, T. and Fritz, M. (2023). Not what you've signed up for: compromising real-world LLM-integrated applications with indirect prompt injection. *AISec '23*. arXiv:2302.12173.
- Model Context Protocol (2025). *Specification, revision 2025-11-25: Tools* (error handling, `isError`, `outputSchema`). https://modelcontextprotocol.io/specification/2025-11-25/server/tools
- Nassi, B., Cohen, S. and Yair, O. (2025). Invitation is all you need! Promptware attacks against LLM-powered assistants in production are practical and dangerous. arXiv:2508.12175.
- Saltzer, J. H. and Schroeder, M. D. (1975). The protection of information in computer systems. *Proceedings of the IEEE*, 63(9), 1278–1308.
- Zhu, J., He, S., He, P., Liu, J. and Lyu, M. R. (2023). Loghub: a large collection of system log datasets for AI-driven log analytics. *ISSRE 2023*. https://github.com/logpai/loghub
