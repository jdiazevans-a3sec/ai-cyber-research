---
title: "From RAG to KAG in threat intelligence: which questions a graph answers that passage retrieval does not"
author: "Javier Díaz Evans"
date: "2026-12-15"
lang: en
abstract: |
  LLM-based security assistants usually rely on RAG: they chunk documents, retrieve the passages most similar to the question and hand them to the model. The alternative is KAG, knowledge-augmented generation over a knowledge graph: typed facts with their source, queried through operators. We compare both approaches on the same public knowledge: MITRE ATT&CK 20.1, CAPEC 3.9, CWE 5.0 and the CISA KEV catalog. From these sources we built a graph of 5,874 nodes and 24,856 edges, and a corpus of 12,886 chunks generated from it. We pose 350 questions of seven types whose reference answer comes from the structured data, with no manual labeling, and measure how much of the answer reaches the model's context within 8,000 tokens. RAG (lexical, dense or hybrid) retrieves 90-93% on single-hop questions, but drops to 28-55% when two relations must be chained (the mitigations of a group's techniques) and to 29-54% on the CVE→CWE→CAPEC→ATT&CK chain. It almost never gathers the complete answer: it does so for 0-1 of 50 multi-hop questions. Graph operators, given a well-planned query, return the exact answer for 298 of the 300 relational questions, with a median of 73 to 950 tokens and a source for every fact. But they answer nothing outside their schema: on description questions they get 0 of 50. We propose a hybrid system: facts and relations in the graph, text in vectors anchored to graph identifiers, and query planning as the open problem.
---

> English version of the Spanish original (`nota.md`). In case of discrepancy, the Spanish text prevails.

# 1. Introduction and research question

An analyst asks: "which mitigations cover the techniques this group uses?", "how many groups use this technique?", "which ATT&CK techniques relate to this CVE?". These are questions about relations between entities that are already structured in public sources. A RAG-based assistant answers them with the same machinery it uses for free text: it searches for passages similar to the question and hopes the whole answer is in them.

**Questions**: (1) For which question types is RAG enough, and for which is it not? (2) What does a graph with operators gain, in retrieval, in tokens and in traceability? (3) What does it lose?

# 2. Related work

RAG (Lewis et al., 2020) combines a retriever with a generator. GraphRAG (Edge et al., 2024) builds an entity graph with an LLM to answer global questions about a corpus. KAG (Liang et al., 2024) proposes reasoning over a knowledge graph with logical operators and aligning text with the graph. In cybersecurity, CTIBench (Alam et al., 2024) evaluates LLMs on threat-intelligence tasks, and ATT&CK, CAPEC, CWE and KEV are the reference structured sources. This note does not propose a new system. It measures, with reference answers derived from the data itself, which question types separate the two approaches.

# 3. Method

**Knowledge.** ATT&CK Enterprise 20.1 (techniques, groups, software, campaigns, mitigations and detection strategies, excluding revoked and deprecated objects), CAPEC 3.9, CWE 5.0 and KEV (version 2026.12.11, 1,826 vulnerabilities). All versions are pinned, with SHA-256 hashes in `descargar.sh`.

**Graph (KAG).** 5,874 nodes and 24,856 edges, each with its source: the STIX relationship identifier, the CAPEC entry or the KEV entry. The relations are:

- `uses`, `mitigates`, `subtechnique-of`, `attributed-to` and `detects` (ATT&CK);
- `explota_debilidad` and `corresponde_a` (CAPEC→CWE and CAPEC→ATT&CK);
- `tiene_debilidad` (KEV→CWE).

The operators are typed functions over the graph and return facts with their citation: techniques or software a group uses, mitigations of a technique, groups that use a technique, the chain of a CVE, KEV entries by vendor and month, and search by name. Entity resolution looks for exact name or alias matches and, failing that, the closest one.

**Corpus (RAG).** One text page per entity, like the one each source publishes on its website: description and relations written with name and identifier ("Uses Mimikatz (S0002)"), plus procedure examples. The pages are chunked into 150-word pieces with a 30-word overlap, giving 12,886 chunks and about 2.7 million tokens. The corpus holds the same information as the graph, so the comparison measures retrieval, not available knowledge. Three retrievers are evaluated:

- BM25 (k1 = 1.2, b = 0.75);
- dense vectors with BAAI/bge-small-en-v1.5, run locally;
- a hybrid by reciprocal rank fusion (RRF).

**Questions.** 350 questions, 50 per type, generated with a fixed seed. The reference answer is a set of identifiers taken from the structured data:

1. *fact*: techniques a group uses;
2. *hops*: mitigations of the techniques a group uses;
3. *chain*: ATT&CK techniques related to a CVE's weaknesses (CVE→CWE→CAPEC→ATT&CK);
4. *count*: how many groups use a technique;
5. *absence*: a group's techniques with no mitigation;
6. *time*: a vendor's vulnerabilities added to KEV in a given month;
7. *descriptive*: which technique matches a description (the technique's first sentence, without its name).

In the types that name a group, 15% of the questions use one of the group's aliases instead of its primary name.

**Measures.** For RAG: the fraction of the reference answer whose identifiers appear in the retrieved chunks within a budget of 2,000 and 8,000 tokens, how many questions are fully covered, and how many tokens it takes to cover them, capped at 64,000. For KAG: the exact answer of the operators, its tokens and the source of each fact. The generator (the LLM) is not evaluated: we measure whether the answer *reaches* the context, a necessary condition for the model to give it.

**Query planning.** The KAG receives the query already planned: each question type maps to a fixed composition of operators. This is a *ceiling*: in a real system an LLM has to translate the question into that query, and that is where it fails. The only real part inside the KAG is entity resolution (names and aliases).

# 4. Results

## 4.1 Retrieval by question type

| Type (50 questions each) | BM25 | Dense | Hybrid | KAG (exact) | KAG tokens (median) |
| --- | --- | --- | --- | --- | --- |
| Fact (1 hop) | 0.90 (37) | 0.81 (33) | 0.93 (40) | 50 | 259 |
| Hops (2 hops) | 0.28 (0) | 0.55 (0) | 0.42 (1) | 50 | 950 |
| CVE→ATT&CK chain | 0.29 (5) | 0.42 (10) | 0.54 (13) | 50 | 363 |
| Count | 0.58 (11) | 0.74 (20) | 0.74 (22) | 48 | 211 |
| Absence | 0.92 (43) | 0.90 (40) | 0.94 (46) | 50 | 357 |
| Time (KEV by month) | 1.00 (50) | 0.80 (37) | 1.00 (50) | 50 | 73 |
| Descriptive | 1.00 (50) | 0.70 (35) | 0.96 (48) | 0 | 111 |

The RAG columns show the mean fraction of the answer retrieved within 8,000 tokens and, in parentheses, the questions fully covered.

**One hop.** RAG works: the group's page lists its techniques, and the hybrid retrieves 93% of the answer. It needs a median of 586 tokens to cover it completely.

**Several hops.** RAG does not gather the answer. For the mitigations of a group's techniques (median of 13 mitigations), no retriever completes it within 8,000 tokens. With 64,000 tokens, BM25 manages it for 4 of 50 questions, dense vectors for 39 and the hybrid for 30, with a median of 27,000 to 41,000 tokens. The CVE→CWE→CAPEC→ATT&CK chain stays at 29-54%. The graph answers all 100 questions of these two types with a median of 950 and 363 tokens.

**Count.** Counting requires seeing every element. The best retriever covers the whole list for 22 of 50 questions. The KAG misses 2 of 50, for the same reason that would confuse an analyst: two techniques share their name with another, different technique ("Malware", "Server"), and the question gives only the name.

**Absence.** The RAG figure (94%) is optimistic. That the answer's identifiers appear in the context does not prove that those techniques *have no* mitigation: no chunk says "this technique has no mitigation", and the model would have to infer it from not seeing one, with a partial context. The graph answers it with a query.

**Time.** BM25 always succeeds, because vendor and date appear literally on the KEV page. Dense vectors lose 20%: dates and vendor names are poorly separated in semantic space.

**Descriptive.** Here text wins. The KAG only searches by name and gets none right, because it has no operator for meaning. Adding vectors anchored to the graph (dense chunks mapped to their page's identifier, filtered to techniques) puts the right technique in the top five in 54% of cases. BM25 scores 1.00, but that is an inflated bound: the question copies the first sentence of the description.

## 4.2 Aliases and provenance

When the question names the group by an alias ("Cozy Bear" instead of "APT29"), hybrid retrieval falls from 80% to 55%, and dense retrieval from 80% to 46% (22 questions with an alias). The graph resolves the alias with the source's alias table and does not change. Each of the 1,418 facts the KAG returns on multi-hop questions carries its source. RAG can only cite the chunk, not the specific relation that supports the answer.

# 5. Discussion: when graph and when text

1. **Relations belong in the graph.** If the question chains, counts, filters by absence or by date, the answer lives in the structure, not in a passage. RAG reconstructs it poorly, and spends tens of thousands of tokens trying.
2. **Text belongs in vectors, anchored to the graph.** Questions about meaning belong to text. If each chunk carries its entity's identifier, the search result enters the graph and can be queried further.
3. **Per-fact provenance is what makes action possible.** In a system that decides or acts (closing an alert, prioritizing an exposure), every claim must be able to cite its source. A similar passage is not enough as justification.
4. **Planning is the bottleneck.** Our KAG receives the query ready-made. In practice an LLM translates the question into operators, and the graph only answers what its schema anticipates. That is why the design includes small, typed operators documented as tools, rather than an open query language.

**Lessons from a deployment** (qualitative, no figures). We have learned four things bringing this design to production:

- a threat-intelligence graph with no callers adds nothing: measure use, not volume;
- indicators of compromise age, and without expiry the graph answers with facts that are true but useless;
- names collide, so entity resolution needs type and aliases;
- if producers do not declare the support for each fact, the graph informs but cannot justify an action.

# 6. Limitations and threats to validity

- The RAG corpus was generated from the structured data, with names and identifiers written out. This favors RAG compared with real documents, such as PDF reports or blogs, where relations are implicit.
- The measure is retrieval, not the final answer. An LLM can fail with the right context, or succeed with an incomplete one if it already knows ATT&CK from training.
- The KAG receives the planned query (a ceiling). We do not measure the translation of the question into operators.
- Questions come from English templates. Real questions are more varied and often mix types.
- We use a single dense model, small and local, without a reranker. A larger model or a reranker would improve dense retrieval on single-hop types, but would not change the need to gather complete sets.
- The descriptive type copies text from the source, which inflates BM25.

# 7. Conclusions and future work

In threat intelligence, many useful questions are relational. For them, RAG retrieves one hop well and everything else poorly, and never says where each relation comes from. A graph with operators answers those questions exactly, cheaply and with a citation, but only within its schema and only if the query is well planned. The sensible architecture is hybrid: the graph for facts and relations, vectors anchored to its identifiers for text, and small typed operators for the LLM to use as tools.

Future work: (1) close the loop with an LLM that plans the query and generates the answer, measuring accuracy and hallucination; (2) repeat with real threat reports instead of generated pages; (3) measure freshness: how answers age when the sources change.

# Reproducibility

`experimento/reproducir.sh` downloads the sources with pinned versions and hashes (`descargar.sh`) and runs, in order:

1. `grafo.py`;
2. `paginas.py`;
3. `embeber.py` (fastembed 0.7.3 with bge-small, on CPU);
4. `preguntas.py`;
5. `evaluar.py`;
6. `resumir.py`.

`preguntas.json` contains the 350 questions with their reference answer, `evaluacion.json` the result for each question, and `resultados.json` the table.

# References

- Lewis, P. et al. *Retrieval-Augmented Generation for Knowledge-Intensive NLP Tasks*. NeurIPS 2020.
- Edge, D. et al. *From Local to Global: A Graph RAG Approach to Query-Focused Summarization*. arXiv:2404.16130, 2024.
- Liang, L. et al. *KAG: Boosting LLMs in Professional Domains via Knowledge Augmented Generation*. arXiv:2409.13731, 2024.
- Alam, M. T. et al. *CTIBench: A Benchmark for Evaluating LLMs in Cyber Threat Intelligence*. arXiv:2406.07599, 2024.
- Robertson, S.; Zaragoza, H. *The Probabilistic Relevance Framework: BM25 and Beyond*, 2009.
- Xiao, S. et al. *C-Pack: Packaged Resources To Advance General Chinese Embedding* (BGE models). arXiv:2309.07597, 2023.
- Cormack, G.; Clarke, C.; Büttcher, S. *Reciprocal Rank Fusion outperforms Condorcet and individual Rank Learning Methods*. SIGIR 2009.
- MITRE. *ATT&CK Enterprise* v20.1 (STIX 2.1); *CAPEC* v3.9; *CWE* v5.0.
- CISA. *Known Exploited Vulnerabilities Catalog*, version 2026.12.11.
