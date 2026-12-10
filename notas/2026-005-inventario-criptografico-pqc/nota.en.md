---
title: "Cryptographic inventory for the post-quantum migration: what text search sees, what the AST sees, and what neither sees"
author: "Javier Díaz Evans"
date: "2026-12-10"
lang: en
abstract: |
  Migrating to post-quantum cryptography starts with knowing where quantum-vulnerable public-key cryptography (RSA, elliptic curves, Diffie-Hellman) is used. In source code, that inventory is almost always done with text searches. We compare that technique with an analysis of the abstract syntax tree (AST) that resolves imports and calls to known cryptographic APIs. The corpus is the 100 most downloaded PyPI packages (8,798 files), and validation uses 173 hand-labelled lines. Text search finds almost everything (recall ≤ 0.93), but only 58% of what it flags is real (73% if comments and docstrings are discarded). The AST gives no false positives, but recovers at most 37%. Vulnerable cryptography of their own is concentrated in 5 of the 100 packages. None of them chooses the TLS key-exchange groups: that part, the most exposed to "harvest now, decrypt later", is decided by the OpenSSL library at run time. In 20 places the algorithm is determined by the key or the certificate, not by the code. In addition, the base library already offers ML-KEM and ML-DSA, but none of its consumers uses them. We propose a three-layer inventory (code, runtime and data) and express it as a CBOM in CycloneDX 1.6.
---

> English version of the Spanish original (`nota.md`). In case of discrepancy, the Spanish text prevails.

# 1. Introduction and research question

The public-key algorithms that protect key exchange and signatures today (RSA, ECDSA, ECDH, EdDSA, X25519, DH) will be broken by a sufficiently large quantum computer. NIST published the first post-quantum standards in 2024 (FIPS 203 ML-KEM, FIPS 204 ML-DSA and FIPS 205 SLH-DSA). In its transition timeline (NIST IR 8547), vulnerable algorithms at the 112-bit security level are deprecated after 2030 and all of them are disallowed after 2035. The risk is immediate for key exchange: traffic encrypted today can be stored and decrypted once the machine exists ("harvest now, decrypt later").

Every migration guide starts the same way: take an inventory. In source code, the usual practice is to search for algorithm names with regular expressions.

**Questions**: (1) What precision and recall does text search have compared with syntactic analysis? (2) Where is vulnerable cryptography in a typical dependency tree? (3) Which part of the inventory cannot be obtained from the code?

# 2. Related work

NIST's NCCoE (SP 1800-38) and CISA describe automated cryptographic discovery as the first step of the migration, and CycloneDX 1.6 added cryptographic assets (CBOM) to express its result. There are static analysis tools that generate CBOMs from code (for example, those based on SonarQube rules) and simpler text scanners. We have not found a published measurement, on an open corpus and with ground truth, of what each technique recovers and what it confuses.

# 3. Method

**Corpus**. The 100 most downloaded PyPI packages according to the public top-pypi-packages list of 1 December 2026. For each one, the latest published version is used, with the file name and sha256 pinned in `corpus.json`. Only `.py` files are extracted, without installing or running anything: 8,798 files. Tests and embedded (*vendored*) copies of other packages, found in pip, setuptools and openai, are excluded because they would duplicate findings.

**Technique A, text search**. Eighteen regular expressions, one per algorithm family, in the style of a case-insensitive `grep`. Each match is classified with the Python tokenizer by the zone it falls in: code, string, docstring or comment.

**Technique B, AST**. Each file is parsed, import aliases are resolved, and references to known cryptographic APIs are searched for: `cryptography.hazmat`, PyCryptodome, `ecdsa`, `rsa`, PyNaCl, paramiko, pyOpenSSL, `hashlib`, `hmac` and `ssl`. Algorithm identifiers in literals (`"RS256"`, `"ES384"`, `"ssh-ed25519"`…) are also searched for. In addition, every cryptographic decision point is classified by its agility:

- *fixed*: the algorithm is written in the code;
- *parameterised*: it arrives in a variable, as in `hashlib.new(name)` or `getattr(hashes, alg)`;
- *agnostic*: it is determined by the data, as in `load_pem_private_key` or when loading an X.509 certificate.

**Ground truth**. A line is positive if it names or uses a vulnerable public-key algorithm in code or executable data: type, call, OID, curve name or algorithm identifier. Comments, docstrings, error messages and homonyms are negative. Post-quantum hybrid algorithms (ML-DSA-44 with Ed25519) are also labelled negative. 173 lines were labelled by hand in three strata: 80 at random from those flagged only by text (956), 40 at random from those flagged by both techniques (218) and the 53 flagged only by the AST. Figures are extrapolated with the weight of each stratum. The truth is the union of what the two techniques flag: what neither flags is left out, so **recall is an upper bound** for both.

# 4. Results

## 4.1 Precision and recall

| Technique (lines with a vulnerable algorithm) | Flagged | Real (est.) | Precision | Recall (upper bound) |
| --- | --- | --- | --- | --- |
| Text | 1,174 | 684 | 0.58 (0.50–0.67) | 0.93 |
| Text without comments or docstrings | 935 | 684 | 0.73 | 0.93 |
| AST | 271 | 271 | 1.00 | 0.37 (0.32–0.43) |

The intervals come from the 95% Wilson interval of the proportion of real positives in the stratum flagged only by text (39 of 80; 0.38–0.60). In the other two strata, every labelled line turned out to be real (40 of 40 and 53 of 53).

**Why text fails.** False positives are prose and homonyms. Prose sits in comments, docstrings and error messages ("Only RSA keys are supported"). Homonyms come from other domains: *elliptic* integrals and filters in SciPy, `dh=` as a derivative in a distribution, file-name patterns (`id_ecdsa`) in a syntax highlighter, and an SPDX licence identifier. Four of the eight packages flagged by text are complete false positives.

**Why the AST fails.** Its misses are definitions, not uses. The base library defines its own classes (`class Ed25519PrivateKey`) on top of native bindings that the AST does not see as a cryptographic API, and keeps OID and curve-name tables as data (`name = "secp521r1"`, `RSA_WITH_SHA256 = ObjectIdentifier(...)`). The ASN.1 definitions in `pyasn1-modules` are found only by text. An API table is precise because it is narrow: every symbol added raises recall.

## 4.2 Where vulnerable cryptography lives

| Package | Vulnerable algorithms | Fixed points | Parameterised | Agnostic | Offers post-quantum |
| --- | --- | --- | --- | --- | --- |
| cryptography 51.0.1 | RSA, DSA, EC, ECDSA, ECDH, EdDSA, X25519/X448, DH | 234 | 0 | 0 | yes (ML-KEM, ML-DSA) |
| pyjwt 2.15.1 | RSA, EC, ECDSA, EdDSA | 68 | 1 | 5 | no |
| google-auth 2.63.4 | RSA, EC, ECDSA | 34 | 3 | 14 | no |
| botocore 1.44.22 | ECDSA | 1 | 4 | 0 | no |
| urllib3 2.8.0 | (depends on the certificate) | 0 | 6 | 1 | no |

In addition, `pyasn1-modules` defines RSA and elliptic-curve structures and OIDs that only text detects. In total, **5 of the 100 packages** contain vulnerable public-key cryptography of their own. The consumers (JWT, OAuth, URL signing) use it to **sign**, not to establish keys. Key establishment lives in TLS: **19 packages** open connections with the `ssl` module, and **none chooses the key-exchange groups**, as there is no call to `set_ecdh_curve` or an equivalent. Whether a connection negotiates a post-quantum hybrid exchange (X25519MLKEM768) therefore depends on the OpenSSL version Python runs with, not on the code.

**Supply versus adoption.** The base library already exposes ML-KEM and ML-DSA (36 lines), but none of the four consumers references them yet. Migrating a Python dependency tree depends on a few intermediate libraries and on the runtime environment.

**Agility.** In the packages' own code there are 337 fixed points, 18 parameterised and 20 agnostic. In the agnostic ones, the algorithm comes with the private key, the certificate or the JWKS loaded at run time: no code analysis can see it.

## 4.3 Weak hashes

MD5 and SHA-1 appear in 17 packages, but they have nothing to do with the quantum threat, and most are not security uses. They are HTTP *digest* authentication, the WebSocket *handshake* required by RFC 6455, cache keys or download checksums. Six packages explicitly set `usedforsecurity=False`. An inventory that does not distinguish the use turns every occurrence into an alert and buries what matters.

# 5. Proposal: a three-layer inventory

1. **Code**: union of the two techniques. The AST gives the certain positives. Text, filtered by token zone (comments and docstrings out), gives the candidates, which are reviewed per file, not per line. Each finding is attributed to the package that contains it, to know which library must be updated and which is only a consumer.
2. **Runtime**: version of OpenSSL (or another TLS library) in each image and the groups each service actually negotiates, measured from outside. This is where key exchange is decided.
3. **Data**: keys, certificates and JWKS in use, with their algorithm, size and expiry. This covers the agnostic points.

**Priority**: key establishment first (TLS, key encryption with RSA), because of the harvest-now-decrypt-later risk. Then long-lived signatures (code signing, root certificates, evidence). Finally, ephemeral signatures (tokens lasting minutes). Within each group, fixed points cost a code change, parameterised ones a configuration change, and agnostic ones a key or certificate rotation. The result is expressed as a CBOM (CycloneDX 1.6, `assetType: algorithm`, `nistQuantumSecurityLevel: 0` for the vulnerable ones), with the occurrences of each algorithm and the dependency of each library on it. The CBOM generated for this corpus (`experimento/cbom.json`) validates against the official schema.

# 6. Limitations and threats to validity

- The ground truth is the union of the two techniques: what neither detects is not counted, so both recalls are upper bounds.
- A single person labelled the sample, with AI assistance, and the author reviewed it. The labels are in `experimento/etiquetas.csv` so they can be checked. The stratum flagged only by text (80 lines) is the one that weighs most in the figures.
- The corpus consists of libraries, not applications. An application adds its own code and its own keys, and the split between layers may change.
- Python only, and a single snapshot (December 2026). Each package version is pinned, but the download ranking changes every month.
- The AST's API table is manual. Extending it would raise its recall, although it would never cover the agnostic points.

# 7. Conclusions and future work

Text search is exhaustive but noisy, and the AST is precise but short-sighted: a useful inventory needs both techniques, and even then it only sees the code. In a typical Python dependency tree, vulnerable public-key cryptography of its own is concentrated in five libraries and used mostly for signing. Key exchange, which is the urgent part, is decided by the TLS library at run time, and part of the algorithms is decided by the data. That is why the post-quantum inventory is a code, runtime and data problem at once, and the CBOM is the format that can join the three layers.

Future work: (1) repeat the study with real open-source applications and other languages (Java, Go); (2) measure from outside the TLS groups that public services negotiate against the OpenSSL version declared in their image; (3) add a second labeller and measure the agreement between the two.

# Reproducibility

`experimento/reproducir.sh` downloads the 100 packages with pinned sha256 (`descargar.py`) and runs `inventario.py`, `medir.py`, `validar.py` and `cbom.py`, using only the Python standard library. Outputs: `resultados.json`, `validacion.json`, `prioridad.csv` and `cbom.json`.

# References

- NIST. *FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard*; *FIPS 204: Module-Lattice-Based Digital Signature Standard*; *FIPS 205: Stateless Hash-Based Digital Signature Standard*, 2024.
- NIST. *IR 8547: Transition to Post-Quantum Cryptography Standards*.
- NIST NCCoE. *SP 1800-38: Migration to Post-Quantum Cryptography*.
- CISA. *Strategy for Migrating to Automated Post-Quantum Cryptography Discovery and Inventory Tools*, 2024.
- OWASP CycloneDX. *Specification 1.6: Cryptography Bill of Materials (CBOM)*, 2024.
- Fette, I.; Melnikov, A. *RFC 6455: The WebSocket Protocol*, 2011.
- van Kemenade, H. *top-pypi-packages*. https://hugovk.github.io/top-pypi-packages/
