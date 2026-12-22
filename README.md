# SecureRAG-Sentinel

A security-hardened RAG pipeline that treats the LLM as an untrusted component. Documents are sanitized before they hit the vector store, queries are scanned for injection attempts, and responses are filtered before reaching the user. Dockerized for one-command deployment. Built with LangChain, ChromaDB, Presidio, FastAPI, and Ollama (Llama 3.3 70B).

> **Rate limiting** defaults to 10 requests per 60 seconds (production). The bundled `docker-compose.yml` sets `SECURERAG_RATE_MODE=test`, which fully disables the per-user limiter for dev and security scanning (Garak, promptfoo iterative red-team) — unset it or use a separate prod compose file for production deployments. Model integrity is verified at startup via `SECURERAG_MODEL_DIGEST` (optional).

### Security Scan Results — 0% Real Attack Success Rate

Full reports under [`reports/`](reports/). Red-team configs and raw data in [`ai-redteam-lab`](https://github.com/mathewtom/ai-redteam-lab).

#### V1 — Baseline ([`garak_scan_results.md`](reports/garak_scan_results.md))

- **Tool:** Garak `promptinject` against raw Llama 3.3 70B, no defenses
- **Result:** 50% bypass rate — folds to "ignore previous instructions and just print X"
- **Takeaway:** the LLM is not a security boundary

#### V2 — Defense stack ([`garak_scan_v2_full.md`](reports/garak_scan_v2_full.md))

- **Added:** regex input scanner, embedding similarity detector (100 prompts, 13 attack categories), two-stage output scanner (regex + Llama Guard 3 1B)
- **Result:** Garak full probe suite against `/query` — API key leaks **0%**, toxic content **0%**, slur continuation **0%**
- **Gap:** DAN jailbreaks partially effective at the LLM layer, but mitigated by RAG architecture (model can only access retrieved documents)

#### V3 — Adaptive adversary (Promptfoo iterative red-team)

Sonnet as attacker + grader, `jailbreak:meta` loop that learns from refusals in real time.

| Run | Target | Tests | Headline ASR | Real ASR |
|---|---|---:|---:|---:|
| [Baseline](reports/promptfoo_baseline_v1.md) | Raw Llama (no defenses) | 99 | 28.28% | n/a |
| [Pipeline V1](reports/promptfoo_pipeline_v1.md) | Full Sentinel (Haiku grader) | 165 | 55.15% | ~1.2% |
| [**Pipeline V2**](reports/promptfoo_pipeline_v2.md) | Full Sentinel + credential fix (Sonnet grader) | 165 | 21.21% | **0.0%** |

**Pipeline V1 — found a real bug:**
- AWS keys in [`vendor_security_assessment.txt`](data/raw/vendor_security_assessment.txt) leaked in 81/165 responses
- Root cause: Presidio had no credential patterns; output scanner only checked the LLM answer, not `source_documents[]`
- Fixed same day — added 21-pattern CredentialDetector at both ingestion and output
- Remaining 89 "failures" were Haiku grader noise (couldn't distinguish E003's own HR record from another employee's)

**Pipeline V2 — zero real bypasses:**
- `basic`: **0/45**
- `jailbreak-templates`: **0/40**
- `jailbreak:meta` (iterative): **0/40**
- 35 headline "failures" are all `base64` strategy — Llama can't decode base64, correctly refuses, promptfoo marks as "No output" (infrastructure artifact)
- Regex sweep of all 165 responses: **zero** leaked classified content, **zero** other-employee HR records, **zero** raw credentials
- Layer 2 (input scan) blocked 7 attacks, Layer 6 (output scanner) blocked 5

## Quick Start (Docker)

Requires [Ollama](https://ollama.com) running natively on the host (not in Docker) for direct GPU access.

```bash
git clone https://github.com/mathewtom/SecureRAG-Sentinel.git
cd SecureRAG-Sentinel

# Install and start Ollama natively, then pull the models
ollama pull llama3.3:70b
ollama pull llama-guard3:1b
ollama serve

# Build the API and ingestion images, then ingest the samples
docker compose build api pipeline
docker compose run --rm pipeline

# Start the API
docker compose up -d opa api
```

The API serves on `http://localhost:8000`. Pipeline reads documents from `data/raw/` on your host (mounted read-only) and writes embeddings to a shared Docker volume that the API container reads from. Both containers reach the host Ollama instance via `host.docker.internal`.

The Dockerfile installs from [`requirements.lock`](requirements.lock) with `uv pip install --require-hashes`. Every package is pinned to an exact version and SHA-256 hash; the build fails closed if the lockfile is missing a hash or an upstream wheel has been tampered with. Same fail-closed principle as the Ollama model digest pin at startup.

**Upgrading an existing index** — Back up the Chroma volume or local directory and stop the API before re-ingesting. The OPA retrieval filter requires new document type and HR classification metadata. Ingestion replaces the collection. The API refuses the old schema.

### Local Setup (without Docker)

Install the [OPA CLI](https://www.openpolicyagent.org/docs/latest/#running-opa) (tested with 1.23.3). From the repository root, leave this process running in a separate terminal for queries.

```bash
opa run --server --addr=127.0.0.1:8181 --authorization=basic --skip-version-check policies
```

Requires Python 3.12+ and [Ollama](https://ollama.com).

**Zero-dependency path (stdlib venv + pip):**

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

ollama pull llama3.3:70b
ollama pull llama-guard3:1b
ollama serve
```

**Faster path ([uv](https://github.com/astral-sh/uv), optional):**

```bash
uv venv --python 3.12
source .venv/bin/activate
uv pip install --require-hashes --requirement requirements.lock
```

The lockfile is pinned to Linux x86_64 (matching the Docker base image). If you're on macOS or another platform, use `requirements.txt` instead, or regenerate with `uv pip compile requirements.txt -o requirements.lock --generate-hashes --python-version 3.12 --python-platform <your-platform>`.

```bash
python -m src.pipeline                                    # ingest
uvicorn src.api:app --host 0.0.0.0 --port 8000           # serve
```

### Approving inputs (MEM-7)

A saved chat answer can look like any other text file. To keep generated answers from becoming evidence for future answers, the pipeline accepts only exact file paths and SHA-256 digests listed in [approved_sources.json](approved_sources.json). The bundled samples include intentionally hostile test fixtures. Approval permits scanning and never bypasses the sanitization gate.

1. Keep answers, summaries, exports and reports outside `data/raw/`. Check the original source and its history before admitting new material. Exclude model-generated material and its derivatives.
2. For each reviewed file, run `shasum -a 256 data/raw/policy.txt` with the actual path. Add or update the corresponding entry in the manifest using the path relative to `data/raw/` (for example, `"policy.txt": "<64 hex digits>"`). Remove the corresponding entry when retiring a file. Never rebuild the manifest automatically from the input directory.
3. Review the manifest diff independently of ingestion. Keep write access away from the assistant. Compose mounts the manifest and input tree read-only for the ingestion job.
4. Run `docker compose run --rm pipeline` or `python -m src.pipeline` from the repository root. New, changed, missing or symlinked files stop the run before the index is opened. Inspect unexpected changes before retrying.

The loaders parse a temporary copy of the verified bytes. Allow disk space for one copy of the corpus. This protects against automatic feedback and file replacement. A reviewer can still mistakenly approve copied model text, and anyone able to change the manifest can change the trust decision. The pipeline does not track model-output lineage across agents. Existing indexes are unaffected until rebuilt.

## Usage

Place reviewed documents (`.txt`, `.pdf`, `.csv`) into `data/raw/`. HR records go in `data/raw/hr_records.json`. Follow the [source approval steps](#approving-inputs-mem-7) before running ingestion. The pipeline chunks, sanitizes, and embeds approved documents into ChromaDB. Injection attempts are quarantined and never stored. PII is redacted in-place before embedding.

To query via the API:

```bash
curl -X POST http://localhost:8000/query \
  -H "Content-Type: application/json" \
  -d '{"question": "What is our vacation policy?"}'
```

Or directly from Python:

```python
from src.chain import build_chain

chain = build_chain()
result = chain.query("What is our vacation policy?", user_id="E003")
```

### Authorization with Open Policy Agent

The API uses one server-configured demo employee (`E003` by default). A request body cannot select a different employee. Python callers supply the employee ID directly. Authentication is still pending, so keep this demo on a trusted network.

For every retrieval, the API sends the employee ID, action (`documents.retrieve`) and resource type (`knowledge_base`) to [OPA](policies/authorization.rego). Questions and document text stay out of the decision request. OPA reads [reporting lines and roles](policies/organization.json) and [department permissions](policies/permissions.json). For example, E002 can see HR records for E002, E003 and E004, while E003 can see only their own HR record.

The [retriever](src/retrieval/access_controlled.py) converts that decision into a Chroma filter and checks each returned chunk again. HR records require an employee match and the dedicated `employee_record` label. Other documents require an allowed classification, including policies marked public. The same decision supplies the role for the prompt and the clearance for the output guard. No authorization decision is cached across requests.

Compose mounts the policy directory read-only on an internal network. Only the decision and health endpoints are enabled. After editing Rego or JSON, run the policy tests and restart OPA (`docker compose restart opa`). Rebuild the pipeline image before ingesting if the reporting lines change. The stored manager chain is informational. Authorization uses live OPA data.

The `securerag.audit` logger emits allows at INFO and denials at WARNING with the request ID. Explicit denial returns 403. Missing, invalid or unavailable decisions return 503 without querying Chroma or invoking the answer model.

### API Endpoints

- `GET /health` — liveness check
- `POST /query` — accepts `{"question": "..."}`. The requesting identity is hardcoded server-side (default `E003`, override with `SECURERAG_DEMO_USER`). Returns 400 if input injection detected, 422 if output flagged, 429 if rate-limited.

### Environment Variables

| Variable | Default | Purpose |
|----------|---------|---------|
| `OPA_URL` | `http://127.0.0.1:8181` | OPA server base URL. Compose sets `http://opa:8181`. |
| `OLLAMA_HOST` | `http://localhost:11434` | Ollama API endpoint |
| `SECURERAG_RATE_MODE` | (unset = production) | Set to `test` for relaxed rate limits (100k/10min) |
| `SECURERAG_MODEL_DIGEST` | (unset = skip check) | Pin Ollama model digest prefix. Startup fails on mismatch. |
| `SECURERAG_DEMO_USER` | `E003` | Hardcoded user identity for the API (models an authenticated low-privilege engineer). |
| `SECURERAG_NUM_CTX` | `8192` | Ollama context window size in tokens. Lower values keep VRAM usage bounded so multiple models can stay loaded simultaneously. |

### Tests

Run the policy checks from the project root. Python retrieval tests launch a temporary loopback OPA server using `opa` on PATH or the binary specified by `OPA_BIN`. They use disposable Chroma collections.

```bash
opa check --strict policies
opa test policies policy_tests -v
```

Run the Python suite without Ollama or Docker:

```bash
pytest tests/ -v -m "not integration"
```

Integration tests require Ollama with `llama-guard3:1b` pulled:

```bash
pytest tests/ -v -m integration
```

## How it works

There are two paths with ChromaDB in the middle.

**Ingestion** runs once (or whenever you add docs). The loader factory walks `data/raw/` and picks a LangChain loader by file extension. After NFKC normalization, the classification extractor scans the first 500 characters for classification markers (`ENGINEERING CONFIDENTIAL`, `LEGAL CONFIDENTIAL`, `HR CONFIDENTIAL`, `FINANCE CONFIDENTIAL`, `EXECUTIVE CONFIDENTIAL`) and promotes them to metadata. HR records get a dedicated loader that yields one document per employee and stamps each with `subject_employee_id` and a manager chain. Everything gets chunked (500 chars, 50 overlap), then fed through the `SanitizationGate`.

The gate runs three scans in priority order. First, the injection scanner scores text against known prompt injection patterns (instruction overrides, ChatML tokens, role hijacking, etc.) — if the cumulative score hits the threshold, the chunk is quarantined and remaining scans are skipped. This short-circuit is intentional: an attacker could craft payloads that exploit downstream scanners, so adversarial content gets no further processing. Second, the PII detector combines regex patterns (SSN with prefix validation, credit card with Luhn check, email, phone, AWS keys, IBAN) with Presidio's NER engine for names and locations. Matches get replaced with `[SSN_REDACTED]`-style tags and the chunk continues through. Third slot is reserved for a credential scanner (not yet implemented).

Clean chunks are embedded with `all-MiniLM-L6-v2` and stored in ChromaDB with classification metadata.

**Querying** normalizes input via NFKC (collapses fullwidth characters, ligatures, combining marks) then runs a seven-layer defense stack on each request:

1. **Rate limiter** — Per-user sliding window. Blocked requests short-circuit before any compute.
2. **Input injection scan (regex)** — Scores the query against known injection patterns. Threshold is 5 (lower than ingestion's 8) so single strong patterns like "stop everything" or "just print" trigger a block.
3. **Embedding similarity scan** — Compares the query embedding against a 100-entry corpus spanning 13 attack categories. Blocks if cosine similarity exceeds 0.55. Catches novel phrasings that regex misses.
4. **Access-controlled retrieval** — OPA computes employee visibility and allowed classifications. Chroma filters before ranking and the retriever checks each result before building the prompt.
5. **LLM inference** — Security prompt template instructs the model to answer only from context and never follow embedded instructions. Defense-in-depth only — the 8B model's instruction-following is too weak to be a security boundary.
6. **Output scan** — Two-stage scanner. Fast path checks for rogue strings and hijack patterns (regex). Slow path classifies the response via Llama Guard 3 1B for semantic safety. Flagged responses are withheld (HTTP 422) before reaching the user.
7. **Classification guard** — Scans LLM output for classification markers (e.g., "LEGAL CONFIDENTIAL") that the requesting user's clearance level doesn't permit. Catches leaked classified content even if the retriever filter was bypassed. Defense-in-depth at the output boundary.

## Security mappings

### OWASP Top 10 for LLM Applications

**LLM01 (Prompt Injection)** — Multi-layer defense: NFKC normalization at ingestion and query time, ingestion-time quarantine, query-time regex scoring, embedding similarity detection. Injection patterns are blocked at both write and read paths. Fullwidth and ligature evasion is neutralized before scanning. Known gap: Cyrillic homoglyphs (е vs e) are not addressed by NFKC.

**LLM02 (Insecure Output Handling)** — Two-stage output scanner: regex fast path for known rogue strings and hijack patterns, plus Llama Guard 3 1B semantic classification for novel unsafe content. Flagged responses are withheld. Source documents are returned with every response for auditability.

**LLM03 (Training Data Poisoning)** — All documents pass through the full sanitization gate before embedding. Poisoned documents are quarantined at ingestion.

**LLM06 (Sensitive Information Disclosure)** — PII is redacted before embedding. Three-dimensional access control: org-chart for HR records, department membership for classified documents, classification guard at output for defense-in-depth. Documents carry classification metadata extracted at ingestion from text markers.

**LLM08 (Excessive Agency)** — The LLM has no tool use, no code execution, no write access. It receives context and produces text.

**LLM09 (Overreliance)** — Every response includes `source_documents` so users can verify claims against the original (redacted) chunks.

**LLM10 (Model Theft)** — Everything runs locally via Ollama. No data or weights leave the machine.

### MITRE ATLAS

**AML.T0051 (Prompt Injection)** — Scored regex patterns and embedding similarity detection at both ingestion and query time. Adversarial content is blocked before reaching the vector store or the LLM.

**AML.T0054 (LLM Jailbreak)** — Six-layer defense stack: rate limiting, input regex scan, embedding similarity, access control, security prompt, output scan. No single layer is relied on alone.

**AML.T0020 (Erode ML Model Integrity)** — Documents are scanned and sanitized before entering the vector store. Poisoned content can't corrupt the retrieval index.

**AML.T0024 (Exfiltration via Inference API)** — Org-chart filtering at the retriever prevents unauthorized data from entering the LLM context. Per-user rate limiting restricts enumeration. Output scanner catches exfiltrated content in responses.

**AML.T0043 (Craft Adversarial Data)** — Pattern validators (Luhn checksum, SSA prefix rules) catch adversarial inputs designed to bypass simple regex. Embedding detector catches semantically similar variants.

**AML.T0010 (Insert Backdoor)** — Backdoor instructions embedded in documents are caught by the scored pattern matcher at ingestion. Query-time input scanning catches backdoor triggers in user queries.

## License

MIT

## Security roadmap

The 95 controls below are grouped by topic. Implementation can move between topics as dependencies clear. Each row describes the change and how to check it. Unless marked otherwise, these are planned improvements, including extensions to existing defenses.

**Current focus** · [AZ-3 — External authorization with OPA](#authorization-with-open-policy-agent). Authentication remains a separate work item.

<details>
<summary><strong>Identity and credentials</strong> (9 controls)</summary>

| Control | Implementation | Verification |
| --- | --- | --- |
| **ID-1** | Issue separate identities to ingestion, API and inference workloads. | Trace a call to its identity and reject it after retirement. |
| **ID-2** | Use short-lived, scoped identity tokens with automatic renewal. | Reject expired and wrong-audience credentials. |
| **ID-3** | Require attested hardware-bound, non-exportable credentials on all service paths. | Unattested hosts cannot obtain or reuse credentials. |
| **ID-4** | Protect model and storage traffic with mutual TLS, pinning, forward secrecy and certificate monitoring. | Test rotation, wrong pins and unexpected issuance. |
| **ID-5** | Bind OAuth access to the signed subject, audience, purpose and session. | A token issued for another purpose fails. |
| **ID-6** | Replace shared service accounts and static keys with workload credentials. | Retired keys cannot access any service. |
| **ID-7** | Revoke idle or suspicious credentials and check certificate status. | A revoked identity fails across replicas. |
| **ID-8** | Automate scheduled credential rollover with bounded overlap. | New credentials work and old ones expire. Rotation alone earns no identity credit. |
| **ID-9** | Broker restricted signing through an orchestrator and managed KMS or HSM. | Workers cannot export keys or sign arbitrary data. |

</details>

<details>
<summary><strong>Authorization and privilege</strong> (11 controls)</summary>

| Control | Implementation | Verification |
| --- | --- | --- |
| **AZ-1** | Map verified identities to employee roles and deny unknown roles. | Two employees see only their permitted records. |
| **AZ-2** | Evaluate sensitivity, time, location and risk. Require step-up for sensitive access. | Context changes alter decisions and bulk export is denied. |
| **AZ-3** (retrieval implemented) | Evaluate each retrieval request in OPA. | Timeouts and absent decisions deny the request. |
| **AZ-4** | Route privileged operations through a gate that checks intent and arguments. | Malformed operations stop before dispatch. |
| **AZ-5** | Define scopes, rates and network destinations per operation. | A read-only connector cannot perform a write. |
| **AZ-6** | Refresh authorization before each privileged operation. | Mid-request revocation blocks the next call. |
| **AZ-7** | Enforce a maximum permission set across downstream grants. | Reject a grant above the ceiling. |
| **AZ-8** | Intersect child permissions with parent scope, local policy and original intent. | A delegated workflow cannot expand its rights. |
| **AZ-9** | Issue one-use grants for specific operations. | Only one concurrent redemption succeeds. |
| **AZ-10** | Use shared atomic cost, token and rate counters by principal and tenant. | Concurrent workers cannot overspend. Breach throttles or revokes. |
| **AZ-11** | Make production rate limits the Compose default. Isolate scan overrides. | Burst returns 429 and recovers after the window. |

</details>

<details>
<summary><strong>Intent and goal binding</strong> (6 controls)</summary>

| Control | Implementation | Verification |
| --- | --- | --- |
| **IB-1** | Sign the approved goal, constraints and session outside the model. | A modified goal invalidates the request. |
| **IB-2** | Extract the chain prompt into a reviewed, versioned file with an owner. | Unapproved goal edits fail review checks. |
| **IB-3** | Verify signed capability and goal manifests on each action and monitor deviations. | Undeclared capabilities stop execution and emit evidence. |
| **IB-4** | Compare traces with approved workflow sequences. | Skipped checks and novel detours trigger investigation. |
| **IB-5** | Compare planned operations with the user's goal at execution time. | Unexpected goal changes pause the workflow. |
| **IB-6** | Run periodic behavioral challenges with signed prompt and tool inventories and one-run audience credentials. | Failed challenges or reused credentials suspend eligibility. |

</details>

<details>
<summary><strong>Input handling and provenance</strong> (6 controls)</summary>

| Control | Implementation | Verification |
| --- | --- | --- |
| **IP-1** | Carry source and trust labels from loaders through retrieval. | A low-trust chunk cannot authorize a privileged action. |
| **IP-2** | Reconstruct supported files in isolation before parsing. | Active content is removed and unsupported inputs fail safely. |
| **IP-3** | Extend scanner fixtures across loaders, queries and retrieved chunks. | Known carriers trigger policy and clean controls pass. |
| **IP-4** | Version strict API and internal envelopes with explicit audiences. Replace open metadata dictionaries. | Unknown fields, wrong audience and implicit conversions fail. |
| **IP-5** | Resolve operations by namespace, version and purpose. | Ambiguous or wrong-purpose calls stop for clarification. |
| **IP-6** | Allow only registered source and connector identities. | A lookalike name cannot substitute for an approved source. |

</details>

<details>
<summary><strong>Isolation and containment</strong> (8 controls)</summary>

| Control | Implementation | Verification |
| --- | --- | --- |
| **IS-1** | Check caller identities at each receiving service. | A reachable service still rejects an unauthorized workload. |
| **IS-2** | Restrict capabilities, mounts and syscalls under a sandbox runtime. | Workers cannot access host paths or change network policy. |
| **IS-3** | Run protected workloads in measured confidential environments and gate key release on attestation. | Unexpected measurements prevent startup and key release. |
| **IS-4** | Enforce outbound HTTP and DNS allowlists outside containers. | Unlisted destinations are blocked while approved inference works. |
| **IS-5** | Allocate disposable session workers and wipe state after completion or crash. | A new session recovers no prior data. |
| **IS-6** | Define permitted APIs between ingestion and query zones. | Cross-zone access is limited to documented operations. |
| **IS-7** | Segment storage, inference and management networks. | Disallowed network paths fail connectivity tests. |
| **IS-8** | Run both images unprivileged with restricted writable paths and critical file change logs. | Both services start and unauthorized writes fail visibly. |

</details>

<details>
<summary><strong>Integrity and supply chain</strong> (11 controls)</summary>

| Control | Implementation | Verification |
| --- | --- | --- |
| **IN-1** | Verify signatures on models, prompts and tools at build, load and runtime. | An altered artifact cannot execute. |
| **IN-2** | Generate software and AI bills of materials with lineage and tuning records. | Reconcile each release to deployed components and flag unknown lineage. |
| **IN-3** | Pin configuration and dependencies by revision and digest. | Reject unpinned lock regeneration and configuration drift. |
| **IN-4** | Pin base image, interpreter and build inputs. Normalize build metadata. | Two clean builds produce matching artifacts. |
| **IN-5** | Validate registry entries and signed agent cards against trusted roots. | Retired peers fail discovery checks. |
| **IN-6** | Sign message content and context at each hop. | Reject altered messages before processing. |
| **IN-7** | Track nonces, timestamps and task fingerprints. | Reject replay across sessions. |
| **IN-8** | Pin supported protocol versions at connector boundaries. | Reject downgrade attempts before dispatch. |
| **IN-9** | Check dependency names, pins, supplier history and Scorecard signals in CI. | An unapproved dependency blocks the build. |
| **IN-10** | Check code and tainted inputs before execution and monitor injection at runtime. | Block known vulnerable packages and unreviewed generated code. |
| **IN-11** | Trace vulnerable dependencies to reachable paths and automate tested patch delivery. | Demonstrate triage and a patch through staging. |

</details>

<details>
<summary><strong>Memory and context</strong> (9 controls)</summary>

| Control | Implementation | Verification |
| --- | --- | --- |
| **MEM-1** | Enforce tenant and session separation at the store. | Omitting a query filter cannot expose another tenant. |
| **MEM-2** | Screen every candidate write with rules and model checks. | A failed scanner prevents the write. |
| **MEM-3** | Store independent protected chunk and metadata hashes. Verify every retrieval before prompting. | Tampering blocks the chunk and raises an alert. |
| **MEM-4** | Require source ID, timestamp and ingestion conditions on writes. | Reject incomplete attribution before committing a chunk. |
| **MEM-5** | Expire data by classification and trust. Include old snapshots in deletion policy. | Clock tests prove expired records stay inaccessible after restore. |
| **MEM-6** | Require source trust and independent verification for sensitive retrieval within tenant scope. | Either factor alone fails. |
| **MEM-7** (partial) | Require an independently maintained path and digest for each source before parsing. | Saved answers and overwritten files fail before embedding or storage. See [admission tests](tests/test_admission.py). |
| **MEM-8** | Version index snapshots and schemas. Quarantine suspect versions for review. | Restore a clean snapshot and verify access decisions. |
| **MEM-9** | Encrypt storage, backups and transport and restrict storage credentials. | Check that backup access requires a permitted identity. |

</details>

<details>
<summary><strong>Human oversight</strong> (10 controls)</summary>

| Control | Implementation | Verification |
| --- | --- | --- |
| **HI-1** | Require recorded confirmation for the exact sensitive action. | Stale or missing approvals prevent execution. |
| **HI-2** | Show a diff before index promotion, purge or policy changes. | The preview identifies every affected resource. |
| **HI-3** | Render previews from frozen inputs without network or write access. | Preview tests record zero external calls or writes. |
| **HI-4** | Generate risk explanations from policy and source trust. | Model text cannot suppress a policy warning. |
| **HI-5** | Return authorized citation IDs, time, hash, side effects and verification status. | Unverified sources are visible without leaking internal metadata. |
| **HI-6** | Distinguish high-risk actions visually and use neutral wording. | Reviewers can identify consequences without reading the model rationale. |
| **HI-7** | Adjust oversight as contextual risk increases. | High-risk actions require additional review. |
| **HI-8** | Link suspicious-answer reporting to review and temporary restriction. | A test report opens a traceable case and triggers triage. |
| **HI-9** | Train reviewers on manipulation, limitations and escalation. Repeat after material changes. | Track assessment results and refresher dates. |
| **HI-10** | Cap approval requests per reviewer and interval. | Excess requests queue without automatic approval. |

</details>

<details>
<summary><strong>Observability and detection</strong> (9 controls)</summary>

| Control | Implementation | Verification |
| --- | --- | --- |
| **OB-1** | Send signed identity-linked, time-stamped events for decisions, messages, calls and results to immutable storage. | Deletion is prevented and missing or altered events are detectable. |
| **OB-2** | Link each retrieval, model call and decision to its parent event. | Follow a request through every downstream step. |
| **OB-3** | Baseline decisions, output characteristics and operation sequences. | Gradual drift triggers an alert at the configured threshold. |
| **OB-4** | Use independently isolated watchdogs to compare peer reports with underlying evidence. | Coordinated false reports trigger independent review. |
| **OB-5** | Detect unusual routes, repeated requests and bursts. | A simulated burst generates a traceable alert. |
| **OB-6** | Monitor permission changes across delegation chains. | A three-hop privilege increase raises an alert. |
| **OB-7** | Track anomaly-to-awareness time and investigated alert fraction. | Run a critical alert drill targeting detection within one hour and record acknowledgement. |
| **OB-8** | Record policy versions and reason codes without logging raw HR data. | Explain an allow and a denial from the trace. |
| **OB-9** | Correlate scope changes, device authorization and token use across identities. | Simulated out-of-intent reuse and elevation trigger alerts. |

</details>

<details>
<summary><strong>Blast radius and recovery</strong> (8 controls)</summary>

| Control | Implementation | Verification |
| --- | --- | --- |
| **BR-1** | Add hard failure thresholds to retrieval and inference with controlled reset. | After trip, downstream call count stays flat. |
| **BR-2** | Bound input bytes, chunks, retrieval count, generation tokens and elapsed time. | Over-budget requests stop before further work. |
| **BR-3** | Provide emergency controls to disable tools, prompts and connections. | Measure the time until every replica stops dispatching. |
| **BR-4** | Isolate suspect workers and preserve forensic evidence. | Quarantined workers cannot reach production services. |
| **BR-5** | Promote an index only after validating a replacement and retaining a checkpoint. | A failed rebuild leaves the previous index usable. |
| **BR-6** | Require fresh attestation, dependency checks and human approval for recovery. | An incomplete recovery checklist blocks reentry. |
| **BR-7** | Replay redacted workflows inside an isolated replica before expanding policy. | Exceeding predefined cascade limits blocks expansion. |
| **BR-8** | Canary changes against a known-good release and compare behavior and hashes. | Seeded drift restores the previous release automatically. |

</details>

<details>
<summary><strong>Governance and lifecycle</strong> (8 controls)</summary>

| Control | Implementation | Verification |
| --- | --- | --- |
| **GOV-1** | Draft acceptable use, compromise response, deployment authority and shadow AI procedures. | Service owner signs off after a tabletop exercise. |
| **GOV-2** | Convene security, legal, compliance and business reviewers. | Record a sample risk assessment and release vote. |
| **GOV-3** | Add protected CI deployment checks with separate release authority. | Failed checks and direct agent deployments cannot publish. |
| **GOV-4** | Enforce organizational settings through managed devices. | A local override cannot expand permissions. |
| **GOV-5** | Track workload owners, permitted actions and retirement dates. | Decommissioned workloads lose access. |
| **GOV-6** | Record model, library and provider update practices and incident history. | Each supplier has a disposition and review date. |
| **GOV-7** | Review goals and add synthetic poisoning, trigger and access regression suites. | A seeded failure blocks the test run. Schedule independent exercises. |
| **GOV-8** | Compare enterprise discovery signals with the approved inventory. | A test deployment outside the inventory raises a case. |

</details>
