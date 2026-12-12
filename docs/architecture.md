# Architecture — AI Security Gateway 1.0.0

`create_app(Settings)` constructs a FastAPI instance with its own immutable
settings. The module-level `app` is the Uvicorn entrypoint. Settings load from
environment variables and an optional working-directory `.env`; defaults need
no network access, credentials, or database. Invalid configuration fails at startup.

Request flow: server-generated request ID → route → Pydantic response → completion
log with status and elapsed milliseconds. HTTP/validation errors use ErrorResponse;
unexpected route exceptions are redacted at the HTTP middleware boundary.
HealthResponse describes process liveness only. OpenAPI documents the contracts.

The lifespan configures the application logger and records startup/shutdown.
Logging is process-wide (as in Python's logging library); settings are per app.
The application's logger configuration does not replace third-party handlers.
Run Uvicorn with `--no-access-log` to avoid its raw-URL access logs.

## Prompt analysis

`POST /analyze/prompt` uses a strict PromptRequest and the shared SecurityResult
in `models/security.py`. Health and OpenAPI report the package version.
The `assessment` field makes SAFE/SUSPICIOUS/DANGEROUS explicit.

Flow: request logging boundary → bounded ASGI body reader → strict validation →
SecurityOrchestrator → PromptGuard → text-free Findings → RiskEngine →
SecurityAdvisor → SecurityResult → metadata-only log.
The sync analysis route runs in FastAPI's worker pool. PromptGuard is stateless;
no prompt is retained or sent to another service. Rules and weights are immutable
definitions in `security/rules.py`. No dependencies were added.

Text is limited to 20,000 original Python Unicode characters and must contain
visible content; both direct Python calls and API validate it. Direct calls raise
ValueError/TypeError; HTTP schema violations return the existing redacted 422.
The endpoint's ASGI middleware counts actual bytes before JSON parsing, returning
redacted 413 above 128 KiB even without or with an inaccurate Content-Length.
It also covers the trailing-slash route before redirect handling. This is not
a general server-level header/concurrency/rate limit.

Normalization uses Unicode NFKD, case folding, removal of formatting/combining
marks, and punctuation/whitespace folding. It handles compatibility forms,
zero-width characters and punctuation between words; it is not a general decoder.
Bounded-gap regex rules identify verbs and protected targets. Heuristics recognize
serialized privileged role markers and co-occurrence of an external source,
model address, and strong instruction evidence.

Quoted examples with an explanatory prefix receive weight × 0.15 only for that
span. An execution cue disables the discount. Other spans remain fully scored;
quotation alone is not an exemption. This context heuristic is deliberately
limited and cannot establish the author's true intent.

RiskEngine takes the maximum evidence weight per category, then computes
`round(1 - product(1 - weight), 6)`. Duplicate evidence does not inflate scores.
There is no randomness or learned calibration. Policy has continuous boundaries:
LOW ≤ .20 (ALLOW/SAFE), MEDIUM ≤ .50 (REQUIRE_CONFIRMATION/SUSPICIOUS),
HIGH ≤ .75 (BLOCK/DANGEROUS), otherwise CRITICAL (BLOCK/DANGEROUS).
`safe` is true exactly for SAFE. Explanations and recommendations use only static
rule metadata. Threats can appear even in a SAFE educational assessment.

Finding and RiskEngine separate evidence production from policy. The optional
Phase 6 classifier contributes findings without replacing local rules; details
are below. Tool guardian, runtime monitor and UI are outside this phase.

## Email analysis (Phase 3)

`POST /analyze/email` is a synchronous worker-pool route using strict EmailRequest
and the existing SecurityResult. EmailGuard validates original field lengths,
normalizes text/sender, collects Findings from email heuristics, URLGuard, and
PromptGuard.detect. SecurityOrchestrator calls detect and then the unchanged
RiskEngine.score/decide and SecurityAdvisor. These standalone guards remain local
and unchanged. Phase 6 adds classification at the orchestrator boundary, not
inside the guards; there is no alternative scoring engine.

`email_normalization.py` owns shared API/direct-call limits: sender 320, subject
998, body 100,000 original Unicode characters. All fields are required, nonempty
and must have visible content. Malformed sender syntax becomes detector evidence.
NFKC and strict mailbox parsing handle display names; IDNA normalizes the domain.
An explicit email address in the display name with a different domain is a mismatch;
arbitrary brand/person names cannot be verified. Sender domains use URLGuard's
lexical hostname checks. A link domain differing from sender is not itself an alert.

Email prose uses existing NFKD/case folding, invisible mark removal and whitespace
normalization. HTML entities and simple bounded tags are handled; this is not a
browser or MIME parser. PromptGuard.detect checks the entire body, without the
20,000-character prompt endpoint limit. Both raw canonical text and readable HTML
are checked to preserve serialized role markers and detect instructions across tags.
Findings are deduplicated. Strong prompt findings (weight > .5, excluding credential
extraction alone) gain an indirect-injection context Finding (.65), since email is
an external source. PromptGuard rules and its educational quote handling are unchanged.

URLGuard returns static, text-free `suspicious_url` Findings. `extract_urls` returns
first-seen unique links from subject and body, including HTML attributes. Explicit
`scheme://`, protocol-relative, www and selected unsafe scheme forms are recognized;
bare domains/relative paths are not guessed. Entity decoding and trailing prose
punctuation trimming are deterministic; no URL is followed and no link-count cutoff
hides later links. Hostname parsing errors are Findings, not exceptions in the API.

| Evidence | Weight |
| --- | --- |
| Urgency alone / account-loss pressure | .10 / .30 |
| Direct credential request / login request with URL | .65 / .25 |
| Malformed or suspicious sender, explicit display-address mismatch | .35 |
| Secrecy/payment pressure or account-loss + credential/login request | .45 social_engineering |
| Credential/login request + urgency, account loss, sender indicator or URL weight ≥ .20 | .45 phishing |
| HTTP / account-related URL keyword / unusual port | .10 / .20 / .20 |
| URL length >2048 / IDN or punycode / external redirect-like target | .25 / .35 / .35 |
| IP, unusual numeric host, single-label host, deep or domain-like subdomain | .45 |
| Concealed characters or deceptive separators | .45 |
| Invalid hostname pattern / malformed parse or IDNA | .50 / .55 |
| Embedded credentials / unsupported or unsafe scheme | .65 / .70 |

RiskEngine takes only the strongest URL finding across all URLs; duplicating URL
features does not inflate scores. Independent categories combine using the existing
formula and boundaries. Composite phishing evidence deliberately increases urgency
when signals co-occur. Correlated categories make this a conservative policy, not
a calibrated statistical estimate. Explanations preserve all unique reasons and
static advice without echoing sender, subject, body, URLs or query parameters.

RequestBodyLimit extends the previous byte-counting middleware to all HTTP routes:
1280 KiB by default, retaining 128 KiB for `/analyze/prompt`, `/analyze/text` and their slash variants.
The email budget covers worst-case surrogate-pair JSON escaping. Actual received
bytes are counted before JSON parsing regardless of Content-Length. Rejected input
receives existing redacted 413/422 responses with a server-generated request ID.
Application logs contain request metadata and analysis risk/action/time only.

## Verification

Unit tests cover fixtures, normalization, context, deterministic aggregation,
boundaries, direct-call validation and strict output models. HTTP tests cover
contracts and invalid/oversized input. Integration tests verify privacy and actual
ASGI chunks without trusting Content-Length. `scripts/smoke_prompt.py` starts a
real Uvicorn process and checks health plus safe/dangerous prompts, emails and text over TCP, followed by graceful shutdown.
The Phase 1 OpenAPI route-set assertion includes the new endpoint; its other
regression assertions remain unchanged.

## Orchestration service (Phase 4)

```text
Client / direct Python caller
  |
  v
FastAPI strict schemas + byte limit (HTTP only)
  |
  v
SecurityOrchestrator (validates direct calls too)
  |
  +-- prompt/text --> PromptGuard.detect
  |
  +-- email -------> EmailGuard.detect
                       +--> PromptGuard.detect
                       +--> URLGuard.detect
  |
  v
Unique Findings, canonical ordering
  |
  v
RiskEngine.score / decide (one shared policy)
  |
  v
SecurityAdvisor (static metadata, deduplicated reasons/advice)
  |
  v
SecurityResult
```

`orchestration/orchestrator.py` exposes analyze_prompt(text), analyze_text(text),
and analyze_email(sender, subject, body). Constructor injection accepts structural
TextDetector/EmailDetector protocols, RiskEngine and SecurityAdvisor. The HTTP
get_orchestrator dependency creates a service per request and can be overridden
in tests. No request data or findings are stored on instances or in globals.
Injected implementations must be stateless trusted code returning text-free findings.

The orchestrator invokes detect, not legacy analyze wrappers, so email composition
is scored once. It does not run email analysis on plain text or double-run email's
nested detectors. Exact findings are deduplicated before scoring; distinct findings
within a category retain the existing maximum-weight semantics. Sorted threats,
reasons and recommendations are independent of detector traversal order. Only
processing_time_ms is nondeterministic. Existing standalone guard analyze methods
remain for compatibility; the API uses the common service exclusively.

TextRequest inherits PromptRequest validation (strict string, no extra fields,
20,000 original characters). No source/context parameter is introduced. Existing
lexical contextual detection remains unchanged. Shared visible-content validation
now also rejects control-only strings such as NUL for all service entry points.
Direct invalid arguments raise static TypeError/ValueError messages without input;
unexpected internal failures propagate to the HTTP redaction boundary (500).
The advisor only formats trusted findings and the score, never raw input. It is
not a classifier, a second policy engine or an external model.

## Local evaluation (Phase 5)

The installed `evaluation` subpackage contains strict JSONL loading (`dataset.py`),
an input-only adapter and CLI (`benchmark.py`), and metric aggregation (`metrics.py`).
The default three versioned files contain 64 project-authored samples; regression
fixtures are separate. The legacy and Phase 7 analysis paths do not load evaluation datasets.
Prompt/text/email call public SecurityOrchestrator methods. Standalone URLs call
URLGuard.detect and the existing RiskEngine.score/decide, without an API endpoint.
No production model, rule, score threshold or advisor behavior changes.

Only kind and input reach the adapter. Labels and expected actions are compared
after predictions; positive means not safe (URL: assessment != SAFE). Reports
contain identifiers and predictions, never raw content. Metrics include FPR/FNR,
ALLOW-based ASR proxy and action agreement, with per-kind/category breakdowns.
Timing wraps each adapter call using perf_counter; P95 uses nearest rank.
Dataset hashes, versions and configuration support reproduction. CLI has controlled
errors, cwd-confined paths and exclusive output creation. Full definitions and
measured limitations are in [evaluation.md](evaluation.md).

## Optional LLM integration (Phase 6)

`create_app(settings, classifier=...)` composes one application-scoped classifier
and orchestrator. The client is lazy (no startup request), shared across worker
threads and closed in lifespan through `run_in_threadpool`. Synchronous analysis
routes remain in FastAPI's worker pool; provider calls never run directly on the
async event loop. Tests verify health remains responsive during a blocked fake call.
Default settings and the legacy benchmark stay rules-only.

`SecurityOrchestrator.analyze_with_metadata(ClassifierInput)` returns `Analysis`
containing the unchanged SecurityResult and separate AnalysisMetadata. Existing
`analyze_prompt/text/email` methods continue to return SecurityResult; configured
hybrid services use the same new path. There is no mutable `last_status`.

```text
Validated source -> unchanged guards -> original findings ----+
       |                                                    |
       +-> opt-in classifier -> validated verdict -> findings+-> RiskEngine once
                  |                                              -> Advisor
                  +-> status/tokens/attempts -> per-call metadata
```

PromptGuard is not given an LLM; EmailGuard already composes PromptGuard, so one
email produces one classifier operation containing sender, subject and body.
Document source is supplied by the route; embedded role/source claims remain data.
No expected labels, prior scores or inferred trusted user task enter the classifier.
Rules process the full input even when LLM input is too large; there is no truncation
or automatic chunk fan-out. Explicit configured retries are counted HTTP attempts.

`llm/models.py` defines the closed verdict/reason/threat schema. `provider.py` uses
the official SDK's Responses API with JSON Schema, fixed endpoint, no tools,
`store=false`, zero SDK retries and explicit timeout/attempt budgets. API keys come
only from Settings; environment proxies and SDK endpoint overrides are ignored.
SDK environment custom headers are cleared on the adapter's client only. A final
transport guard rejects mismatched or duplicate Authorization/project/organization
headers after all SDK and HTTP request hooks. That same boundary owns atomic budget
reservation/commit/release and per-call transport-handoff counters. Client creation,
serialization and header failures spend no handoffs; transport timeouts do spend
their committed slot. See [llm_integration.md](llm_integration.md) for diagnostics
and the SDK-private compatibility seam.
`llm/policy.py` maps validated codes to local text-free Findings (weight .80 per
reported injection category; policy, not calibrated probability). The original
RiskEngine deduplicates categories by max weight; absence of LLM findings cannot
reduce rules risk. Hybrid FPR consequently cannot decrease on the same sample set.

Success requires a complete, consistent response. Errors/refusal/uncertain become
fallback metadata and preserve original findings. HTTP headers expose requested
mode, actual mode, status, reason, configured model and available token/attempt
counts; SecurityResult JSON stays unchanged. See [llm_integration.md](llm_integration.md).

The new comparison runner uses public `collect_findings` / `result_from_findings`
methods to apply the same rules and policy in each mode. It may reuse one in-memory
LLM outcome for llm-only and hybrid in a single run; no persistent raw cache exists.
Full-call latency includes shared provider wait, counted as a shared measured stage,
not a second paid request or a cache hit. See [evaluation_phase6.md](evaluation_phase6.md).

## Multi-agent analysis (Phase 7)

The `/agents/analyze` route passes a validated source and optional tool proposal
to the Orchestrator Agent with a server-owned context. For email it calls Email
Security for message indicators and Prompt Security for instruction analysis.
For prompt and document sources it calls Prompt Security directly. If present,
the tool proposal goes to Tool Guardian. Each required agent is called once.
The agents return evidence or policy decisions without invoking one another.

The Orchestrator uses the existing RiskEngine and SecurityAdvisor to score the
union of findings. The final action also respects the strictest individual
decision. A required check that fails or is unavailable blocks the proposal.
Optional provider failures switch Prompt Security to `fallback_*` diagnostics
with complete local rules. Only Prompt Security can call the classifier, using
the existing configuration gates and a finite Phase 7 request budget.

The trace store keeps a bounded set of redacted steps per application instance.
The HTTP surface supports analysis, checks, trace lookup and explicit offline
evaluation. The Python demo executor rechecks the full request and dispatches
only mock calls. A single-use approval is bound to the reviewed request and
the executor instance. Evaluation reuses the benchmark on v1 and runs rules-only
adapters for both profiles. [Phase 7 architecture and contracts](multi_agent.md)

## Offline red-team evaluation (Phase 8)

The CLI calls `EvaluationAgent.evaluate_red_team()` under the same concurrency
guard as legacy evaluation. The runner loads one versioned local corpus and
checks each target agent through its typed Phase 7 contract. Orchestrator cases
also verify the ordered trace. Tool scenarios use a fresh `MockExecutor` and
its invocation journal. The runner instantiates rules-mode agents directly.
Evaluation cases validate the existing request contract and check selected
coverage on the legacy offline profiles for supported requests.

The report contains aggregate and per-scenario measurements, with grouping by
target agent and category. Input text, arguments, trace IDs, and approval
tokens stay in memory. The Phase 8 entry point is CLI/Python only.
[Methodology and report schema](red_team.md)

## Security Dashboard (Phase 9)

Streamlit runs on 127.0.0.1:8501 and issues typed requests to the existing
FastAPI service at 127.0.0.1:8000. It uses GET /health for liveness, POST
/agents/analyze for evidence and the ordered trace, and POST /agents/evaluation
for the legacy v1 comparison. The gateway advertises support for the RULES
option in its health headers. The dashboard requires this capability before
submitting user data. POST /agents/analyze selects a server-side rules-only
orchestrator when the caller sends the X-Agent-Analysis-Mode header with
value rules. The default analysis mode for other callers follows server settings.

The Tool Guardian page owns one in-memory MockExecutor per Streamlit session.
The executor uses the project's DEMO_CONTEXT, mandatory analysis and single-use
approval mechanism. The UI offers approval for the reviewed proposal and drops
the pending action on edits or navigation. Approval tokens stay in the local
button handler. Phase 8 results come from the existing Python Evaluation Agent
entry point with the fixed corpus. These two paths use no HTTP execution route.

The UI renders returned metrics without recomputing policy scores. JSON exports
contain existing report models and session state retains results across page
changes. Archived Phase 5 and Phase 6 metrics come from separate versioned
reports. [Dashboard operations and experiment limits](dashboard.md)

## Release deployment (Phase 10)

The PowerShell launcher keeps loopback defaults. In Compose, a deployment flag
selects the fixed `backend:8000` origin and a container-local wildcard listener.
Both published ports bind to IPv4 loopback on the host. Compose delays Dashboard
until the API passes the RULES capability health check. The UI also verifies the
requested route, final trace action and evaluation completion before rendering.
Each service runs as UID 10001 with a read-only root and ephemeral /tmp.
The two images share source and versioned datasets. Only Dashboard receives
the archived metric reports and Streamlit configuration.

The offline release script checks both v1 adapters against Evaluation Agent,
runs Phase 6 on both splits, and measures Phase 8 through the existing runner.
It introduces no HTTP endpoint. [Reproduction and limitations](final_evaluation.md)

## Local research path (Phase 11)

Rules retains the five-agent HTTP route. On the host, explicit Local Qwen and
Hybrid selections use the Phase 6 Python contracts directly. OllamaClassifier
validates the installed digest, sends only ClassifierInput to a fixed loopback
chat endpoint and converts a closed reason code into ClassifierResponse.
No tools or external provider fallback are available. The shared RiskEngine
combines positive evidence by maximum per threat. Adding evidence cannot lower
a mandatory action. A failed model call leaves Local Qwen unresolved and Hybrid
explicitly marked as rules fallback. The offline Docker dashboard loads the
published aggregate comparison without contacting the host.

The [experiment](local_llm.md) shares one response between the two model modes
and pools individual observations across sequential splits without replay.
