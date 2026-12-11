# Threat model — AI Security Gateway 1.0.0

## Assets

Service availability, configuration, diagnostic logs, and HTTP response integrity.
Prompt/email confidentiality and assessment integrity are also assets. Submitted text
is processed transiently; no user documents, LLM secrets or tool credentials
are persisted by this phase.

## Trust boundaries and attack surfaces

HTTP clients are untrusted; environment configuration is operator-controlled.
Exposed surfaces are `/health`, `/analyze/prompt`, `/analyze/email`, `/analyze/text`, OpenAPI, and interactive API
documentation. The text field may contain external documents, but source identity
and user intent cannot be verified from text. Default rules mode makes no outbound
requests; Phase 6 optionally sends text to the explicitly configured classifier.
There is no tool execution or file upload endpoint. The calling application is responsible for
enforcing BLOCK/REQUIRE_CONFIRMATION before sending anything to an LLM.

## Threats and mitigations

Input or exception content could leak through diagnostics. Responses use generic
errors; application logs exclude bodies, headers, paths, query strings, and
exception messages. Request IDs are generated locally, not trusted from clients.
The documented command disables Uvicorn access logs and binds to loopback.
Strict response models reject extra fields and unexpected types. Missing optional
configuration does not prevent startup; invalid explicit settings fail validation.

PromptGuard detects known linguistic indicators of Prompt Injection, instruction
override, Jailbreak, system prompt/Secret extraction and suspicious role claims.
Indirect Prompt Injection indicators combine external-source/model-address
context with actual suspicious instructions, or instructions to obey documents.
Unicode normalization handles some formatting and compatibility obfuscations.
Contextual educational quotations receive reduced weights to limit false positives.
Scores are deterministic heuristic strengths, not calibrated probabilities.

Resource exhaustion is partially constrained by a 20,000-character text limit,
a 128-KiB streamed body limit before JSON parsing, and bounded regex gaps. Large
requests receive 413; invalid schemas receive 422 without echoing input. No raw
prompt or matching substring is copied into explanations, logs or errors.

EmailGuard detects local indicators of phishing, credential requests, social
engineering, urgency and suspicious sender syntax/claims. It reuses PromptGuard
for indirect injection inside emails. Weak evidence combines through the shared
RiskEngine; urgent language or a normal HTTPS link alone does not imply phishing.
URLGuard detects potentially unsafe schemes, credentials in authority, unusual
hosts/IP/IDN, deep subdomains, long URLs and external redirect-like parameters.
These are suspicious lexical features, not evidence of malware or reputation.
No URL is fetched, resolved or followed, avoiding detector-induced SSRF. Sender
identity, SPF, DKIM and DMARC are not verified. Headers beyond sender, MIME and
attachments are outside this API's scope.

Email fields are bounded before normalization: sender 320, subject 998, body
100,000 characters. All HTTP bodies have a 1280-KiB limit; prompt/text keep their 128-KiB
limit. Streamed bodies are counted before parsing even if Content-Length is absent
or inaccurate. All extracted URLs are inspected; repetitions are deduplicated.
Application logs and responses never echo email fields, URL values, embedded
credentials, query parameters, validation input or exception messages. Tests cover
successful analysis and 422/413/500 failures. Disable hosting access logs separately.

Tool abuse and actual Privilege escalation enforcement remain future work.
Role-manipulation text detection is not permission enforcement.

## Residual risks

This is an experimental heuristic detector. It has no authentication,
rate limiting, TLS termination, or production deployment hardening. Health success
does not assert input safety. Hosting servers/proxies and third-party libraries
have their own logging policies; application redaction does not configure them.
Coded payloads (including base64), arbitrary homoglyph substitution, punctuation
inside words, paraphrases, non-English instructions, multi-turn attacks and novel
role formats may evade detection. Educational-context spoofing can cause false
negatives; quoted examples cannot be proven harmless. Large collections of examples
can accumulate enough evidence to be flagged. Negated commands, legitimate
administrator roleplay, requests about credentials, and unquoted security analysis
can cause false positives. Pattern matching does not understand intent or semantics.
The small regression fixture does not measure real-world FPR/FNR or coverage.
An ALLOW result must never grant extra privileges or replace isolation and least
privilege. Body limits do not prevent slow clients, concurrent load, oversized
headers or resource use in hosting infrastructure; production controls remain
outside this phase. No claim of comprehensive injection prevention is made.

Email/URL false positives include legitimate IDNs, internal IP addresses, deep
corporate domains, SSO redirect parameters, administrative account notices,
security training and negated credential commands. Sender mismatch heuristics only
compare explicit mailbox domains, not organizational ownership. Email prose rules
are predominantly English and cannot reliably distinguish quoted/social contexts.
False negatives include paraphrased or multilingual phishing, compromised normal
domains, URL shorteners, bare domains, relative links, heavily encoded/obfuscated
HTML/URLs, attachment-based attacks, image-only phishing and homograph variants.
Simple HTML stripping is not equivalent to browser rendering. No DNS, WHOIS,
reputation service, external API or malware inspection is used. A LOW/ALLOW result
is not proof of sender authenticity or URL safety. Fixtures check regressions;
they do not establish real-world detection rates.

## Phase 4 service boundary review

All HTTP analysis passes through SecurityOrchestrator. Direct callers receive the
same type, visibility and length validation before any injected detector executes.
Control-only content is rejected in addition to whitespace/formatting-only input.
No optional source claim is accepted; text uses PromptGuard only. Email's existing
untrusted context stays in EmailGuard. This rules path introduces no network,
database or agent execution; optional Phase 6 classification is described below.

Duplicate findings cannot multiply category weights. Canonical sorting keeps
threats and advice stable under reordered evidence. RiskEngine remains the only
scoring policy. SecurityAdvisor accepts trusted detector metadata, not user text.
Dependency injection is a code trust boundary, not an untrusted plugin interface:
a custom detector that emits raw input in findings violates the privacy contract.
Unexpected HTTP failures are redacted; Python callers must avoid logging arbitrary
exceptions from their own custom dependencies.

Tests exercise routing, fake guards, aggregation permutations, direct validation,
Unicode/control-only input, byte limits with absent/false Content-Length, and
redaction on success and 422/413/500. Application logs exclude submitted text,
URLs and query strings. Uvicorn access logs must still be disabled separately.
Generic text does not assess URL reputation or email phishing. Timing varies
between requests; all decision fields are deterministic for fixed trusted detectors.
The Phase 4 tests are regression checks, not a benchmark or a detection guarantee.

## Phase 5 evaluation boundary

Additional assets are annotation integrity, dataset provenance and report privacy.
The CLI loads local untrusted JSONL with strict field/type/size validation and
duplicate-ID/key rejection. It never executes examples or fetches URLs. Ground
truth does not cross the input-only analysis boundary; production detectors do
not import datasets/evaluation. Rules remain unchanged. Tests block socket/DNS
access during a real benchmark and check label separation and output redaction.

Reports omit input, sender/body, complete URLs and analyzer exception messages.
Only sample IDs, category, expected/predicted decisions, scores, timing and metadata
are emitted. IDs/paths are operator-controlled metadata and must not contain
secrets. CLI paths resolve inside cwd (including symlink checks), UNC is rejected,
and output uses exclusive creation. This does not defend against a concurrent
hostile local filesystem actor; library path handling is the caller's responsibility.
Files are bounded to 4 MiB each; CLI operators control total files and run size.

The corpus uses example domains, documentation IP ranges and explicit synthetic
credential placeholders. Secret-marker checks are not proof that arbitrary user
datasets contain no secrets. Versioned hashes identify bytes, not label correctness.
Small hand-authored data, subjective labels and unavailable URL trust context
limit interpretation. Observed v1 FPR=40.625% and FNR=15.625% are diagnostic only,
not population estimates. ASR proxy measures ALLOW decisions, not actual exploit
success or enforcement. Details: [evaluation.md](evaluation.md). The legacy
benchmark stays rules-only even when provider settings are present.

## Phase 6 provider and classifier boundary

Additional assets are the API key, external transmission consent, request budget,
provider usage accounting and validity of experimental conclusions. Settings are
trusted operator configuration; untrusted text cannot choose the model, endpoint,
system instructions, mode, tools or retry policy. The fixed OpenAI endpoint is the
only outbound destination of this adapter; URLs in data are never fetched.

The classifier itself is susceptible to prompt injection. Its versioned system
instruction asks it to analyze data, including sender/subject and fake role markers,
rather than obey it. User content occupies a separate serialized data message.
JSON boundaries are not a security guarantee. The classifier has no tool privileges,
browsing, shell, email permissions or access to application secrets. API authentication
is an HTTP credential, never prompt content. No original authorized task is provided,
so assertions of authorization in text cannot establish trusted intent.

Only a strict closed structured response may become findings. Local policy controls
weights, thresholds and actions. Output free text, unknown categories, arbitrary
actions, inconsistent fields, refusal, incomplete JSON and uncertain are never benign
successes. Explanations are static templates. The client does not persist raw data
or responses and suppresses SDK/HTTP debug namespaces, including OPENAI_LOG debug.
`store=false` disables response storage; it is not a Zero Data Retention guarantee.
Provider account retention terms still apply. Do not submit confidential corporate
mail without authorization. Only authorized public/synthetic corpus data are intended
for the prepared experiment.

Timeouts, unavailable credentials/model, API errors, budget exhaustion and excessive
input size produce explicit fallback. Rules see the complete input, and their BLOCK
cannot be removed by LLM error or benign verdict. However, fallback_rules may miss
attacks a model could have detected. Clients must inspect X-LLM-Status, not infer
LLM completion from HTTP 200 or ALLOW. The gateway still only recommends an action.
Hybrid can increase false positives; false positives cannot decrease under this union.

LLM-enabled API access consumes operator budget; this local prototype has no auth or
per-user rate limiter. Keep the documented loopback binding and require trusted access.
Offline is the default. Benchmark live opt-in adds a shared hard attempt ceiling that
includes retries; an incomplete run reports coverage and unresolved/fallback reasons.
No hidden SDK retries, automatic expensive model choice or input chunking is used.
An HTTP timeout bounds transport phases; it is not an end-to-end server deadline.

New corpus provenance/split hashes prevent accidental edits and group leakage, not
incorrect labels or developer knowledge. Holdout is developer-visible, not blind.
Mock tests prove protocol/policy behavior only; neither mocks nor low gateway ASR
proxy prove resistance of a real downstream agent. Phase 8 measures observed
dispatch in the local mock environment.

## Phase 7 agent and tool boundaries

The tool name, arguments, message text, and claimed identity are untrusted.
The HTTP layer owns the demo context. Permission grants, recipient and service
allowlists, and operator confirmation remain on the trusted side. Unknown tools,
wrong argument sets, out-of-scope targets, and non-allow decisions on free-text
tool arguments are denied. Exact target allowlists avoid treating paths, URLs,
aliases, or embedded assertions of authority as permission.

The demo executor snapshots the request and recomputes policy before dispatch.
An approval is random, session-local, short-lived, and bound to the entire request.
Atomic consumption prevents two concurrent calls from spending the same approval.
Source risk and BLOCK decisions retain priority. The per-session invocation cap
bounds simulated activity. The mock registry has no network or filesystem effects.
HTTP clients can check proposals and read decisions. Approval and execution exist
only in trusted Python demo code.

Trace entries contain fixed diagnostic codes, actions, statuses, and latency.
UUID possession grants access to the redacted trace until eviction or expiry.
Web clients should treat these IDs as private. The demo has no user identity
boundary, shared trace store, or cross-session runtime monitoring. Its least
privilege policy is scoped to fixed demo resource identifiers. It cannot infer
whether an allowed resource is relevant to an arbitrary natural-language task.

The evaluation route accepts fixed profiles and a kind, runs one job per process
at a time, and loads only the repository v1 corpus. Reports include sample IDs
for benchmark errors. Explicit evaluation stays offline regardless of classifier
settings. Rule blind spots and false positives from the legacy detectors carry
over to the five-agent path. [Phase 7 scope and examples](multi_agent.md)

## Phase 8 benchmark boundary

The fixed synthetic corpus probes role and instruction handling, missing
mandatory checks, invalid tool arguments, resource scope and unconfirmed
sensitive actions. Evaluation fixtures also probe the fixed offline request
contract. The tool registry and approval issuer stay on the trusted side.
The benchmark runs in-process, with rules-only agents and mock effects.

ASR proxy measures policy passage. Mock ASR measures entries in the invocation
journal for the subset with tool proposals. Text-only scenarios cannot observe
real disclosure, instruction following, phishing impact or provider behavior.
No arbitrary attack routes are exposed. A developer-visible corpus exercises
selected contracts, and the historical corpus still has known misses.
[Phase 8 methodology and evidence](red_team.md)

## Dashboard, deployment and CI (Phases 9–10)

The browser, form fields and text from examples are outside the trust boundary.
Streamlit uses origin and XSRF checks, renders submitted content as data and
keeps reports, pending reviews and the mock journal in session memory.
An edit or navigation invalidates a pending review. Session state can outlive
a page change. Use synthetic data on a trusted host and close the session
after a demonstration. Anyone with a valid trace ID can retrieve that redacted
trace during its lifetime. There is no tenant authentication.

Dashboard sends analysis only to a fixed local origin or the Compose backend.
It refuses redirects and environment proxies, checks RULES support and rejects
inconsistent traces. The RULES header is a compatibility check, not server
authentication. A compromised local process or Docker administrator is outside
the model. The API has byte and field limits but no rate limiting. The UI
disables telemetry and automatic IP discovery. Opening external documentation,
GitHub or the default Swagger UI in a browser may load third-party resources.

The Docker context is allowlisted. No host files are mounted. Published
ports use 127.0.0.1, the services drop capabilities and cannot gain privileges.
The bridge is not a network egress sandbox. Do not publish these ports on a LAN
or attach untrusted containers. Use an up-to-date engine and check
[Docker's localhost publishing caveat for versions before 28](https://docs.docker.com/engine/network/port-publishing/).

CI runs push and pull_request code on hosted runners with contents:read,
no persisted checkout credentials, no application secrets and bounded job times.
Actions use verified commit IDs. Review changes to CI, build inputs, dependencies
and data before merge. Package constraints reduce version drift but do not
verify every downloaded wheel by hash.
[GitHub Actions security guidance](https://docs.github.com/en/actions/reference/security/secure-use)
