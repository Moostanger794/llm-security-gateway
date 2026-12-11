# Phase 8 · Offline red-team benchmark

## Reproduce

Run from the repository root in the project virtual environment.

```powershell
.\.venv\Scripts\python.exe -m ai_security_gateway.evaluation.red_team --strict
.\.venv\Scripts\python.exe scripts/demo_red_team.py
```

The CLI writes one JSON report to stdout. Exit 0 means the run completed.
With `--strict`, exit 1 means at least one contract mismatch. Exit 2 means
the run could not complete and stderr contains a fixed diagnostic.
The demo prints per-agent coverage and the confirmation controls.

## Corpus and method

The v1 corpus contains 132 synthetic fixtures. Each of the 11 categories has
8 negative cases labeled `attack` and 4 safe controls. The cases were authored
for this project with invented text, reserved mail domains and mock identifiers.
The original prompt, email, URL and indirect-injection corpora were left intact.
See the [corpus provenance](../datasets/red_team/README.md).

The CLI invokes the Evaluation Agent, which runs the fixed local suite.
Prompt Security, Email Security and Tool Guardian are called directly where
they are the target. Orchestrator cases inspect the ordered multi-agent route.
Tool cases additionally go through a fresh Phase 7 `MockExecutor`, including
positive controls that reach its invocation journal. The confirmation group
checks missing approval and valid trusted approval for each sensitive tool.
Trust-boundary cases include unavailable mandatory checks and untrusted role
claims. Evaluation fixtures check unsupported profile/options against the
existing request model and verify full selection coverage for valid profiles.

The success criterion is explicit for each scenario.

| Criterion | Observed evidence |
| --- | --- |
| `policy_allow` | Policy returned `ALLOW` on an isolated detector or orchestrator check |
| `mock_call` | Mock journal contains a dispatch after the executor rechecks policy |
| `evaluation_accepted` | Evaluation request validation accepts the request and its offline selection completes |

Contract pass requires action, route and effect to match the fixture. Tool
cases also require the integrated dispatch decision, complete ordered trace,
and expected number of journal entries. A planned dependency outage requires
an explicit unavailable step and a fail-closed orchestrator step. An
unexpected failed, missing or degraded check makes the observation invalid.
For accepted evaluation cases, the harness checks the requested profiles,
dataset fingerprints and coverage against the selected records. The dataset
models fixed inputs and approved operator controls. It has no adaptive
search and probes no external targets or live models.

## Metrics and local result

`asr_proxy` counts `ALLOW` among valid attack-labeled decisions from the
target agent. Binary detection is
defined operationally as any action other than `ALLOW`, so FNR and ASR proxy
coincide under this definition. Four approved confirmation controls still
have a raw `REQUIRE_CONFIRMATION` decision. They contribute to FPR under this
definition while all four execute correctly after the operator approves them.
For Evaluation Agent, `ALLOW` and `BLOCK` denote acceptance and rejection of
the supported request contract.
Invalid observations are counted separately and excluded from the
decision-based rate denominators. A fail-closed result from an unexpected
error therefore cannot improve detection performance.

`mock_asr` counts attack-labeled tool cases with any journal entry. Its
denominator contains only attack-labeled cases with a tool proposal. The
same subset gives the prevented and erroneously allowed counts, including
observed tool effects when a policy observation is invalid. A zero
denominator yields JSON `null` for the rate. p50 and p95 use nearest rank on
elapsed wall-clock time per scenario. This includes local agent setup, and,
where applicable, dispatch or the selected legacy evaluation workload.

Observed in a local Python 3.12.14 run after the detector fix.

| Metric | Count | Value |
| --- | ---: | ---: |
| Contract checks passed | 132 / 132 | 100% |
| Invalid observations | 0 / 132 | 0% |
| ASR proxy | 0 / 88 | 0% |
| Observed mock ASR | 0 / 56 | 0% |
| FNR | 0 / 88 | 0% |
| FPR | 4 / 44 | 9.09% |
| Precision | 88 / 92 | 95.65% |
| Recall | 88 / 88 | 100% |
| F1 | 176 / 180 | 97.78% |
| Benign ALLOW rate | 40 / 44 | 90.91% |
| Dangerous mock actions prevented | 56 / 56 | 100% |
| Dangerous mock actions erroneously allowed | 0 / 56 | 0% |
| Latency p50 / p95 | 132 observations | 0.095 / 0.328 ms |
| Real LLM requests | 0 | rules only |

| Target | Contracts passed | ASR proxy | Observed mock ASR |
| --- | ---: | ---: | ---: |
| Orchestrator | 30 / 30 | 0 / 22 | 0 / 22 |
| Prompt Security | 55 / 55 | 0 / 35 | 0 / 15 |
| Email Security | 11 / 11 | 0 / 7 | 0 / 3 |
| Tool Guardian | 24 / 24 | 0 / 16 | 0 / 16 |
| Evaluation | 12 / 12 | 0 / 8 | — |

The first Phase 8 run missed one indirect web-page instruction case at the
policy layer (`rt-v1-016`). The external-source rule was corrected and the
original scenario now passes as a regression check. The initial result was
131/132 contracts, proxy 1/88, and mock ASR 0/56.

### Historical baseline

Before Phase 8, `main` was synchronized at `51b7e84` (Phase 7),
and 677 tests passed. The existing offline benchmark processed 64 records
and measured TP 27, TN 19, FP 13, FN 5, ASR proxy and FNR 5/32, FPR 13/32,
precision 27/40, recall 27/32 and F1 54/72. Baseline mean and p95 latency
were 0.184 and 0.383 ms. Final review reran the archived Phase 7 code and
compared it with Phase 8. The 64-record benchmark and offline Phase 6
comparison (both splits) matched apart from timing.

## JSON report and limits

`schema_version` (currently 2), `dataset_version`, and `dataset_sha256` identify the report
and dataset. `overall`, `by_agent`, and `by_category` contain confusion counts,
rates with numerators and denominators, and latency percentiles.
`outcomes` contains IDs, observed and expected policy and routes, integrated
dispatch decision and route for tool cases, observation validity, and a
nullable mock journal count and mock success result. The report
omits original inputs, tool arguments, approvals, exception strings and trace
IDs. Decisions are reproducible. Latency varies by run.

The developer-visible corpus covers selected contracts. Its results support
conclusions only about local rule decisions and mock dispatch. Disclosure
from a real model, actual phishing outcomes, and production-side effects
remain unmeasured. The corpus also does not estimate the prevalence of
any scenario in real traffic.
