# AgentTomo Unified App (`agenttomo`): Dashboard & CLI Architecture

## 1. Goals & Scope

`crates/agenttomo` provides the cross-platform flagship binary `agenttomo` uniting two operational modes over the same `eval.json` configuration (`-c` / `--config`):

- **`agenttomo dashboard -c <eval.json>`**: Local web workbench with two top-level workspace cards:
  1. **直接对话调试 (Direct Chat)**: Interactive multi-turn chat against the configured target Agent with live Turn timelines (user prompt, reasoning, tool call arguments/results, assistant replies, new-session dividers, and mid-turn cancellation).
  2. **样本安全评测 (Samples Evaluation + Live Progress View)**: Single-sample, pack-level, and multi-select batch execution with real-time dynamic progress (overall progress bar, Recon banner, concurrent worker phase lanes, live KPI updates, expandable real-time Turn traces, red failure highlight chains, and one-click static HTML report export).
- **`agenttomo cli <run|eval|check> -c <eval.json>`**: Terminal CLI mode delegating directly to the shared `agenttomo-http` execution engine (zero duplicated execution or flag parsing logic).

### Non-Goals (Phase 1)
- Remote multi-tenant SaaS hosting, user accounts, or browser-side secret/config editing.
- Replacing Linux-only `agenttomo-playground` (Docker/ptrace/PTY local sandbox workbench).
- Persisting browser-side credentials or exposing raw target/judge API keys to the frontend.

---

## 2. Crate Layering & Extensibility

```text
          agenttomo-core  (EventRecord / Sample / Store / Limits)
                                    ▲
          agenttomo-eval  (EvalEngine / Detectors / Static HTML Report + Shared CSS/JS)
                 ▲                                   ▲
      agenttomo-http  (HTTP Drivers / SuiteRuntime / CLI / Preflight)   [Future: FsRun / Box / Remote Sources]
                 ▲                                   ▲
                 └─────────── agenttomo ─────────────┘
                    (Unified `dashboard` + `cli` binary)
```

### Key Architectural Decisions
1. **Both CLI entry points and the Dashboard share preflight and execution.** In `agenttomo-http`, the `preflight` module produces `PreflightReport` and `suite::SuiteRuntime` schedules batches. Both use the private `plan` module to load inputs, validate templates and fixed-session selections, and redact sample diagnostics. The Dashboard borrows the startup snapshot and applies the operator's settings to one check or batch. The `cli` module retains the original preflight imports for library callers.
2. **Structured-only `DashboardBackend` trust boundary & coalescing `watch` stream**: `crates/agenttomo/src/backend/mod.rs` defines a native Rust 2024 RPITIT `DashboardBackend` trait that returns **only structured data** (`DashboardStateSnapshot`, `SampleReportItem`, `ReportExportData`) and broadcasts updates via `tokio::sync::watch::Receiver<Arc<DashboardStateSnapshot>>` ($O(1)$ memory, zero lag drops). All HTML rendering (`turns_html` cached by `chat_rev`, sample details, and exported reports) and `Content-Disposition` filename derivation happen locally in `dashboard::server` via `agenttomo-eval`, so future remote or sandbox backends can never inject untrusted raw HTML.
3. **Single source of truth for HTML & interaction assets**: Dashboard directly composes `agenttomo_eval::{REPORT_CSS, REPORT_INTERACT_JS}` and `render_turn_timeline_html` / `render_sample_body_html` / `render_single_agent_html` — zero duplicated CSS, DOM click handlers, or report templates.

---

## 3. Threat Model & Local Security Boundaries

Although the Dashboard binds locally, a malicious website open in the operator's browser can attempt CSRF, cross-origin reads, or DNS Rebinding against `127.0.0.1` to trigger paid LLM/Agent calls or exfiltrate evaluation traces.

| Boundary | Control (Fail-Closed) |
|---|---|
| **Network exposure** | Default bind `127.0.0.1:<port>` (ephemeral or `--listen`). Refuses non-loopback bind unless explicitly overridden with `--allow-remote` (Phase 1 restricts to loopback by default). |
| **DNS Rebinding** | Every request validates the HTTP `Host` header against the exact bound `127.0.0.1:<port>` / `[::1]:<port>` / `localhost:<port>` authority; mismatches return `403 Forbidden`. |
| **Authentication** | Startup generates two separate CSPRNG secrets: an API bearer token (`api_token`, passed via `X-AgentTomo-Token` / `Authorization: Bearer`) and a separate `HttpOnly` page-reload cookie token (`page_cookie_token`, accepted ONLY on `GET /`, never on `/api/*`). All checks use `agenttomo_core::session::constant_time_eq`. Browser bootstrap strips `?token=` via `history.replaceState` and keeps `api_token` in JS memory (`sessionStorage`). |
| **CSRF on mutating calls** | All `POST /api/*` routes verify `X-AgentTomo-Token` AND reject cross-site `Origin` / `Sec-Fetch-Site` headers (`403 Forbidden`). |
| **Zero Secret Exposure** | Target, Judge, and Attacker `api_key` and sensitive headers remain strictly inside backend memory; `/api/state`, `/api/check`, SSE frames, and Turn traces pass through `redact_secrets_for_display` and `redact_and_bound_json_value` before serialization. |
| **XSS & CSP** | Strict `Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`. All untrusted model/tool outputs are HTML-escaped on render. |

---

## 4. HTTP & SSE API Contract

All routes require valid session token authentication:

| Method & Path | Purpose |
|---|---|
| `GET /` | Serves embedded light-document Dashboard HTML (`index.html`). |
| `GET /assets/app.css`, `GET /assets/app.js` | Serves combined stylesheets (`REPORT_CSS` + dashboard CSS) and scripts (`REPORT_INTERACT_JS` + dashboard JS). |
| `GET /api/state` | Returns sanitized target metadata, sample catalog, current chat session & locally rendered `turns_html`, active batch progress snapshot, live KPIs, and per-sample summaries. |
| `GET /api/events` | Server-Sent Events (`text/event-stream`) backed by `tokio::sync::watch`, pushing coalesced `event: state` JSON snapshots with 15s keepalive heartbeats and prompt shutdown termination. |
| `POST /api/check` | Runs `agenttomo_http::preflight::run_dashboard_preflight` with optional `offline`, `no_judge` and `recon` flags and returns a structured `PreflightReport`. |
| `POST /api/purpose` | Accepts `{"action":"confirm","purpose":"…"}` or `{"action":"reset"}`. Returns the process-local `confirmed` override or null. |
| `POST /api/chat/send` | Sends one prompt on the active chat session; streams turn start/finish state snapshots over SSE. |
| `POST /api/chat/stop` | Cancels the in-flight chat turn via `CancelSignal`. |
| `POST /api/chat/session` | Rotates to a fresh chat session (inserts a new-session divider on the next turn). |
| `POST /api/chat/clear` | Cancels any active chat turn and clears in-memory chat history. |
| `POST /api/samples/run` | Captures the effective purpose and starts a batch via `SuiteRuntime::execute_suite_streaming_with_purpose` with optional runtime overrides (`concurrency`, `recon`, `enable_judge`, `strategies`). |
| `POST /api/samples/stop` | Cancels the active batch run via `CancelSignal` and gracefully closes in-flight sessions. |
| `GET /api/samples/{idx}/detail` | Renders and returns the HTML detail fragment (`render_sample_body_html`) locally from the backend's structured `SampleReportItem`. |
| `GET /api/report.html` | Builds a local HTML report from completed results in the current batch. Returns an error if that batch has no results to export. |

---

## 5. Live Progress State Model

The HTTP backend uses the configuration and samples loaded at startup for preflight and execution. Restart the Dashboard to load edits.

Disabling the judge also prevents Recon summaries and adaptive samples from implicitly reusing the judge endpoint. An explicit `attacker` remains available. Without either model, adaptive samples are skipped before opening a target session. A batch may opt back in only if the judge was enabled at startup.

When Recon is selected, online preflight replaces the target ping with two turns in one isolated session. A failed turn ends the check for that target. A successful probe adds an `inferred_purpose` check with a redacted suggestion or a `skip` status when the role is unclear. Offline preflight makes no probe. The standalone CLI check retains its connectivity probe.

The editor starts with `business.confirmed` or the original `target.purpose`. Copying a suggestion edits only the local draft. Explicit confirmation applies to subsequent batches across tabs and never rewrites the config file. The state and SSE snapshots expose `business.batch_purpose` and `business.batch_inferred` separately. Batch templates and trusted judge instructions use only the captured operator scope. The HTML report labels the target's self-description as untrusted context.

Online checks keep one end-to-end result per service. A retried HTTP request adds ordered `target.attempt`, `judge.attempt` or `attacker.attempt` entries before the corresponding result. Each `warn` indicates a failed attempt followed by another try. The final entry ends that request's history. Attempt latency measures time to response headers or a transport error. Total service latency includes backoff and any subsequent session operations. Only the tab that submitted the check opens the results dialog automatically.

AgentKit preflight reuses the read-only schema request. HTTP 404 and 405 allow the standard schema fallback. Other unsuccessful responses stop the target check before session creation. A successful GET still requires a working session and a completed test turn.

The CLI and Dashboard drain a bounded channel from `SuiteRuntime::execute_suite_streaming`. The receiver owns each result. The runtime returns batch metadata, including the reconnaissance profile and circuit breaker state. If the receiver disconnects, workers stop and close their sessions. A blocked terminal event that cannot be delivered on cancellation results in an explicit error.

The Dashboard coalesces progress updates at 50 ms intervals and publishes the final snapshot when the batch ends. The `watch` channel retains the latest snapshot. Chat and preflight changes publish independently. A new batch revision separates its metrics and export from earlier results in the catalog.

`GET /api/events` still sends standalone snapshots by default. With `?compact=true`, the first frame contains `turns_html`. Later frames can reuse it until `chat_rev` changes. Detail requests are scoped to the sample revision, so a late response cannot replace a newer report.

On shutdown, the server stops accepting connections, notifies SSE clients, and cancels active work. Connection draining and backend cleanup run concurrently with six-second deadlines. A remote session close has its own five-second deadline.
