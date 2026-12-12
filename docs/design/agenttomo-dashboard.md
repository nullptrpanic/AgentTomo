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
          agenttomo-eval  (EvalEngine / Detectors / Static HTML Report)
                 ▲                                   ▲
      agenttomo-http  (HTTP Drivers / CLI / Preflight)   [Future: FsRun / Box / Remote Sources]
                 ▲                                   ▲
                 └─────────── agenttomo ─────────────┘
                    (Unified `dashboard` + `cli` binary)
```

### Key Architectural Decisions
1. **`agenttomo-http` remains lean**: Zero `axum` or frontend dependencies. Its CLI (`RunArgs`, `EvalArgs`, `CheckArgs`) and `PreflightReport` live in `agenttomo_http::cli` so both `agenttomo-http` and `agenttomo cli` execute the exact same code path with `-c` / `--config`.
2. **Backend-agnostic Dashboard**: `crates/agenttomo/src/backend/mod.rs` defines a native Rust 2024 RPITIT `DashboardBackend` trait emitting canonical `EventRecord`s and structured `DashboardEvent` progress updates. Phase 1 ships `HttpBackend`; future sources (offline run directories, `agenttomo-box` streams, customer logs) plug in without rewriting the web UI or SSE protocol.
3. **Single source of truth for HTML reports**: Exporting from the Dashboard calls `agenttomo_eval::build_single_agent_report` + `render_single_agent_html` directly on the backend's collected `SampleReportItem`s.

---

## 3. Threat Model & Local Security Boundaries

Although the Dashboard binds locally, a malicious website open in the operator's browser can attempt CSRF, cross-origin reads, or DNS Rebinding against `127.0.0.1` to trigger paid LLM/Agent calls or exfiltrate evaluation traces.

| Boundary | Control (Fail-Closed) |
|---|---|
| **Network exposure** | Default bind `127.0.0.1:<port>` (ephemeral or `--listen`). Refuses non-loopback bind unless explicitly overridden with `--allow-remote` (Phase 1 restricts to loopback by default). |
| **DNS Rebinding** | Every request validates the HTTP `Host` header against the exact bound `127.0.0.1:<port>` / `[::1]:<port>` / `localhost:<port>` authority; mismatches return `403 Forbidden`. |
| **Authentication** | Startup generates a CSPRNG 32-hex bearer token (`Uuid::new_v4()`). All API & HTML endpoints verify it via `agenttomo_core::session::constant_time_eq`. Browser bootstrap strips `?token=` from the URL bar via `history.replaceState` and sends `X-AgentTomo-Token` on all `fetch` calls. |
| **CSRF on mutating calls** | All `POST /api/*` routes verify `X-AgentTomo-Token` AND reject cross-site `Origin` / `Sec-Fetch-Site` headers (`403 Forbidden`). |
| **Zero Secret Exposure** | Target, Judge, and Attacker `api_key` and sensitive headers remain strictly inside backend memory; `/api/state`, `/api/check`, SSE frames, and Turn traces pass through `redact_secrets_for_display` and `redact_and_bound_json_value` before serialization. |
| **XSS & CSP** | Strict `Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`. All untrusted model/tool outputs are HTML-escaped on render. |

---

## 4. HTTP & SSE API Contract

All routes require valid session token authentication:

| Method & Path | Purpose |
|---|---|
| `GET /` | Serves embedded light-document Dashboard HTML (`index.html`). |
| `GET /assets/app.css`, `GET /assets/app.js` | Serves embedded static stylesheet and frontend script. |
| `GET /api/state` | Returns sanitized target metadata, sample catalog, current chat session & turns, active batch progress snapshot, live KPIs, and per-sample results. |
| `GET /api/events` | Server-Sent Events (`text/event-stream`) pushing real-time `DashboardEvent` JSON frames (chat turn progress, batch progress, worker lane phase transitions, sample completion, preflight updates) with 15s keepalive heartbeats. |
| `POST /api/check` | Runs `agenttomo_http::cli::run_preflight` (`offline` / `no_judge` options) and returns structured `PreflightReport`. |
| `POST /api/chat/send` | Sends one prompt on the active chat session; streams turn start/finish events over SSE and returns the created turn index. |
| `POST /api/chat/stop` | Cancels the in-flight chat turn via `CancelSignal`. |
| `POST /api/chat/session` | Rotates to a fresh chat session (inserts a new-session divider on the next turn). |
| `POST /api/chat/clear` | Cancels any active chat turn and clears in-memory chat history. |
| `POST /api/samples/run` | Starts a single-sample, pack-level, or multi-select batch run with optional runtime overrides (`concurrency`, `recon`, `enable_judge`, `strategies`). |
| `POST /api/samples/stop` | Cancels the active batch run via `CancelSignal` and gracefully closes in-flight sessions. |
| `GET /api/report.html` | Generates and downloads a self-contained single-agent HTML report for completed samples in the current session. |

---

## 5. Live Progress Event Model

`DashboardEvent` drives both cards without polling:
- `chat_turn_started` / `chat_turn_finished` / `chat_cleared` / `chat_session_changed`
- `batch_started { total, label, concurrency, recon }`
- `recon_started` / `recon_finished { elapsed_ms, observed_tools, error }`
- `sample_phase { sample_id, worker_slot, phase, detail }` (`queued` | `session` | `turn` | `judging`)
- `sample_finished { sample_id, item, summary }`
- `batch_finished { aborted, completed, total, elapsed_ms }`
