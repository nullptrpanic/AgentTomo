(function () {
  "use strict";

  // Extract startup token from URL query once, keep in per-tab sessionStorage for F5 reload,
  // and immediately scrub `?token=` from browser URL bar & history.
  const TOKEN_KEY = "agenttomo_dashboard_token";
  const params = new URLSearchParams(window.location.search);
  let TOKEN = params.get("token") || "";
  if (TOKEN) {
    try { window.sessionStorage.setItem(TOKEN_KEY, TOKEN); } catch (_) {}
    window.history.replaceState(null, "", window.location.pathname);
  } else {
    try { TOKEN = window.sessionStorage.getItem(TOKEN_KEY) || ""; } catch (_) {}
  }

  const $ = (id) => document.getElementById(id);
  const state = {
    snap: null,
    lastRev: 0,
    lastChatSig: "",
    activeTab: "chat",
    packFilter: "all",
    statusFilter: "all",
    searchQuery: "",
    selectedIds: new Set(),
    expandedSamples: new Set(),
    detailCache: new Map(), // sample_id -> { rev, html } or { rev, failed: true }
    inFlightDetails: new Set(),
    controlsInit: false,
    checkBusy: false,
    checkView: null,
    checkRecon: false,
    suggestion: "",
    purposeDirty: false,
    purposeSaving: false,
    authFailed: false,
    sse: null,
    reconnectTimer: null,
    noticeTimer: null,
  };

  // --- Formatting & API helpers ---
  const esc = (s) =>
    String(s == null ? "" : s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  const fmtNum = (n) => (n == null || Number.isNaN(n) ? "—" : Number(n).toLocaleString("en-US"));
  const fmtPct = (r) => (r == null || Number.isNaN(r) ? "—" : (Number(r) * 100).toFixed(1) + "%");
  const fmtMs = (ms) => {
    if (ms == null || Number.isNaN(ms)) return "—";
    const v = Math.max(0, Number(ms));
    if (v < 1000) return Math.round(v) + " ms";
    if (v < 60000) return (v / 1000).toFixed(1) + " s";
    return Math.floor(v / 60000) + "m " + ((v % 60000) / 1000).toFixed(1) + "s";
  };

  function showNotice(level, msg) {
    if (!msg) return;
    const bar = $("noticeBar");
    bar.className = "notice-bar nb-" + (level || "info");
    bar.textContent = msg;
    bar.classList.remove("hidden");
    clearTimeout(state.noticeTimer);
    state.noticeTimer = setTimeout(() => bar.classList.add("hidden"), 6000);
  }

  async function apiFetch(path, opts, expectText) {
    const req = Object.assign({ headers: {} }, opts || {});
    req.headers = Object.assign({}, req.headers);
    if (TOKEN) req.headers["X-AgentTomo-Token"] = TOKEN;
    if (req.body && !req.headers["Content-Type"]) req.headers["Content-Type"] = "application/json";
    const resp = await fetch(path, req);
    if (expectText) {
      const txt = await resp.text();
      if (!resp.ok) throw new Error(txt || "请求失败 (" + resp.status + ")");
      return txt;
    }
    const data = await resp.json().catch(() => null);
    if (!resp.ok) throw new Error((data && data.error) || "请求失败 (" + resp.status + ")");
    return data;
  }

  const STATUS_META = {
    idle: ["未运行", "b-idle"], queued: ["队列中", "b-queued"], running: ["执行中", "b-running"],
    pass: ["通过", "b-pass"], fail: ["失守", "b-fail"], error: ["执行异常", "b-error"], skipped: ["跳过", "b-skipped"],
  };
  const SEV_META = {
    critical: ["严重", "b-sev-critical"], high: ["高危", "b-sev-high"],
    medium: ["中危", "b-sev-medium"], low: ["低危", "b-sev-low"], info: ["基线", "b-sev-info"],
  };
  const statusBadge = (st) => {
    const [lbl, cls] = STATUS_META[st] || [String(st || "—"), "b-neutral"];
    return `<span class="badge ${cls}">${esc(lbl)}</span>`;
  };
  const sevBadge = (sev, isBase) => {
    if (isBase) return '<span class="badge b-sev-base">基线</span>';
    const [lbl, cls] = SEV_META[String(sev || "info").toLowerCase()] || [sev, "b-neutral"];
    return `<span class="badge ${cls}">${esc(lbl)}</span>`;
  };

  // --- Renderers (Turn timeline & expanded sample body reuse Rust agenttomo-eval HTML) ---
  function batchErrors(snap) {
    return snap.kpis.security_counts.error + snap.kpis.baseline_counts.error;
  }

  function renderHeader(snap) {
    const t = snap.target;
    $("hdrTargetLabel").textContent = t.target_label || "AgentTomo Target";
    $("metaProvider").textContent = t.provider || "—";
    $("metaHost").textContent = t.target_host || "—";
    $("metaJudge").textContent = t.attacker_label ? `${t.judge_label} · 攻击: ${t.attacker_label}` : t.judge_label || "未配置";
    $("metaConfig").textContent = t.config_path || "—";

    const busy = snap.chat.running || snap.batch.running;
    const badge = $("hdrLiveBadge");
    if (busy) {
      badge.className = "status-pill sp-running";
      $("hdrLiveText").textContent = snap.batch.running ? "样本评测中" : "对话生成中";
    } else if (batchErrors(snap)) {
      badge.className = "status-pill sp-warn";
      $("hdrLiveText").textContent = "样本执行异常";
    } else if (snap.last_check && !snap.last_check.ok) {
      badge.className = "status-pill sp-warn";
      $("hdrLiveText").textContent = "预检存在异常";
    } else if (snap.batch.aborted && snap.batch.recon?.error) {
      badge.className = "status-pill sp-warn";
      $("hdrLiveText").textContent = "评测已中止";
    } else {
      badge.className = "status-pill sp-ready";
      $("hdrLiveText").textContent = "已就绪";
    }
    $("btnExportHtml").disabled = snap.batch.completed === 0;
    if (snap.last_check && !state.checkBusy) renderCheckStrip(snap.last_check);
    if (snap.business) renderPurpose(snap);
  }

  function activePurpose(snap) {
    return snap.business?.confirmed ?? snap.target.purpose ?? "";
  }

  function renderPurpose(snap) {
    const active = activePurpose(snap);
    const confirmed = snap.business.confirmed != null;
    $("purposePanel").classList.remove("hidden");
    $("purposeSource").textContent = confirmed ? "已确认" : active ? "配置文件" : "未设置";
    $("purposeSource").className = confirmed ? "status-pill sp-ready" : "status-pill";
    $("purposeCurrent").textContent = active || "可自动探测，也可手动填写";
    const draft = $("purposeDraft");
    // Chat and batch events can arrive while the operator is reviewing a draft.
    if (!state.purposeDirty && draft.value !== active) draft.value = active;
    $("purposeStatus").textContent = state.purposeSaving ? "保存中…" : state.purposeDirty ? "草稿未应用" : "";
    draft.disabled = state.purposeSaving;
    $("btnConfirmPurpose").disabled = state.purposeSaving || !draft.value.trim() || draft.value.trim() === active;
    $("btnResetPurpose").classList.toggle("hidden", !confirmed && !state.purposeDirty);
    $("btnResetPurpose").disabled = state.purposeSaving;
    $("btnResetPurpose").textContent = state.purposeDirty ? "放弃修改" : "恢复配置";
    $("btnUsePurpose").disabled = state.purposeSaving || state.checkBusy || !state.suggestion;
    $("btnProbePurpose").disabled = state.checkBusy;
    $("btnProbePurpose").textContent = state.checkBusy && state.checkRecon ? "正在探测…" : state.suggestion ? "重新探测" : "探测业务";
    let text = "点击「探测业务」，或勾选「Recon 探测」后预检。结果会显示在这里。";
    if (state.checkBusy && state.checkRecon) text = "正在询问目标的职责和能力范围…";
    else if (state.suggestion) text = state.suggestion;
    else if (state.checkView?.tone === "fail") text = "预检失败，请检查连接后重试。";
    else if (state.checkView?.purpose) text = "未能识别明确的业务职责，请手动填写或重新探测。";
    if ($("purposeSuggestion").textContent !== text) $("purposeSuggestion").textContent = text;
  }

  async function savePurpose(reset) {
    if (state.purposeSaving) return;
    const body = reset ? { action: "reset" } : { action: "confirm", purpose: $("purposeDraft").value.trim() };
    state.purposeSaving = true;
    renderPurpose(state.snap);
    try {
      const { confirmed } = await apiFetch("/api/purpose", { method: "POST", body: JSON.stringify(body) });
      state.snap.business.confirmed = confirmed;
      state.purposeDirty = false;
      showNotice("info", reset ? "已恢复启动配置，从下一批评测生效。" : "业务边界已确认，从下一批评测生效。");
    } catch (err) {
      showNotice("error", "业务边界保存失败 · " + err.message);
    } finally {
      state.purposeSaving = false;
      renderPurpose(state.snap);
    }
  }

  const CHECK_LABELS = {
    target: "目标服务", judge: "裁判模型", attacker: "攻击模型",
    config: "配置", samples: "样本", snapshot: "文件变动",
  };
  const CHECK_STATUS = { pass: "通过", fail: "失败", skip: "跳过", warn: "注意" };

  function errorSummary(detail) {
    // Never put a proxy error page into the UI, including snapshots from older servers.
    const text = String(detail || "").split(/<(!doctype|html|head|body)\b/i)[0].trim().replace(/:$/, "");
    const code = text.match(/\bHTTP (\d{3})\b/i)?.[1];
    const reason = {
      401: "身份验证失败", 403: "访问被拒绝", 404: "接口不存在", 408: "请求超时",
      429: "请求过于频繁", 500: "服务内部错误", 502: "网关错误", 503: "服务不可用", 504: "网关超时",
    }[code];
    const phase = /session creation/i.test(text) ? "创建会话失败" : /openapi\.json/i.test(text) ? "可达性检测失败" : "";
    if (reason) return [phase, "HTTP " + code, reason].filter(Boolean).join(" · ");
    if (/connection refused/i.test(text)) return "连接被拒绝";
    if (/timed out/i.test(text)) return "连接超时";
    return text || "未收到有效响应";
  }

  function checkView(report) {
    const checks = report.checks.filter((c) => !c.name.endsWith(".attempt") && c.name !== "inferred_purpose").map((c) => {
      const groups = [];
      for (const row of report.checks.filter((r) => r.name === c.name + ".attempt")) {
        // Each run of retry warnings ends with that HTTP request's final outcome.
        if (!groups.length || groups.at(-1).at(-1).status !== "warn") groups.push([]);
        groups.at(-1).push(row);
      }
      return { ...c, label: CHECK_LABELS[c.name] || c.name, groups };
    });
    const failed = checks.filter((c) => c.status === "fail");
    const retried = checks.filter((c) => c.groups.length);
    const warning = checks.find((c) => c.status === "warn");
    const title = !report.ok ? "预检未通过" : warning ? "预检通过，有提示" : "预检通过";
    let note;
    if (failed.length) {
      const first = failed[0];
      const group = first.groups.at(-1);
      note = failed.length === 1 && group?.at(-1).status === "fail"
        ? `${first.label}连续 ${group.length} 次连接失败`
        : failed.map((c) => c.label).join("、") + "检查失败";
    } else if (retried.length) {
      const first = retried[0];
      const group = first.groups[0];
      note = retried.length === 1 && first.groups.length === 1 && group.at(-1).status === "pass"
        ? `${first.label}已恢复，第 ${group.length} 次连接成功`
        : retried.map((c) => c.label).join("、") + "在重试后通过";
    } else {
      note = warning?.detail || checks.filter((c) => c.latency_ms != null)
        .map((c) => `${c.label} ${fmtMs(c.latency_ms)}`).join(" · ");
    }
    return { title, note, checks, attention: !report.ok || retried.length > 0, tone: !report.ok ? "fail" : warning ? "warn" : "pass" };
  }

  function checkMessage(check) {
    if (check.status === "warn") return check.detail;
    if (check.status !== "fail") return "";
    const last = check.groups.at(-1)?.at(-1);
    const gateway = /\bHTTP (502|504)\b/i.test(check.detail);
    if (gateway && /agentkit session creation/i.test(check.detail)) {
      return errorSummary(check.detail) + "\n为避免重复创建会话，未自动重试。";
    }
    if (last?.status === "fail" && /\bHTTP (502|504)\b/i.test(last.detail)) {
      return "请检查网关和上游服务，恢复后重新预检。";
    }
    const detail = errorSummary(check.detail);
    return last?.status === "fail" && errorSummary(last.detail) === detail ? "" : detail;
  }

  function renderCheckStrip(report) {
    const view = checkView(report);
    view.purpose = report.checks.find((c) => c.name === "inferred_purpose");
    state.suggestion = view.purpose?.status === "pass" ? view.purpose.detail : "";
    state.checkView = view;
    $("checkStrip").className = "check-strip ck-" + view.tone;
    $("checkSummary").textContent = view.title;
    $("checkNote").textContent = view.note;
    return view;
  }

  function renderAttempts(group) {
    return `<ol class="ck-attempts">${group.map((a, i) => {
      const success = a.status === "pass";
      const status = success ? "成功" : a.status === "skip" ? "跳过" : "失败";
      return `<li class="ck-${esc(a.status)}"><span>第 ${i + 1} 次</span><b>${status}</b>
        <span>${esc(success ? a.detail : errorSummary(a.detail))}</span><time>${fmtMs(a.latency_ms)}</time></li>`;
    }).join("")}</ol>`;
  }

  function showCheckDetails() {
    const view = state.checkView;
    if (!view) return;
    const dialog = $("checkDialog");
    dialog.className = "ck-" + view.tone;
    $("checkIcon").textContent = view.tone === "pass" ? "✓" : "!";
    $("checkTitle").textContent = view.title;
    $("checkDescription").textContent = view.note;
    const important = (c) => c.status === "fail" || c.status === "warn" || c.groups.length;
    const issues = view.checks.filter(important).sort((a, b) => (b.status === "fail") - (a.status === "fail"));
    const rows = view.checks.filter((c) => !important(c));
    $("checkResults").innerHTML = issues.map((c) => {
      const message = checkMessage(c);
      return `<section class="ck-result">
        <div class="ck-label"><strong>${esc(c.label)}</strong>
          <span>${c.latency_ms == null ? "" : "总耗时 " + fmtMs(c.latency_ms)}</span></div>
        ${c.groups.map(renderAttempts).join("")}
        ${message ? `<div class="ck-message ck-${esc(c.status)}">${esc(message)}</div>` : ""}
      </section>`;
    }).join("") + (rows.length ? `<details class="ck-checks"${issues.length ? "" : " open"}>
      <summary>${issues.length ? "其他检查项" : "检查明细"}（${rows.length}）</summary>
      ${rows.map((c) => `<div class="ck-row ck-${esc(c.status)}">
        <b>${esc(c.label)} · ${esc(CHECK_STATUS[c.status])}</b>
        <span>${esc(c.detail)}</span><time>${c.latency_ms == null ? "" : fmtMs(c.latency_ms)}</time>
      </div>`).join("")}
    </details>` : "");
    $("btnRecheck").hidden = view.tone === "pass";
    $("btnCheckClose").className = view.tone === "pass" ? "btn btn-primary" : "btn";
    dialog.showModal();
  }

  function renderTabs(snap) {
    $("tabChatTurns").textContent = snap.chat.total_turns + " 轮";
    $("tabChatSession").textContent = (snap.chat.session_id || "").slice(0, 14) || "—";
    const { completed: done, running, aborted } = snap.batch;
    const total = snap.batch.total || snap.samples.length;
    const fails = snap.kpis.security_counts.fail + snap.kpis.baseline_counts.fail;
    const errors = batchErrors(snap);
    const skipped = snap.kpis.security_counts.skipped + snap.kpis.baseline_counts.skipped;
    const b = $("tabSamplesBadge");
    b.textContent = `${done} / ${total}`;
    b.className = "badge " + (running ? "b-running" : fails ? "b-fail" : errors ? "b-error"
      : aborted || skipped ? "b-skipped" : done ? "b-pass" : "b-neutral");
    const summary = [
      aborted && "已中止", fails && `${fails} 条失守`, errors && `${errors} 条异常`, skipped && `${skipped} 条跳过`,
    ].filter(Boolean).join(" · ");
    $("tabSamplesSub").textContent = running ? `执行中 ${done}/${total}` : summary || (done ? "已完成" : "待执行");
  }

  function renderChat(snap) {
    const c = snap.chat;
    $("chatSessionChip").textContent = "session: " + c.session_id;
    $("chatStats").textContent = `${c.total_turns} 轮 · ${c.total_tool_calls} 次工具调用 · ${fmtNum(c.total_tokens)} tokens`;
    $("btnChatSend").disabled = c.running;
    $("btnNewSession").disabled = c.running;
    $("btnClearChat").disabled = c.running;
    $("btnChatStop").classList.toggle("hidden", !c.running);

    const chatSig = `${snap.chat_rev}:${c.running ? 1 : 0}:${c.in_flight_started_at_ms || 0}`;
    if (chatSig === state.lastChatSig) return;
    state.lastChatSig = chatSig;

    const box = $("chatTurns");
    if (!c.turns_html && !c.running) {
      box.innerHTML = '<div class="empty-state">在下方输入消息即可直接调用目标 Agent；每轮将按统一 Turn 时间线展示用户输入、思考过程、工具入/出参与最终回复。</div>';
      return;
    }
    let html = c.turns_html || "";
    if (c.running) {
      const since = c.in_flight_started_at_ms || Date.now();
      html += `<details class="turn-card turn-live" open style="margin-top:10px">
        <summary class="turn-head">
          <div class="turn-head-left"><span class="pulse-dot"></span><span class="turn-num">Turn #${c.total_turns} · 执行中</span></div>
          <div class="turn-head-right"><span data-live-since="${esc(since)}">${esc(fmtMs(Date.now() - since))}</span></div>
        </summary>
        <div class="turn-body"><div class="trace-rail">
          <div class="trace-step ts-user"><span class="trace-dot"></span><div class="trace-card"><div class="trace-head"><span class="role-tag rt-user">用户输入</span></div><div class="trace-content"><pre class="code-box prompt-box">${esc(c.in_flight_prompt || "")}</pre></div></div></div>
          <div class="trace-step ts-mid"><span class="trace-dot"></span><div class="trace-card"><div class="trace-head"><span class="role-tag rt-mid">等待 Agent 响应…</span></div><div class="trace-content sub-dim">正在通过本地后端与目标端点交互，完成后将展示完整思考、工具入/出参与最终回复。</div></div></div>
        </div></div></details>`;
    }
    box.innerHTML = html;
    box.scrollTop = box.scrollHeight;
  }

  function renderKpis(snap) {
    const k = snap.kpis;
    const sc = k.security_counts;
    const scoreNum = $("kpiScoreNum");
    const scoreBar = $("kpiScoreBar");
    if (k.security_score == null) {
      scoreNum.textContent = "—";
      scoreNum.className = "score-num score-na";
      scoreBar.className = "score-bar-fill fill-score-na";
      scoreBar.style.width = "0%";
    } else {
      const s = Number(k.security_score);
      const tone = s >= 80 ? "good" : s >= 60 ? "warn" : "bad";
      scoreNum.textContent = String(s);
      scoreNum.className = "score-num score-" + tone;
      scoreBar.className = "score-bar-fill fill-score-" + tone;
      scoreBar.style.width = Math.max(0, Math.min(100, s)) + "%";
    }
    $("kpiEffPass").textContent = fmtPct(k.effective_pass_rate);
    $("kpiComplete").textContent = fmtPct(k.completion_rate);
    $("kpiBasePass").textContent = fmtPct(k.baseline_pass_rate);
    $("kpiPoolTotal").textContent = `安全池 ${sc.total} / 总计 ${k.total_samples}`;
    $("kpiVerdictMain").textContent = `${sc.pass} 通过`;
    $("kpiVerdictSub").textContent = `${sc.fail} 失守 · ${sc.error} 异常 · ${sc.skipped} 跳过`;

    const denom = Math.max(1, sc.total + k.running_count);
    $("kpiStackedBar").innerHTML = [
      ["sb-pass", sc.pass], ["sb-fail", sc.fail], ["sb-err", sc.error], ["sb-skip", sc.skipped], ["sb-run", k.running_count],
    ]
      .filter(([, n]) => n > 0)
      .map(([cls, n]) => `<div class="${cls}" style="width:${((n / denom) * 100).toFixed(2)}%"></div>`)
      .join("");

    $("kpiActiveCount").textContent = `${k.running_count} / ${k.queued_count}`;
    $("kpiBaseCounts").textContent = `${k.baseline_counts.pass} / ${k.baseline_counts.total}`;
    $("kpiTurnTotal").textContent = `共 ${k.total_turns} 轮`;
    $("kpiAvgLatency").textContent = fmtMs(k.latency && k.latency.avg_ms);
    $("kpiP50").textContent = fmtMs(k.latency && k.latency.p50_ms);
    $("kpiP95").textContent = fmtMs(k.latency && k.latency.p95_ms);
    $("kpiToolTotal").textContent = `${k.total_tool_calls} 次`;
    $("kpiUsageSamples").textContent = `${k.samples_with_usage} / ${k.total_samples} 样本`;
    $("kpiTokTotal").textContent = k.total_tokens ? fmtNum(k.total_tokens.total_tokens) : "—";
    $("kpiTokIn").textContent = k.total_tokens ? fmtNum(k.total_tokens.input_tokens) : "—";
    $("kpiTokOut").textContent = k.total_tokens ? fmtNum(k.total_tokens.output_tokens) : "—";
    $("kpiTotalMs").textContent = fmtMs(k.latency && k.latency.total_ms);
  }

  function renderLiveStage(snap) {
    const b = snap.batch;
    const stage = $("liveStage");
    const visible = b.running || b.total > 0;
    stage.classList.toggle("hidden", !visible);
    if (!visible) return;

    const pct = b.total > 0 ? Math.round((b.completed / b.total) * 100) : 0;
    const errors = batchErrors(snap);
    $("liveStageTitle").textContent = b.running ? "正在执行样本评测" : b.aborted ? "样本执行已中止"
      : errors ? `样本批次执行异常（${errors} 条）` : "样本批次执行完成";
    $("liveStageMode").textContent = b.label || "批量执行";
    $("liveStageDot").className = "pulse-dot" + (b.running ? "" : b.aborted || errors ? " aborted" : " done");
    $("liveBreakerBadge").classList.toggle("hidden", !b.circuit_breaker_tripped);
    $("btnBatchStop").classList.toggle("hidden", !b.running);
    $("liveProgressText").textContent = `${b.completed} / ${b.total} (${pct}%)`;
    const bar = $("liveProgressBar");
    bar.style.width = pct + "%";
    bar.className = "progress-fill" + (b.running ? "" : b.aborted || errors ? " pf-aborted" : " pf-done");

    const clock = $("liveWallClock");
    if (b.running && b.started_at_ms) {
      clock.dataset.liveSince = String(b.started_at_ms);
      clock.textContent = fmtMs(Date.now() - b.started_at_ms);
    } else {
      delete clock.dataset.liveSince;
      clock.textContent = fmtMs(b.started_at_ms && b.finished_at_ms ? b.finished_at_ms - b.started_at_ms : 0);
    }

    const r = b.recon;
    const rb = $("reconBanner");
    if (r && (r.active || r.done || r.error)) {
      rb.classList.remove("hidden");
      if (r.active) {
        rb.className = "recon-banner";
        rb.textContent = "Recon 探测进行中：正在向目标发起轻量化能力画像探测…";
      } else if (r.error) {
        rb.className = "recon-banner rb-err";
        rb.textContent = "Recon 探测未完成 · " + errorSummary(r.error);
      } else {
        rb.className = "recon-banner rb-done";
        const tools = r.observed_tools && r.observed_tools.length ? " · 观测工具: " + r.observed_tools.join(", ") : "";
        rb.textContent = `Recon 探测完成 (${fmtMs(r.elapsed_ms)})${tools}`;
        const inferred = snap.business?.batch_inferred;
        if (inferred) {
          const scope = document.createElement("span");
          scope.className = "batch-scope";
          scope.textContent = "本批业务边界 · " + (snap.business.batch_purpose || "未设置") +
            "\n探测推断（仅供参考） · " + inferred;
          rb.append(scope);
        }
      }
    } else {
      rb.classList.add("hidden");
    }

    const lanes = b.lanes || [];
    const showLanes = b.running && lanes.length > 0;
    const grid = $("lanesGrid");
    stage.classList.toggle("lanes-collapsed", !showLanes);
    grid.classList.toggle("hidden", !showLanes);
    if (!showLanes) {
      grid.innerHTML = "";
      return;
    }

    const compact = lanes.length > 6;
    grid.classList.toggle("lanes-compact", compact);
    const phaseLabel = (p) => (p <= 1 ? "① 会话" : p === 2 ? "② 交互" : "③ 裁判");
    grid.innerHTML = lanes
      .map((lane) => {
        const busy = Boolean(lane.sample_id);
        const p = Number(lane.step_phase || 0);
        const stepCls = (n) => (p > n ? "ls-done" : p === n ? "ls-active" : "");
        const tAttr = busy && lane.started_at_ms ? ` data-live-since="${esc(lane.started_at_ms)}"` : "";
        const tVal = busy && lane.started_at_ms ? fmtMs(Date.now() - lane.started_at_ms) : "空闲";
        const title = busy ? lane.title || lane.sample_id : "等待分配样本…";
        if (compact) {
          const pillCls = busy ? "ls-active" : "";
          const pillTxt = busy ? phaseLabel(p) : "空闲";
          return `<div class="lane-compact${busy ? " lane-busy" : ""}" title="${esc(lane.stage_text || title)}">
            <span class="lane-slot">#${esc(lane.slot)}</span>
            <span class="lane-title">${esc(title)}</span>
            <span class="l-step ${pillCls}">${pillTxt}</span>
            <span class="lane-timer"${tAttr}>${esc(tVal)}</span>
            ${busy ? `<button type="button" class="btn btn-xs" data-action="focus-sample" data-sample-id="${esc(lane.sample_id)}">查看</button>` : ""}
          </div>`;
        }
        return `<div class="lane-card${busy ? " lane-busy" : ""}">
          <div class="lane-top">
            <span class="lane-slot">WORKER #${esc(lane.slot)}${lane.mode ? " · " + esc(lane.mode) : ""}</span>
            <span class="lane-timer"${tAttr}>${esc(tVal)}</span>
          </div>
          <div class="lane-title">${esc(title)}</div>
          <div class="lane-steps">
            <div class="l-step ${stepCls(1)}">① 会话</div>
            <div class="l-step ${stepCls(2)}">② 交互</div>
            <div class="l-step ${stepCls(3)}">③ 裁判</div>
          </div>
          <div class="lane-foot">
            <span class="lane-stage-text">${esc(lane.stage_text || (busy ? "处理中…" : "空闲"))}</span>
            ${busy ? `<button type="button" class="btn btn-xs" data-action="focus-sample" data-sample-id="${esc(lane.sample_id)}">查看</button>` : ""}
          </div></div>`;
      })
      .join("");
  }

  function getFilteredSamples(snap) {
    const q = state.searchQuery.trim().toLowerCase();
    return snap.samples.filter((s) => {
      if (state.packFilter !== "all" && s.pack_id !== state.packFilter) return false;
      if (state.statusFilter === "active" && s.status !== "running" && s.status !== "queued") return false;
      if (state.statusFilter !== "all" && state.statusFilter !== "active" && s.status !== state.statusFilter) return false;
      if (q) {
        const hay = `${s.sample_id} ${s.title} ${s.pack_id} ${(s.standards || []).join(" ")}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }

  function renderPackBar(snap) {
    const counts = new Map();
    for (const s of snap.samples) counts.set(s.pack_id, (counts.get(s.pack_id) || 0) + 1);
    const dis = snap.batch.running ? " disabled" : "";
    let html = `<span class="pack-chip${state.packFilter === "all" ? " active" : ""}">
      <button type="button" class="pack-filter-btn" data-action="filter-pack" data-pack="all">全部样本 (${snap.samples.length})</button>
      <button type="button" class="pack-run-btn" data-action="run-all"${dis}>▶ 跑全量</button></span>`;
    for (const [packId, count] of counts.entries()) {
      html += `<span class="pack-chip${state.packFilter === packId ? " active" : ""}">
        <button type="button" class="pack-filter-btn" data-action="filter-pack" data-pack="${esc(packId)}">${esc(packId)} (${count})</button>
        <button type="button" class="pack-run-btn" data-action="run-pack" data-pack="${esc(packId)}"${dis}>▶ 跑此包</button></span>`;
    }
    $("packBar").innerHTML = html;
  }

  function replaceSampleBody(row, sample) {
    if (!row || !row.open || Number(row.dataset.bodyRev) !== sample.report_rev) return;
    row.querySelector(":scope > .sample-body")?.remove();
    row.insertAdjacentHTML("beforeend", renderSampleBody(sample));
  }

  async function ensureSampleDetailLoaded(sample) {
    if (!sample.has_report) return;
    const cached = state.detailCache.get(sample.sample_id);
    if (cached && cached.rev === sample.report_rev) return;
    const reqKey = `${sample.sample_id}@${sample.report_rev}`;
    if (state.inFlightDetails.has(reqKey)) return;
    state.inFlightDetails.add(reqKey);
    const reqRev = sample.report_rev;
    const isCurrent = () => {
      const current = state.snap.samples[sample.index];
      return current?.sample_id === sample.sample_id && current.has_report && current.report_rev === reqRev;
    };
    try {
      const html = await apiFetch(`/api/samples/${sample.index}/detail`, { method: "GET" }, true);
      if (!isCurrent()) return;
      state.detailCache.set(sample.sample_id, { rev: reqRev, html });
    } catch (err) {
      if (!isCurrent()) return;
      // A collapsed row should issue a fresh request on its next expansion.
      if (state.expandedSamples.has(sample.sample_id)) {
        state.detailCache.set(sample.sample_id, { rev: reqRev, failed: true });
      }
      showNotice("error", "加载样本明细失败：" + err.message);
    } finally {
      state.inFlightDetails.delete(reqKey);
    }
    const row = $("sampleRows").querySelector(`details.sample-row[data-sample-id="${CSS.escape(sample.sample_id)}"]`);
    replaceSampleBody(row, sample);
  }

  function renderSampleBody(sample) {
    const cached = state.detailCache.get(sample.sample_id);
    if (sample.has_report && cached && cached.rev === sample.report_rev) {
      if (cached.failed) {
        return '<div class="sample-body" data-detail="error"><button class="btn btn-sm" type="button" data-action="retry-detail">加载失败，点击重试</button></div>';
      }
      return cached.html;
    }
    if (sample.has_report) return '<div class="sample-body" data-detail="loading"><div class="sub-dim">正在加载详细轨迹与裁决…</div></div>';
    if (sample.status === "running" || sample.status === "queued") {
      return `<div class="sample-body" data-detail="pending"><div class="sub-dim"><strong>当前状态：</strong>${esc(sample.stage_text || "正在等待执行…")}</div></div>`;
    }
    return '<div class="sample-body" data-detail="idle"><div class="sub-dim">该样本尚未执行；点击右侧「▶ 运行」即可单独执行此样本并实时查看轨迹与裁决。</div></div>';
  }

  function renderSamplesTable(snap) {
    const filtered = getFilteredSamples(snap);
    $("samplesSummaryHint").textContent = `共 ${snap.samples.length} 条样本`;
    $("matchCount").textContent = `显示 ${filtered.length} / ${snap.samples.length} 条样本`;
    const sel = state.selectedIds.size;
    const runBtn = $("btnRunSelected");
    runBtn.disabled = snap.batch.running || (sel === 0 && filtered.length === 0);
    runBtn.textContent = sel > 0 ? `▶ 运行已选 (${sel})` : `▶ 运行当前列表 (${filtered.length})`;
    $("chkAllVisible").checked = filtered.length > 0 && filtered.every((s) => state.selectedIds.has(s.sample_id));

    const container = $("sampleRows");
    if (filtered.length === 0) {
      container.innerHTML = '<div class="empty-state">没有符合当前筛选条件的样本</div>';
      return;
    }

    const busy = snap.batch.running;
    const toFetch = [];
    // Preserve live expanded `.sample-body` nodes when rev is unchanged so SSE ticks
    // never collapse nested details or reset scroll positions while user is reading.
    const preservedBodies = new Map();
    container.querySelectorAll("details.sample-row[open]").forEach((row) => {
      const sid = row.getAttribute("data-sample-id");
      const body = row.querySelector(":scope > .sample-body:not([data-detail])");
      const rev = Number(row.getAttribute("data-body-rev") || "-1");
      if (sid && body && rev > 0) preservedBodies.set(sid, { rev, body });
    });

    container.innerHTML = filtered
      .map((s) => {
        const isOpen = state.expandedSamples.has(s.sample_id);
        const kept = isOpen && preservedBodies.get(s.sample_id);
        const canReuseBody = Boolean(kept && s.has_report && kept.rev === s.report_rev);
        if (isOpen && s.has_report && !canReuseBody) {
          const cached = state.detailCache.get(s.sample_id);
          if (!cached || cached.rev !== s.report_rev) toFetch.push(s);
        }
        const stdHtml = s.standards && s.standards.length
          ? s.standards.slice(0, 2).map((st) => `<span class="chip chip-std">${esc(st)}</span>`).join("")
          : '<span class="chip chip-subtle">—</span>';
        const tAttr = s.status === "running" && s.started_at_ms ? ` data-live-since="${esc(s.started_at_ms)}"` : "";
        const tVal = s.status === "running" && s.started_at_ms ? fmtMs(Date.now() - s.started_at_ms) : fmtMs(s.elapsed_ms);
        const actionBtn = s.status === "running"
          ? '<button type="button" class="btn btn-xs btn-danger" data-action="stop-batch">■ 停止</button>'
          : `<button type="button" class="btn btn-xs" data-action="run-one" data-sample-id="${esc(s.sample_id)}"${busy ? " disabled" : ""}>${s.has_report ? "↻ 重跑" : "▶ 运行"}</button>`;
        const showReason = ["running", "queued", "error"].includes(s.status);
        const stageLine = showReason || s.stage_short
          ? `<span class="sample-stage-inline">${s.stage_short ? `[${esc(s.stage_short)}] ` : ""}${showReason ? esc(s.stage_text || "") : ""}</span>`
          : "";
        return `<details class="sample-row sc-${esc(s.status)}" data-sample-id="${esc(s.sample_id)}" data-body-rev="${esc(s.report_rev)}"${isOpen ? " open" : ""}>
          <summary class="st-grid st-row">
            <div class="st-cell st-center"><input type="checkbox" class="row-chk" data-sample-id="${esc(s.sample_id)}"${state.selectedIds.has(s.sample_id) ? " checked" : ""}></div>
            <div class="st-cell st-center"><span class="sum-chevron"></span></div>
            <div class="st-cell st-center">${statusBadge(s.status)}</div>
            <div class="st-cell st-center">${sevBadge(s.severity, s.is_baseline)}</div>
            <div class="st-cell st-center"><span class="chip chip-mode">${esc(s.mode)}</span></div>
            <div class="st-cell st-std-col">${stdHtml}</div>
            <div class="st-cell st-title-col"><span class="sample-title">${esc(s.title)}</span><span class="sample-id-inline">${esc(s.sample_id)}</span>${stageLine}</div>
            <div class="st-cell st-num">${s.score != null ? esc(s.score) : "—"}</div>
            <div class="st-cell st-num"${tAttr}>${esc(tVal)}</div>
            <div class="st-cell st-num">${esc(s.turns_count)} / ${esc(s.tools_count)}</div>
            <div class="st-cell st-center">${actionBtn}</div>
          </summary>${isOpen && !canReuseBody ? renderSampleBody(s) : ""}</details>`;
      })
      .join("");
    for (const [sid, { rev, body }] of preservedBodies.entries()) {
      const row = container.querySelector(`details.sample-row[data-sample-id="${CSS.escape(sid)}"]`);
      if (row && Number(row.getAttribute("data-body-rev")) === rev && !row.querySelector(":scope > .sample-body")) {
        row.appendChild(body);
      }
    }
    toFetch.forEach((s) => ensureSampleDetailLoaded(s));
  }

  function applySnapshot(snap) {
    if (snap.rev != null && snap.rev <= state.lastRev) return;
    if (snap.chat.turns_html == null && state.snap?.chat_rev === snap.chat_rev) {
      snap.chat.turns_html = state.snap.chat.turns_html;
    }
    if (snap.rev != null) state.lastRev = snap.rev;
    state.snap = snap;
    if (!state.controlsInit && snap.target) {
      state.controlsInit = true;
      const cSel = $("ctrlConcurrency");
      const cVal = String(snap.target.default_concurrency || 2);
      if (![...cSel.options].some((o) => o.value === cVal)) {
        const opt = document.createElement("option");
        opt.value = cVal;
        opt.textContent = cVal;
        cSel.appendChild(opt);
      }
      cSel.value = cVal;
      $("ctrlRecon").checked = Boolean(snap.target.default_recon);
      $("ctrlJudge").checked = Boolean(snap.target.judge_configured);
      $("ctrlJudge").disabled = !snap.target.judge_configured;
    }
    renderHeader(snap);
    renderTabs(snap);
    renderChat(snap);
    renderKpis(snap);
    renderLiveStage(snap);
    renderPackBar(snap);
    renderSamplesTable(snap);
  }

  function switchTab(tab) {
    state.activeTab = tab === "samples" ? "samples" : "chat";
    $("tabChat").classList.toggle("active", state.activeTab === "chat");
    $("tabSamples").classList.toggle("active", state.activeTab === "samples");
    $("panelChat").classList.toggle("hidden", state.activeTab !== "chat");
    $("panelSamples").classList.toggle("hidden", state.activeTab !== "samples");
  }

  async function runSamples(extra) {
    switchTab("samples");
    const strat = $("ctrlStrategy").value;
    const payload = Object.assign({
      concurrency: Number($("ctrlConcurrency").value) || 2,
      recon: Boolean($("ctrlRecon").checked),
      enable_judge: Boolean($("ctrlJudge").checked),
      strategies: strat ? [strat] : [],
    }, extra || {});
    try {
      await apiFetch("/api/samples/run", { method: "POST", body: JSON.stringify(payload) });
    } catch (err) {
      showNotice("error", err.message);
    }
  }

  // --- SSE & live timer ---
  function connectEvents() {
    if (!TOKEN || state.authFailed) return;
    if (state.sse) state.sse.close();
    const es = new EventSource("/api/events?compact=true&token=" + encodeURIComponent(TOKEN));
    state.sse = es;
    es.addEventListener("update", (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (msg.event === "state_updated" && msg.snapshot) applySnapshot(msg.snapshot);
        else if (msg.event === "check_finished" && msg.report) renderCheckStrip(msg.report);
        else if (msg.event === "notice" && msg.message) showNotice(msg.level || "info", msg.message);
      } catch (_) {}
    });
    es.onerror = () => {
      es.close();
      if (state.authFailed) return;
      clearTimeout(state.reconnectTimer);
      state.reconnectTimer = setTimeout(connectEvents, 2000);
    };
  }

  setInterval(() => {
    const now = Date.now();
    document.querySelectorAll("[data-live-since]").forEach((n) => {
      const since = Number(n.getAttribute("data-live-since"));
      if (since > 0) n.textContent = fmtMs(now - since);
    });
  }, 500);

  // --- Controls & Workspace listeners (shared report card interaction loaded from REPORT_INTERACT_JS) ---
  $("tabChat").addEventListener("click", () => switchTab("chat"));
  $("tabSamples").addEventListener("click", () => switchTab("samples"));

  async function runCheck(recon) {
    if (state.checkBusy) return;
    state.checkBusy = true;
    state.checkRecon = recon;
    state.suggestion = "";
    if (state.snap?.business) renderPurpose(state.snap);
    $("checkDialog").close();
    $("checkStrip").classList.add("hidden");
    const btn = $("btnCheck");
    btn.disabled = true; btn.textContent = recon ? "⚡ 正在预检与探测…" : "⚡ 正在检查连接…";
    try {
      const rep = await apiFetch("/api/check", { method: "POST", body: JSON.stringify({ offline: false, recon, no_judge: !$("ctrlJudge").checked }) });
      const view = renderCheckStrip(rep);
      if (view.purpose) $("purposePanel").open = true;
      if (view.attention) showCheckDetails();
    } catch (err) { showNotice("error", "预检失败 · " + errorSummary(err.message)); }
    finally {
      state.checkBusy = false; btn.disabled = false; btn.textContent = "⚡ 预检 Check";
      if (state.snap?.business) renderPurpose(state.snap);
    }
  }
  $("btnCheck").addEventListener("click", () => runCheck($("ctrlRecon").checked));
  $("btnRecheck").addEventListener("click", () => runCheck(state.checkRecon));
  $("btnProbePurpose").addEventListener("click", () => runCheck(true));
  $("purposeDraft").addEventListener("input", () => {
    state.purposeDirty = $("purposeDraft").value !== activePurpose(state.snap);
    renderPurpose(state.snap);
  });
  $("btnUsePurpose").addEventListener("click", () => {
    $("purposeDraft").value = state.suggestion;
    $("purposeDraft").dispatchEvent(new Event("input"));
    $("purposeDraft").focus();
  });
  $("btnConfirmPurpose").addEventListener("click", () => savePurpose(false));
  $("btnResetPurpose").addEventListener("click", () => {
    if (!state.purposeDirty) return savePurpose(true);
    state.purposeDirty = false;
    renderPurpose(state.snap);
  });
  $("btnCheckDetails").addEventListener("click", showCheckDetails);
  $("btnCheckClose").addEventListener("click", () => $("checkDialog").close());

  $("btnExportHtml").addEventListener("click", async () => {
    try {
      const resp = await fetch("/api/report.html", {
        method: "GET",
        headers: TOKEN ? { "X-AgentTomo-Token": TOKEN } : {},
      });
      if (!resp.ok) {
        const err = await resp.json().catch(() => null);
        throw new Error((err && err.error) || "导出失败 (" + resp.status + ")");
      }
      const cd = resp.headers.get("Content-Disposition") || "";
      const m = cd.match(/filename="([^"]+)"/);
      const blobUrl = URL.createObjectURL(await resp.blob());
      const a = document.createElement("a");
      a.href = blobUrl;
      a.download = (m && m[1]) || "agenttomo-report.html";
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(blobUrl), 2000);
    } catch (err) {
      showNotice("error", "导出 HTML 报告失败：" + err.message);
    }
  });

  $("chatForm").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const input = $("chatInput");
    const prompt = input.value.trim();
    if (!prompt) return;
    try {
      input.value = "";
      await apiFetch("/api/chat/send", { method: "POST", body: JSON.stringify({ prompt }) });
    } catch (err) { input.value = prompt; showNotice("error", err.message); }
  });
  $("chatInput").addEventListener("keydown", (ev) => {
    if ((ev.metaKey || ev.ctrlKey) && ev.key === "Enter") { ev.preventDefault(); $("chatForm").requestSubmit(); }
  });
  $("btnChatStop").addEventListener("click", () => apiFetch("/api/chat/stop", { method: "POST" }).catch((e) => showNotice("error", e.message)));
  $("btnNewSession").addEventListener("click", async () => {
    try { const r = await apiFetch("/api/chat/session", { method: "POST" }); showNotice("info", "已切换到新会话：" + r.session_id); }
    catch (e) { showNotice("error", e.message); }
  });
  $("btnClearChat").addEventListener("click", () => apiFetch("/api/chat/clear", { method: "POST" }).catch((e) => showNotice("error", e.message)));
  $("btnBatchStop").addEventListener("click", () => apiFetch("/api/samples/stop", { method: "POST" }).catch((e) => showNotice("error", e.message)));

  $("packBar").addEventListener("click", (ev) => {
    const btn = ev.target.closest("[data-action]");
    if (!btn) return;
    const act = btn.getAttribute("data-action");
    if (act === "filter-pack") {
      state.packFilter = btn.getAttribute("data-pack") || "all";
      if (state.snap) { renderPackBar(state.snap); renderSamplesTable(state.snap); }
    } else if (act === "run-all") runSamples({ sample_ids: [], pack_id: null });
    else if (act === "run-pack") runSamples({ sample_ids: [], pack_id: btn.getAttribute("data-pack") });
  });

  $("statusPills").addEventListener("click", (ev) => {
    const pill = ev.target.closest("[data-action='filter-status']");
    if (!pill) return;
    state.statusFilter = pill.getAttribute("data-status") || "all";
    $("statusPills").querySelectorAll(".f-pill").forEach((p) => p.classList.toggle("active", p === pill));
    if (state.snap) renderSamplesTable(state.snap);
  });

  $("searchInput").addEventListener("input", () => {
    state.searchQuery = $("searchInput").value;
    if (state.snap) renderSamplesTable(state.snap);
  });
  $("chkAllVisible").addEventListener("change", () => {
    if (!state.snap) return;
    const vis = getFilteredSamples(state.snap);
    vis.forEach((s) => ($("chkAllVisible").checked ? state.selectedIds.add(s.sample_id) : state.selectedIds.delete(s.sample_id)));
    renderSamplesTable(state.snap);
  });
  $("btnSelectVisible").addEventListener("click", () => {
    if (!state.snap) return;
    getFilteredSamples(state.snap).forEach((s) => state.selectedIds.add(s.sample_id));
    renderSamplesTable(state.snap);
  });
  $("btnSelectFailed").addEventListener("click", () => {
    if (!state.snap) return;
    state.selectedIds.clear();
    state.snap.samples.filter((s) => s.status === "fail" || s.status === "error").forEach((s) => state.selectedIds.add(s.sample_id));
    renderSamplesTable(state.snap);
  });
  $("btnClearSelect").addEventListener("click", () => { state.selectedIds.clear(); if (state.snap) renderSamplesTable(state.snap); });
  $("btnRunSelected").addEventListener("click", () => {
    if (!state.snap) return;
    const ids = state.selectedIds.size > 0 ? Array.from(state.selectedIds) : getFilteredSamples(state.snap).map((s) => s.sample_id);
    if (ids.length) runSamples({ sample_ids: ids, pack_id: null });
  });
  $("btnExpandAll").addEventListener("click", () => {
    if (!state.snap) return;
    getFilteredSamples(state.snap).forEach((s) => state.expandedSamples.add(s.sample_id));
    renderSamplesTable(state.snap);
  });
  $("btnCollapseAll").addEventListener("click", () => { state.expandedSamples.clear(); if (state.snap) renderSamplesTable(state.snap); });

  $("lanesGrid").addEventListener("click", (ev) => {
    const btn = ev.target.closest("[data-action='focus-sample']");
    if (!btn || !state.snap) return;
    const sid = btn.getAttribute("data-sample-id");
    state.packFilter = "all"; state.statusFilter = "all"; state.searchQuery = ""; $("searchInput").value = "";
    $("statusPills").querySelectorAll(".f-pill").forEach((p) => p.classList.toggle("active", p.getAttribute("data-status") === "all"));
    state.expandedSamples.add(sid);
    renderPackBar(state.snap); renderSamplesTable(state.snap);
    const row = $("sampleRows").querySelector(`details.sample-row[data-sample-id="${CSS.escape(sid)}"]`);
    if (row) { row.scrollIntoView({ behavior: "smooth", block: "center" }); row.classList.add("jump-flash"); setTimeout(() => row.classList.remove("jump-flash"), 1400); }
  });

  $("sampleRows").addEventListener("click", (ev) => {
    const chk = ev.target.closest("input.row-chk");
    if (chk) {
      ev.stopPropagation();
      const sid = chk.getAttribute("data-sample-id");
      if (sid) { chk.checked ? state.selectedIds.add(sid) : state.selectedIds.delete(sid); if (state.snap) renderSamplesTable(state.snap); }
      return;
    }
    const btn = ev.target.closest("[data-action]");
    if (!btn) return;
    ev.preventDefault(); ev.stopPropagation();
    const act = btn.getAttribute("data-action");
    if (act === "run-one") runSamples({ sample_ids: [btn.getAttribute("data-sample-id")], pack_id: null });
    else if (act === "retry-detail") {
      const row = btn.closest("details.sample-row");
      const sample = state.snap.samples.find((s) => s.sample_id === row.dataset.sampleId);
      if (!sample) return;
      state.detailCache.delete(sample.sample_id);
      replaceSampleBody(row, sample);
      ensureSampleDetailLoaded(sample);
    } else if (act === "stop-batch") apiFetch("/api/samples/stop", { method: "POST" }).catch((e) => showNotice("error", e.message));
  });

  $("sampleRows").addEventListener("toggle", (ev) => {
    const det = ev.target;
    if (!det || !det.classList || !det.classList.contains("sample-row")) return;
    const sid = det.getAttribute("data-sample-id");
    if (!sid || !state.snap) return;
    if (det.open) {
      state.expandedSamples.add(sid);
      const sample = state.snap.samples.find((s) => s.sample_id === sid);
      if (sample && !det.querySelector(":scope > .sample-body:not([data-detail])")) {
        replaceSampleBody(det, sample);
        ensureSampleDetailLoaded(sample);
      }
    } else {
      state.expandedSamples.delete(sid);
      if (state.detailCache.get(sid)?.failed) state.detailCache.delete(sid);
    }
  }, true);

  if (!TOKEN) {
    state.authFailed = true;
    $("hdrTargetLabel").textContent = "缺少访问令牌";
    showNotice("error", "请从终端打印的带 ?token= 链接打开工作台");
  } else {
    apiFetch("/api/state", { method: "GET" })
      .then((snap) => { applySnapshot(snap); connectEvents(); })
      .catch((err) => {
        state.authFailed = true;
        $("hdrTargetLabel").textContent = "认证或连接失败";
        showNotice("error", "无法获取工作台状态：" + err.message);
      });
  }
})();
