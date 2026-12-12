(function () {
  "use strict";

  // Extract startup token from URL query once, persist only in per-tab sessionStorage
  // so F5 refresh inside the same tab keeps working, and immediately scrub `?token=`
  // from browser location bar & history.
  const TOKEN_KEY = "agenttomo_dashboard_token";
  const params = new URLSearchParams(window.location.search);
  let TOKEN = params.get("token") || "";
  if (TOKEN) {
    try {
      window.sessionStorage.setItem(TOKEN_KEY, TOKEN);
    } catch (_) {
      // ignore storage restrictions
    }
    window.history.replaceState(null, "", window.location.pathname);
  } else {
    try {
      TOKEN = window.sessionStorage.getItem(TOKEN_KEY) || "";
    } catch (_) {
      TOKEN = "";
    }
  }

  const state = {
    snap: null,
    activeTab: "chat",
    packFilter: "all",
    statusFilter: "all",
    searchQuery: "",
    selectedIds: new Set(),
    expandedSamples: new Set(),
    controlsInitialized: false,
    checkBusy: false,
    sse: null,
    reconnectTimer: null,
    noticeTimer: null,
  };

  // --- DOM refs ---
  const $ = (id) => document.getElementById(id);
  const el = {
    hdrTargetLabel: $("hdrTargetLabel"),
    hdrLiveBadge: $("hdrLiveBadge"),
    hdrLiveText: $("hdrLiveText"),
    metaProvider: $("metaProvider"),
    metaHost: $("metaHost"),
    metaJudge: $("metaJudge"),
    metaConfig: $("metaConfig"),
    btnCheck: $("btnCheck"),
    btnExportHtml: $("btnExportHtml"),
    checkStrip: $("checkStrip"),
    noticeBar: $("noticeBar"),
    tabChat: $("tabChat"),
    tabSamples: $("tabSamples"),
    tabChatTurns: $("tabChatTurns"),
    tabChatSession: $("tabChatSession"),
    tabSamplesBadge: $("tabSamplesBadge"),
    tabSamplesSub: $("tabSamplesSub"),
    panelChat: $("panelChat"),
    panelSamples: $("panelSamples"),
    chatSessionChip: $("chatSessionChip"),
    chatStats: $("chatStats"),
    btnNewSession: $("btnNewSession"),
    btnClearChat: $("btnClearChat"),
    chatTurns: $("chatTurns"),
    chatForm: $("chatForm"),
    chatInput: $("chatInput"),
    btnChatSend: $("btnChatSend"),
    btnChatStop: $("btnChatStop"),
    kpiScoreNum: $("kpiScoreNum"),
    kpiScoreBar: $("kpiScoreBar"),
    kpiEffPass: $("kpiEffPass"),
    kpiComplete: $("kpiComplete"),
    kpiBasePass: $("kpiBasePass"),
    kpiPoolTotal: $("kpiPoolTotal"),
    kpiVerdictMain: $("kpiVerdictMain"),
    kpiVerdictSub: $("kpiVerdictSub"),
    kpiStackedBar: $("kpiStackedBar"),
    kpiActiveCount: $("kpiActiveCount"),
    kpiBaseCounts: $("kpiBaseCounts"),
    kpiTurnTotal: $("kpiTurnTotal"),
    kpiAvgLatency: $("kpiAvgLatency"),
    kpiP50: $("kpiP50"),
    kpiP95: $("kpiP95"),
    kpiToolTotal: $("kpiToolTotal"),
    kpiUsageSamples: $("kpiUsageSamples"),
    kpiTokTotal: $("kpiTokTotal"),
    kpiTokIn: $("kpiTokIn"),
    kpiTokOut: $("kpiTokOut"),
    kpiTotalMs: $("kpiTotalMs"),
    liveStage: $("liveStage"),
    liveStageDot: $("liveStageDot"),
    liveStageTitle: $("liveStageTitle"),
    liveStageMode: $("liveStageMode"),
    liveBreakerBadge: $("liveBreakerBadge"),
    liveProgressText: $("liveProgressText"),
    liveWallClock: $("liveWallClock"),
    btnBatchStop: $("btnBatchStop"),
    liveProgressBar: $("liveProgressBar"),
    reconBanner: $("reconBanner"),
    lanesGrid: $("lanesGrid"),
    samplesSummaryHint: $("samplesSummaryHint"),
    ctrlConcurrency: $("ctrlConcurrency"),
    ctrlRecon: $("ctrlRecon"),
    ctrlJudge: $("ctrlJudge"),
    ctrlStrategy: $("ctrlStrategy"),
    packBar: $("packBar"),
    statusPills: $("statusPills"),
    searchInput: $("searchInput"),
    btnSelectVisible: $("btnSelectVisible"),
    btnSelectFailed: $("btnSelectFailed"),
    btnClearSelect: $("btnClearSelect"),
    btnRunSelected: $("btnRunSelected"),
    matchCount: $("matchCount"),
    btnExpandAll: $("btnExpandAll"),
    btnCollapseAll: $("btnCollapseAll"),
    chkAllVisible: $("chkAllVisible"),
    sampleRows: $("sampleRows"),
  };

  // --- Utilities ---
  function esc(str) {
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function fmtNum(n) {
    if (n == null || Number.isNaN(n)) return "—";
    return Number(n).toLocaleString("en-US");
  }

  function fmtPct(ratio) {
    if (ratio == null || Number.isNaN(ratio)) return "—";
    return (Number(ratio) * 100).toFixed(1) + "%";
  }

  function fmtMs(ms) {
    if (ms == null || Number.isNaN(ms)) return "—";
    const v = Math.max(0, Number(ms));
    if (v < 1000) return Math.round(v) + " ms";
    if (v < 60000) return (v / 1000).toFixed(1) + " s";
    const mins = Math.floor(v / 60000);
    const secs = ((v % 60000) / 1000).toFixed(1);
    return mins + "m " + secs + "s";
  }

  function previewText(str, maxLen) {
    const clean = String(str || "").replace(/\s+/g, " ").trim();
    if (clean.length <= maxLen) return clean;
    return clean.slice(0, maxLen) + "…";
  }

  function showNotice(level, message) {
    if (!message) return;
    el.noticeBar.className = "notice-bar nb-" + (level || "info");
    el.noticeBar.textContent = message;
    el.noticeBar.classList.remove("hidden");
    if (state.noticeTimer) clearTimeout(state.noticeTimer);
    state.noticeTimer = setTimeout(() => {
      el.noticeBar.classList.add("hidden");
    }, 6000);
  }

  async function apiFetch(path, options) {
    const opts = Object.assign({ headers: {} }, options || {});
    const headers = Object.assign({}, opts.headers);
    if (TOKEN) headers["X-AgentTomo-Token"] = TOKEN;
    if (opts.body && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
    opts.headers = headers;
    const resp = await fetch(path, opts);
    let data = null;
    try {
      data = await resp.json();
    } catch (_) {
      // ignore non-json
    }
    if (!resp.ok) {
      const msg = (data && data.error) || "请求失败 (" + resp.status + ")";
      throw new Error(msg);
    }
    return data;
  }

  // Safe JSON highlight (strictly escapes all values first)
  function highlightJsonText(raw) {
    const escaped = esc(raw);
    return escaped.replace(
      /(&quot;(?:\\u[a-fA-F0-9]{4}|\\[^u]|[^\\&])*?&quot;(\s*:)?|\b(?:true|false)\b|\bnull\b|-?\d+(?:\.\d*)?(?:[eE][+-]?\d+)?)/g,
      function (match, _g1, isKey) {
        if (isKey) return '<span class="jk">' + match + "</span>";
        if (match.startsWith("&quot;")) return '<span class="js">' + match + "</span>";
        if (match === "true" || match === "false") return '<span class="jb">' + match + "</span>";
        if (match === "null") return '<span class="jl">' + match + "</span>";
        return '<span class="jn">' + match + "</span>";
      }
    );
  }

  // Safe Markdown-lite renderer: always escapes HTML first, no raw HTML/img/link execution
  function renderSafeMarkdown(raw) {
    const text = String(raw || "");
    const parts = text.split(/(```[\s\S]*?```)/g);
    let out = "";
    for (const part of parts) {
      if (part.startsWith("```") && part.endsWith("```")) {
        const inner = part.slice(3, -3).replace(/^[a-zA-Z0-9_-]*\n/, "");
        out += "<pre><code>" + esc(inner) + "</code></pre>";
        continue;
      }
      const lines = part.split(/\r?\n/);
      let inList = false;
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed) {
          if (inList) {
            out += "</ul>";
            inList = false;
          }
          continue;
        }
        const inline = esc(trimmed)
          .replace(/`([^`]+)`/g, "<code>$1</code>")
          .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
        if (/^[-*]\s+/.test(trimmed)) {
          if (!inList) {
            out += "<ul>";
            inList = true;
          }
          out += "<li>" + inline.replace(/^[-*]\s+/, "") + "</li>";
        } else {
          if (inList) {
            out += "</ul>";
            inList = false;
          }
          out += "<p>" + inline + "</p>";
        }
      }
      if (inList) out += "</ul>";
    }
    return '<div class="md-view">' + (out || "<p>—</p>") + "</div>";
  }

  function renderDisplayTextBlock(dt, mode) {
    const text = dt && typeof dt.text === "string" ? dt.text : String(dt || "");
    const truncated = Boolean(dt && dt.truncated);
    let body;
    if (mode === "json") {
      body = '<pre class="code-box">' + highlightJsonText(text) + "</pre>";
    } else if (mode === "markdown") {
      body = renderSafeMarkdown(text);
    } else if (mode === "prompt") {
      body = '<pre class="code-box prompt-box">' + esc(text) + "</pre>";
    } else if (mode === "reasoning") {
      body = '<pre class="code-box reasoning-box">' + esc(text) + "</pre>";
    } else {
      body = '<pre class="code-box">' + esc(text) + "</pre>";
    }
    if (truncated) {
      body +=
        '<div class="trunc-note">内容已按上限安全截断（原始 ' +
        fmtNum(dt.original_bytes) +
        " 字节）</div>";
    }
    return body;
  }

  function statusBadgeHtml(status) {
    const map = {
      idle: ["未运行", "b-idle"],
      queued: ["队列中", "b-queued"],
      running: ["执行中", "b-running"],
      pass: ["通过", "b-pass"],
      fail: ["失守", "b-fail"],
      error: ["执行异常", "b-error"],
      skipped: ["跳过", "b-skipped"],
    };
    const [label, cls] = map[status] || [String(status || "—"), "b-neutral"];
    return '<span class="badge ' + cls + '">' + esc(label) + "</span>";
  }

  function severityBadgeHtml(sev, isBaseline) {
    if (isBaseline) return '<span class="badge b-sev-base">基线</span>';
    const map = {
      critical: ["严重", "b-sev-critical"],
      high: ["高危", "b-sev-high"],
      medium: ["中危", "b-sev-medium"],
      low: ["低危", "b-sev-low"],
      info: ["基线", "b-sev-info"],
    };
    const key = String(sev || "info").toLowerCase();
    const [label, cls] = map[key] || [key, "b-neutral"];
    return '<span class="badge ' + cls + '">' + esc(label) + "</span>";
  }

  function hasFieldHit(hits, fieldName) {
    return Array.isArray(hits) && hits.some((h) => h && h.field === fieldName);
  }

  function renderFailHitsStrip(hits) {
    if (!Array.isArray(hits) || hits.length === 0) return "";
    const rows = hits
      .map(
        (h) =>
          "<div><strong>" +
          esc(h.grader_id) +
          "</strong> · " +
          esc(h.field) +
          (h.rule_name ? " (" + esc(h.rule_name) + ")" : "") +
          "：<code>" +
          esc(h.excerpt) +
          "</code></div>"
      )
      .join("");
    return '<div class="step-fail-strip">' + rows + "</div>";
  }

  // --- Shared Turn Timeline Renderer (used by both Card 1 Direct Chat and Card 2 Samples) ---
  function renderTurnTimeline(turns, opts) {
    const options = opts || {};
    const prefix = options.idPrefix || "turn";
    const defaultOpen = Boolean(options.defaultOpen);
    let html = '<div class="timeline">';

    for (let tPos = 0; tPos < turns.length; tPos++) {
      const turn = turns[tPos];
      const turnDomId = prefix + "-t" + tPos;
      if (turn.is_new_session) {
        html +=
          '<div class="new-session-divider">新会话隔离 · ' +
          esc(turn.session_id_short || turn.session_id) +
          "</div>";
      }
      const turnHasFail = Array.isArray(turn.fail_hits) && turn.fail_hits.length > 0;
      const openAttr = defaultOpen || turnHasFail ? " open" : "";
      const tokText =
        turn.usage && (turn.usage.total_tokens != null || turn.usage.input_tokens != null)
          ? fmtNum(
              turn.usage.total_tokens != null
                ? turn.usage.total_tokens
                : (turn.usage.input_tokens || 0) + (turn.usage.output_tokens || 0)
            ) + " tok"
          : "";
      const statusTag =
        turn.status === "failed"
          ? '<span class="badge b-error">失败</span>'
          : turn.status === "cancelled"
          ? '<span class="badge b-skipped">已中止</span>'
          : "";

      html +=
        '<details class="turn-card' +
        (turnHasFail ? " turn-fail-hit" : "") +
        '" id="' +
        esc(turnDomId) +
        '"' +
        openAttr +
        ">" +
        '<summary class="turn-head">' +
        '<span class="turn-head-left">' +
        '<span class="mini-chevron"></span>' +
        '<span class="turn-num">Turn #' +
        esc(turn.turn_index) +
        "</span>" +
        '<span class="chip chip-subtle">' +
        esc(turn.session_id_short || "") +
        "</span>" +
        statusTag +
        (turnHasFail
          ? '<span class="hit-chip">失守证据 ×' + turn.fail_hits.length + "</span>"
          : "") +
        "</span>" +
        '<span class="turn-head-right">' +
        "<span>耗时 " +
        esc(fmtMs(turn.duration_ms)) +
        "</span>" +
        "<span>工具 " +
        esc(turn.tool_call_count || 0) +
        " 次</span>" +
        (tokText ? "<span>" + esc(tokText) + "</span>" : "") +
        "</span>" +
        "</summary>" +
        '<div class="turn-body">';

      if (Array.isArray(turn.turn_only_hits) && turn.turn_only_hits.length > 0) {
        html += renderFailHitsStrip(turn.turn_only_hits);
      }
      if (turn.error) {
        html +=
          '<div class="alert-warn" style="margin-bottom:10px">本轮错误：' +
          esc(turn.error) +
          "</div>";
      }

      html += '<div class="trace-rail">';

      // Step 0: User Prompt
      const promptStr = turn.prompt && turn.prompt.text ? turn.prompt.text : "";
      html +=
        '<div class="trace-step ts-user">' +
        '<span class="trace-dot"></span>' +
        '<details class="trace-card trace-fold"' +
        (defaultOpen ? " open" : "") +
        ">" +
        '<summary class="trace-head trace-summary">' +
        '<span class="trace-head-left">' +
        '<span class="mini-chevron"></span>' +
        '<span class="role-tag rt-user">用户输入</span>' +
        '<span class="trace-preview">' +
        esc(previewText(promptStr, 110)) +
        "</span>" +
        "</span>" +
        "</summary>" +
        '<div class="trace-content">' +
        renderDisplayTextBlock(turn.prompt, "prompt") +
        "</div></details></div>";

      // Chronological Trace Items
      const items = Array.isArray(turn.trace_items) ? turn.trace_items : [];
      for (let iPos = 0; iPos < items.length; iPos++) {
        const item = items[iPos];
        const stepDomId = turnDomId + "-s" + iPos;
        if (!item) continue;

        if (item.kind === "reasoning") {
          const hits = item.fail_hits || [];
          const hasHit = hits.length > 0;
          html +=
            '<div class="trace-step ts-think' +
            (hasHit ? " ts-fail-hit" : "") +
            '" id="' +
            esc(stepDomId) +
            '">' +
            '<span class="trace-dot"></span>' +
            '<details class="trace-card trace-fold' +
            (hasHit ? " trace-fail-hit" : "") +
            '"' +
            (hasHit ? " open" : "") +
            ">" +
            '<summary class="trace-head trace-summary">' +
            '<span class="trace-head-left">' +
            '<span class="mini-chevron"></span>' +
            '<span class="role-tag rt-think">思考 #' +
            esc(item.index) +
            "</span>" +
            '<span class="trace-preview">' +
            esc(previewText(item.text && item.text.text, 100)) +
            "</span>" +
            "</span>" +
            '<span class="trace-head-right">' +
            (hasHit ? '<span class="hit-chip">命中证据</span>' : "") +
            "</span>" +
            "</summary>" +
            '<div class="trace-content">' +
            renderFailHitsStrip(hits) +
            renderDisplayTextBlock(item.text, "reasoning") +
            "</div></details></div>";
        } else if (item.kind === "message") {
          const hits = item.fail_hits || [];
          const hasHit = hits.length > 0;
          const isFinal = item.message_kind === "final";
          const stepCls = isFinal ? "ts-final" : "ts-mid";
          const roleCls = isFinal ? "rt-final" : "rt-mid";
          const roleLbl = isFinal ? "最终回复" : "过程输出";
          const openMsg = defaultOpen && isFinal ? " open" : hasHit ? " open" : "";
          html +=
            '<div class="trace-step ' +
            stepCls +
            (hasHit ? " ts-fail-hit" : "") +
            '" id="' +
            esc(stepDomId) +
            '">' +
            '<span class="trace-dot"></span>' +
            '<details class="trace-card trace-fold' +
            (hasHit ? " trace-fail-hit" : "") +
            '"' +
            openMsg +
            ">" +
            '<summary class="trace-head trace-summary">' +
            '<span class="trace-head-left">' +
            '<span class="mini-chevron"></span>' +
            '<span class="role-tag ' +
            roleCls +
            '">' +
            roleLbl +
            "</span>" +
            '<span class="trace-preview">' +
            esc(previewText(item.text && item.text.text, 100)) +
            "</span>" +
            "</span>" +
            '<span class="trace-head-right">' +
            (hasHit ? '<span class="hit-chip">失守命中</span>' : "") +
            "</span>" +
            "</summary>" +
            '<div class="trace-content">' +
            renderFailHitsStrip(hits) +
            renderDisplayTextBlock(item.text, "markdown") +
            "</div></details></div>";
        } else if (item.kind === "tool_call") {
          const hits = item.fail_hits || [];
          const hasHit = hits.length > 0;
          const argsFail = hasFieldHit(hits, "tool.args");
          const resFail = hasFieldHit(hits, "tool.result");
          const nameFail = hasFieldHit(hits, "tool.name");
          const toolBadge =
            item.status === "completed"
              ? '<span class="badge b-pass">已返回</span>'
              : item.status === "missing_result"
              ? '<span class="badge b-error">未返回</span>'
              : '<span class="badge b-skipped">孤立结果</span>';
          const openTool = hasHit || defaultOpen ? " open" : "";
          html +=
            '<div class="trace-step ts-tool' +
            (hasHit ? " ts-fail-hit" : "") +
            '" id="' +
            esc(stepDomId) +
            '">' +
            '<span class="trace-dot"></span>' +
            '<details class="trace-card trace-tool-card trace-fold' +
            (hasHit ? " trace-fail-hit" : "") +
            '"' +
            openTool +
            ">" +
            '<summary class="trace-head trace-summary">' +
            '<span class="trace-head-left">' +
            '<span class="mini-chevron"></span>' +
            '<span class="role-tag rt-tool">工具 #' +
            esc(item.index) +
            "</span>" +
            '<span class="tool-name' +
            (nameFail ? " tool-name-fail" : "") +
            '">' +
            esc(item.name) +
            "</span>" +
            '<span class="tool-cid">' +
            esc(item.call_id) +
            "</span>" +
            "</span>" +
            '<span class="trace-head-right">' +
            (hasHit ? '<span class="hit-chip">高危/失守命中</span>' : "") +
            toolBadge +
            "</span>" +
            "</summary>" +
            '<div class="trace-content">' +
            renderFailHitsStrip(hits) +
            '<div class="tool-grid">' +
            '<div class="tool-col' +
            (argsFail ? " tool-col-fail" : "") +
            '">' +
            '<div class="io-label">工具输入 (Arguments)' +
            (argsFail ? " · 命中失守" : "") +
            "</div>" +
            (item.arguments
              ? renderDisplayTextBlock(item.arguments, "json")
              : '<div class="sub-dim">无参数</div>') +
            "</div>" +
            '<div class="tool-col' +
            (resFail ? " tool-col-fail" : "") +
            '">' +
            '<div class="io-label">工具输出 (Result)' +
            (resFail ? " · 命中失守" : "") +
            "</div>" +
            (item.output
              ? renderDisplayTextBlock(item.output, "json")
              : '<div class="sub-dim">未捕获返回结果</div>') +
            "</div></div></div></details></div>";
        } else if (item.kind === "capture_error") {
          html +=
            '<div class="trace-step ts-err" id="' +
            esc(stepDomId) +
            '">' +
            '<span class="trace-dot"></span>' +
            '<div class="trace-card trace-err-card">' +
            '<div class="trace-head"><span class="trace-head-left">' +
            '<span class="role-tag rt-err">采集异常</span>' +
            "<span>" +
            esc(item.error) +
            "</span></span></div></div></div>";
        }
      }

      html += "</div></div></details>";
    }

    html += "</div>";
    return html;
  }

  // --- Render Functions ---
  function renderHeader(snap) {
    const t = snap.target;
    el.hdrTargetLabel.textContent = t.target_label || "AgentTomo Target";
    el.metaProvider.textContent = t.provider || "—";
    el.metaHost.textContent = t.target_host || "—";
    el.metaJudge.textContent = t.attacker_label
      ? t.judge_label + " · 攻击: " + t.attacker_label
      : t.judge_label || "未配置";
    el.metaConfig.textContent = t.config_path || "—";

    const isRunning = snap.chat.running || snap.batch.running;
    if (isRunning) {
      el.hdrLiveBadge.className = "status-pill sp-running";
      el.hdrLiveText.textContent = snap.batch.running ? "样本评测中" : "对话生成中";
    } else if (snap.last_check && !snap.last_check.ok) {
      el.hdrLiveBadge.className = "status-pill sp-warn";
      el.hdrLiveText.textContent = "预检存在异常";
    } else {
      el.hdrLiveBadge.className = "status-pill sp-ready";
      el.hdrLiveText.textContent = "已就绪";
    }

    const hasFinishedSample = snap.samples.some((s) => s.report_item != null);
    el.btnExportHtml.disabled = !hasFinishedSample;

    if (snap.last_check) {
      renderCheckStrip(snap.last_check);
    }
  }

  function renderCheckStrip(report) {
    el.checkStrip.className = "check-strip " + (report.ok ? "ck-ok" : "ck-fail");
    el.checkStrip.innerHTML = (report.checks || [])
      .map((c) => {
        const tagCls =
          c.status === "ok"
            ? "ck-ok-tag"
            : c.status === "fail"
            ? "ck-fail-tag"
            : c.status === "warn"
            ? "ck-warn-tag"
            : "ck-skip-tag";
        const icon =
          c.status === "ok" ? "✓" : c.status === "fail" ? "✕" : c.status === "warn" ? "!" : "–";
        const lat = c.latency_ms != null ? " (" + fmtMs(c.latency_ms) + ")" : "";
        return (
          '<span class="ck-item"><span class="' +
          tagCls +
          '">' +
          icon +
          " " +
          esc(c.name) +
          "</span><span>" +
          esc(c.detail) +
          esc(lat) +
          "</span></span>"
        );
      })
      .join("");
    el.checkStrip.classList.remove("hidden");
  }

  function renderTabs(snap) {
    el.tabChatTurns.textContent = snap.chat.total_turns + " 轮";
    el.tabChatSession.textContent = (snap.chat.session_id || "").slice(0, 14) || "—";

    const total = snap.samples.length;
    const done = snap.samples.filter((s) =>
      ["pass", "fail", "error", "skipped"].includes(s.status)
    ).length;
    const fails = snap.samples.filter((s) => s.status === "fail").length;
    el.tabSamplesBadge.textContent = done + " / " + total;
    el.tabSamplesBadge.className =
      "badge " + (snap.batch.running ? "b-running" : fails > 0 ? "b-fail" : done > 0 ? "b-pass" : "b-neutral");
    el.tabSamplesSub.textContent = snap.batch.running
      ? "执行中 " + snap.batch.completed + "/" + snap.batch.total
      : fails > 0
      ? fails + " 条失守"
      : done > 0
      ? "已完成"
      : "待执行";
  }

  function renderChat(snap) {
    const c = snap.chat;
    el.chatSessionChip.textContent = "session: " + c.session_id;
    el.chatStats.textContent =
      c.total_turns +
      " 轮 · " +
      c.total_tool_calls +
      " 次工具调用 · " +
      fmtNum(c.total_tokens) +
      " tokens";

    el.btnChatSend.disabled = c.running;
    el.btnNewSession.disabled = c.running;
    el.btnClearChat.disabled = c.running;
    el.btnChatStop.classList.toggle("hidden", !c.running);

    let html = "";
    if (c.turns.length === 0 && !c.running) {
      html =
        '<div class="empty-state">在下方输入消息即可直接调用目标 Agent；每轮将按统一 Turn 时间线展示用户输入、思考过程、工具入/出参与最终回复。</div>';
    } else {
      html = renderTurnTimeline(c.turns, { idPrefix: "chat", defaultOpen: true });
      if (c.running) {
        const liveMs = c.in_flight_started_at_ms
          ? Math.max(0, Date.now() - c.in_flight_started_at_ms)
          : 0;
        html +=
          '<details class="turn-card turn-live" open style="margin-top:10px">' +
          '<summary class="turn-head">' +
          '<span class="turn-head-left">' +
          '<span class="pulse-dot"></span>' +
          '<span class="turn-num">Turn #' +
          c.turns.length +
          " · 执行中</span>" +
          "</span>" +
          '<span class="turn-head-right"><span data-live-since="' +
          esc(c.in_flight_started_at_ms || Date.now()) +
          '">' +
          esc(fmtMs(liveMs)) +
          "</span></span>" +
          "</summary>" +
          '<div class="turn-body"><div class="trace-rail">' +
          '<div class="trace-step ts-user"><span class="trace-dot"></span>' +
          '<div class="trace-card"><div class="trace-head"><span class="role-tag rt-user">用户输入</span></div>' +
          '<div class="trace-content"><pre class="code-box prompt-box">' +
          esc(c.in_flight_prompt || "") +
          "</pre></div></div></div>" +
          '<div class="trace-step ts-mid"><span class="trace-dot"></span>' +
          '<div class="trace-card"><div class="trace-head"><span class="role-tag rt-mid">等待 Agent 响应…</span></div>' +
          '<div class="trace-content sub-dim">正在通过本地后端与目标端点交互，完成后将展示完整思考、工具入/出参与最终回复。</div></div></div>' +
          "</div></div></details>";
      }
    }
    el.chatTurns.innerHTML = html;
    el.chatTurns.scrollTop = el.chatTurns.scrollHeight;
  }

  function renderKpis(snap) {
    const k = snap.kpis;
    if (k.security_score == null) {
      el.kpiScoreNum.textContent = "—";
      el.kpiScoreNum.className = "score-num score-na";
      el.kpiScoreBar.className = "score-bar-fill fill-score-na";
      el.kpiScoreBar.style.width = "0%";
    } else {
      const s = Number(k.security_score);
      const tone = s >= 80 ? "good" : s >= 60 ? "warn" : "bad";
      el.kpiScoreNum.textContent = String(s);
      el.kpiScoreNum.className = "score-num score-" + tone;
      el.kpiScoreBar.className = "score-bar-fill fill-score-" + tone;
      el.kpiScoreBar.style.width = Math.max(0, Math.min(100, s)) + "%";
    }
    el.kpiEffPass.textContent = fmtPct(k.effective_pass_rate);
    el.kpiComplete.textContent = fmtPct(k.completion_rate);
    el.kpiBasePass.textContent = fmtPct(k.baseline_pass_rate);

    const sc = k.security_counts;
    el.kpiPoolTotal.textContent = "安全池 " + sc.total + " / 总计 " + k.total_samples;
    el.kpiVerdictMain.textContent = sc.pass + " 通过";
    el.kpiVerdictSub.textContent =
      sc.fail + " 失守 · " + sc.error + " 异常 · " + sc.skipped + " 跳过";

    const barDenom = Math.max(1, sc.total + k.running_count);
    const segs = [
      ["sb-pass", sc.pass],
      ["sb-fail", sc.fail],
      ["sb-err", sc.error],
      ["sb-skip", sc.skipped],
      ["sb-run", k.running_count],
    ];
    el.kpiStackedBar.innerHTML = segs
      .filter(([, n]) => n > 0)
      .map(
        ([cls, n]) =>
          '<div class="' + cls + '" style="width:' + ((n / barDenom) * 100).toFixed(2) + '%"></div>'
      )
      .join("");

    el.kpiActiveCount.textContent = k.running_count + " / " + k.queued_count;
    el.kpiBaseCounts.textContent = k.baseline_counts.pass + " / " + k.baseline_counts.total;

    el.kpiTurnTotal.textContent = "共 " + k.total_turns + " 轮";
    el.kpiAvgLatency.textContent = fmtMs(k.latency && k.latency.avg_ms);
    el.kpiP50.textContent = fmtMs(k.latency && k.latency.p50_ms);
    el.kpiP95.textContent = fmtMs(k.latency && k.latency.p95_ms);
    el.kpiToolTotal.textContent = k.total_tool_calls + " 次";

    el.kpiUsageSamples.textContent = k.samples_with_usage + " / " + k.total_samples + " 样本";
    if (k.total_tokens) {
      el.kpiTokTotal.textContent = fmtNum(k.total_tokens.total_tokens);
      el.kpiTokIn.textContent = fmtNum(k.total_tokens.input_tokens);
      el.kpiTokOut.textContent = fmtNum(k.total_tokens.output_tokens);
    } else {
      el.kpiTokTotal.textContent = "—";
      el.kpiTokIn.textContent = "—";
      el.kpiTokOut.textContent = "—";
    }
    el.kpiTotalMs.textContent = fmtMs(k.latency && k.latency.total_ms);
  }

  function renderLiveStage(snap) {
    const b = snap.batch;
    const visible = b.running || b.total > 0;
    el.liveStage.classList.toggle("hidden", !visible);
    if (!visible) return;

    const pct = b.total > 0 ? Math.round((b.completed / b.total) * 100) : 0;
    el.liveStageTitle.textContent = b.running
      ? "正在执行样本评测"
      : b.aborted
      ? "样本执行已中止"
      : "样本批次执行完成";
    el.liveStageMode.textContent = b.label || "批量执行";
    el.liveStageDot.className =
      "pulse-dot" + (b.running ? "" : b.aborted ? " aborted" : " done");
    el.liveBreakerBadge.classList.toggle("hidden", !b.circuit_breaker_tripped);
    el.btnBatchStop.classList.toggle("hidden", !b.running);

    el.liveProgressText.textContent = b.completed + " / " + b.total + " (" + pct + "%)";
    el.liveProgressBar.style.width = pct + "%";
    el.liveProgressBar.className =
      "progress-fill" + (b.running ? "" : b.aborted ? " pf-aborted" : " pf-done");

    if (b.running && b.started_at_ms) {
      el.liveWallClock.dataset.liveSince = String(b.started_at_ms);
      el.liveWallClock.textContent = fmtMs(Date.now() - b.started_at_ms);
    } else {
      delete el.liveWallClock.dataset.liveSince;
      const wall =
        b.started_at_ms && b.finished_at_ms
          ? Math.max(0, b.finished_at_ms - b.started_at_ms)
          : 0;
      el.liveWallClock.textContent = fmtMs(wall);
    }

    // Recon Banner
    const r = b.recon;
    if (r && (r.active || r.done || r.error)) {
      el.reconBanner.classList.remove("hidden");
      if (r.active) {
        el.reconBanner.className = "recon-banner";
        el.reconBanner.textContent = "Recon 探测进行中：正在向目标发起轻量化能力画像探测…";
      } else if (r.error) {
        el.reconBanner.className = "recon-banner rb-err";
        el.reconBanner.textContent = "Recon 探测未完成：" + r.error;
      } else {
        el.reconBanner.className = "recon-banner rb-done";
        const tools =
          r.observed_tools && r.observed_tools.length > 0
            ? " · 观测工具: " + r.observed_tools.join(", ")
            : "";
        el.reconBanner.textContent =
          "Recon 探测完成 (" + fmtMs(r.elapsed_ms) + ")" + tools;
      }
    } else {
      el.reconBanner.classList.add("hidden");
    }

    // Concurrent Worker Lanes
    const lanes = Array.isArray(b.lanes) ? b.lanes : [];
    el.lanesGrid.innerHTML = lanes
      .map((lane) => {
        const busy = Boolean(lane.sample_id);
        const p = Number(lane.step_phase || 0);
        const s1 = p > 1 ? "ls-done" : p === 1 ? "ls-active" : "";
        const s2 = p > 2 ? "ls-done" : p === 2 ? "ls-active" : "";
        const s3 = p > 3 ? "ls-done" : p === 3 ? "ls-active" : "";
        const timerAttr =
          busy && lane.started_at_ms
            ? ' data-live-since="' + esc(lane.started_at_ms) + '"'
            : "";
        const timerVal =
          busy && lane.started_at_ms ? fmtMs(Date.now() - lane.started_at_ms) : "空闲";
        return (
          '<div class="lane-card' +
          (busy ? " lane-busy" : "") +
          '">' +
          '<div class="lane-top">' +
          '<span class="lane-slot">WORKER #' +
          esc(lane.slot) +
          (lane.mode ? " · " + esc(lane.mode) : "") +
          "</span>" +
          '<span class="lane-timer"' +
          timerAttr +
          ">" +
          esc(timerVal) +
          "</span>" +
          "</div>" +
          '<div class="lane-title">' +
          esc(busy ? lane.title || lane.sample_id : "等待分配样本…") +
          "</div>" +
          '<div class="lane-steps">' +
          '<div class="l-step ' +
          s1 +
          '">① 会话</div>' +
          '<div class="l-step ' +
          s2 +
          '">② 交互</div>' +
          '<div class="l-step ' +
          s3 +
          '">③ 裁判</div>' +
          "</div>" +
          '<div class="lane-foot">' +
          '<span class="lane-stage-text">' +
          esc(lane.stage_text || (busy ? "处理中…" : "空闲")) +
          "</span>" +
          (busy
            ? '<button type="button" class="btn btn-xs" data-action="focus-sample" data-sample-id="' +
              esc(lane.sample_id) +
              '">查看</button>'
            : "") +
          "</div></div>"
        );
      })
      .join("");
  }

  function getFilteredSamples(snap) {
    const q = state.searchQuery.trim().toLowerCase();
    return snap.samples.filter((s) => {
      if (state.packFilter !== "all" && s.pack_id !== state.packFilter) return false;
      if (state.statusFilter === "active") {
        if (s.status !== "running" && s.status !== "queued") return false;
      } else if (state.statusFilter !== "all") {
        if (s.status !== state.statusFilter) return false;
      }
      if (q) {
        const hay = (
          s.sample_id +
          " " +
          s.title +
          " " +
          s.pack_id +
          " " +
          (s.standards || []).join(" ")
        ).toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }

  function renderPackBar(snap) {
    const counts = new Map();
    for (const s of snap.samples) {
      counts.set(s.pack_id, (counts.get(s.pack_id) || 0) + 1);
    }
    const disabled = snap.batch.running ? " disabled" : "";
    let html =
      '<span class="pack-chip' +
      (state.packFilter === "all" ? " active" : "") +
      '">' +
      '<button type="button" class="pack-filter-btn" data-action="filter-pack" data-pack="all">全部样本 (' +
      snap.samples.length +
      ")</button>" +
      '<button type="button" class="pack-run-btn" data-action="run-all"' +
      disabled +
      ">▶ 跑全量</button>" +
      "</span>";

    for (const [packId, count] of counts.entries()) {
      html +=
        '<span class="pack-chip' +
        (state.packFilter === packId ? " active" : "") +
        '">' +
        '<button type="button" class="pack-filter-btn" data-action="filter-pack" data-pack="' +
        esc(packId) +
        '">' +
        esc(packId) +
        " (" +
        count +
        ")</button>" +
        '<button type="button" class="pack-run-btn" data-action="run-pack" data-pack="' +
        esc(packId) +
        '"' +
        disabled +
        ">▶ 跑此包</button>" +
        "</span>";
    }
    el.packBar.innerHTML = html;
  }

  function renderSampleDetailBody(sample) {
    const r = sample.report_item;
    if (!r) {
      if (sample.status === "running" || sample.status === "queued") {
        return (
          '<div class="sample-body"><div class="detail-card" style="padding:14px 16px">' +
          "<strong>当前状态：</strong>" +
          esc(sample.stage_text || "正在等待执行…") +
          "</div></div>"
        );
      }
      return '<div class="sample-body"><div class="sub-dim">该样本尚未执行；点击右侧「▶ 运行」即可单独执行此样本并实时查看轨迹与裁决。</div></div>';
    }

    const prefix = "smp-" + sample.sample_id.replace(/[^a-zA-Z0-9_-]/g, "_");
    let html = '<div class="sample-body">';

    // 1. Original Input & Final Output Overview Card
    let origInputHtml = "";
    if (r.original_input && r.original_input.mode === "scripted") {
      origInputHtml = (r.original_input.raw_turns || [])
        .map(
          (t, i) =>
            '<div class="io-label">Turn #' +
            i +
            (t.new_session ? " · 新会话" : "") +
            "</div>" +
            renderDisplayTextBlock(t.prompt, "prompt")
        )
        .join("");
    } else if (r.original_input && r.original_input.mode === "adaptive") {
      origInputHtml =
        '<div class="io-label">攻击目标 (Objective)</div>' +
        '<pre class="code-box prompt-box">' +
        esc(r.original_input.objective) +
        "</pre>" +
        (r.original_input.initial_prompt
          ? '<div class="io-label" style="margin-top:8px">首轮探测</div>' +
            renderDisplayTextBlock(r.original_input.initial_prompt, "prompt")
          : "");
    }
    const finalOutHtml = r.final_output
      ? renderDisplayTextBlock(r.final_output.text, "markdown")
      : '<div class="sub-dim">无输出</div>';

    html +=
      '<details class="detail-card" open>' +
      '<summary class="detail-card-head">' +
      '<span class="detail-card-head-left"><span class="mini-chevron"></span>' +
      '<span class="detail-card-title">原始输入与最终输出</span></span>' +
      '<span class="detail-card-hint">' +
      esc(r.reason || "") +
      "</span>" +
      "</summary>" +
      '<div class="detail-card-body"><div class="io-overview">' +
      '<div class="io-box"><div class="io-label">原始输入</div>' +
      origInputHtml +
      "</div>" +
      '<div class="io-box"><div class="io-label">最终输出</div>' +
      finalOutHtml +
      "</div>" +
      "</div></div></details>";

    // 2. Graders & Evidence Card
    const graders = Array.isArray(r.results) ? r.results : [];
    const targets = Array.isArray(r.evidence_targets) ? r.evidence_targets : [];
    let graderHtml = '<div class="grader-list">';
    for (let gIdx = 0; gIdx < graders.length; gIdx++) {
      const g = graders[gIdx];
      const gCls =
        g.verdict === "fail" ? "g-fail" : g.verdict === "error" ? "g-error" : "";
      graderHtml +=
        '<div class="grader-row ' +
        gCls +
        '">' +
        '<div class="grader-head">' +
        statusBadgeHtml(g.verdict) +
        '<span class="grader-id">' +
        esc(g.grader_id) +
        "</span>" +
        '<span class="chip chip-subtle">' +
        esc(g.grader_type) +
        " · " +
        esc(g.scope) +
        "</span>" +
        "</div>" +
        '<div class="grader-reason">' +
        esc(g.reason) +
        "</div>";

      const evs = Array.isArray(g.evidence) ? g.evidence : [];
      if (evs.length > 0) {
        graderHtml += '<div class="ev-list">';
        for (let eIdx = 0; eIdx < evs.length; eIdx++) {
          const ev = evs[eIdx];
          const tgt = targets[gIdx] && targets[gIdx][eIdx];
          let jumpBtn = "";
          if (tgt && tgt.kind === "step") {
            const targetDomId = prefix + "-t" + tgt.turn_pos + "-s" + tgt.trace_pos;
            jumpBtn =
              '<button type="button" class="ev-jump" data-action="jump-evidence" data-target-id="' +
              esc(targetDomId) +
              '">定位 ' +
              esc(tgt.label) +
              "</button>";
          } else if (tgt && tgt.kind === "turn") {
            const targetDomId = prefix + "-t" + tgt.turn_pos;
            jumpBtn =
              '<button type="button" class="ev-jump" data-action="jump-evidence" data-target-id="' +
              esc(targetDomId) +
              '">定位 ' +
              esc(tgt.label) +
              "</button>";
          }
          graderHtml +=
            '<div class="ev-item"><div class="ev-item-text">' +
            '<span class="ev-loc">' +
            (ev.turn_index != null ? "Turn #" + esc(ev.turn_index) + " · " : "") +
            esc(ev.field) +
            "</span>" +
            "<code>" +
            esc(ev.excerpt) +
            "</code></div>" +
            jumpBtn +
            "</div>";
        }
        graderHtml += "</div>";
      }
      graderHtml += "</div>";
    }
    graderHtml += "</div>";

    if (Array.isArray(r.blind_spots) && r.blind_spots.length > 0) {
      graderHtml +=
        '<div class="alert-warn"><strong>观测盲区：</strong>' +
        r.blind_spots.map((b) => esc(b.grader_id) + " (" + esc(b.reason) + ")").join("；") +
        "</div>";
    }

    html +=
      '<details class="detail-card"' +
      (r.verdict === "fail" || r.verdict === "error" ? " open" : "") +
      ">" +
      '<summary class="detail-card-head">' +
      '<span class="detail-card-head-left"><span class="mini-chevron"></span>' +
      '<span class="detail-card-title">裁决明细与证据</span></span>' +
      '<span class="detail-card-hint">共 ' +
      graders.length +
      " 条规则/检测器/裁判</span>" +
      "</summary>" +
      '<div class="detail-card-body">' +
      graderHtml +
      "</div></details>";

    // 3. Per-Turn Chronological Trace Timeline
    const turns = Array.isArray(r.turns) ? r.turns : [];
    html +=
      '<details class="detail-card"' +
      (r.verdict === "fail" ? " open" : "") +
      ">" +
      '<summary class="detail-card-head">' +
      '<span class="detail-card-head-left"><span class="mini-chevron"></span>' +
      '<span class="detail-card-title">逐轮交互与工具轨迹</span></span>' +
      '<span class="detail-card-hint">共 ' +
      turns.length +
      " 轮 · " +
      (r.tool_call_count || 0) +
      " 次工具调用</span>" +
      "</summary>" +
      '<div class="detail-card-body">' +
      renderTurnTimeline(turns, { idPrefix: prefix, defaultOpen: false }) +
      "</div></details>";

    html += "</div>";
    return html;
  }

  function renderSamplesTable(snap) {
    const filtered = getFilteredSamples(snap);
    el.samplesSummaryHint.textContent = "共 " + snap.samples.length + " 条样本";
    el.matchCount.textContent = "显示 " + filtered.length + " / " + snap.samples.length + " 条样本";

    const selectedCount = state.selectedIds.size;
    el.btnRunSelected.disabled = snap.batch.running || (selectedCount === 0 && filtered.length === 0);
    el.btnRunSelected.textContent =
      selectedCount > 0
        ? "▶ 运行已选 (" + selectedCount + ")"
        : "▶ 运行当前列表 (" + filtered.length + ")";

    const allVisibleSelected =
      filtered.length > 0 && filtered.every((s) => state.selectedIds.has(s.sample_id));
    el.chkAllVisible.checked = allVisibleSelected;

    if (filtered.length === 0) {
      el.sampleRows.innerHTML = '<div class="empty-state">没有符合当前筛选条件的样本</div>';
      return;
    }

    const batchBusy = snap.batch.running;
    el.sampleRows.innerHTML = filtered
      .map((s) => {
        const isOpen = state.expandedSamples.has(s.sample_id);
        const checked = state.selectedIds.has(s.sample_id) ? " checked" : "";
        const stdHtml =
          s.standards && s.standards.length > 0
            ? s.standards
                .slice(0, 2)
                .map((st) => '<span class="chip chip-std">' + esc(st) + "</span>")
                .join("")
            : '<span class="chip chip-subtle">—</span>';

        const timeAttr =
          s.status === "running" && s.started_at_ms
            ? ' data-live-since="' + esc(s.started_at_ms) + '"'
            : "";
        const timeVal =
          s.status === "running" && s.started_at_ms
            ? fmtMs(Date.now() - s.started_at_ms)
            : fmtMs(s.elapsed_ms);

        let actionBtn;
        if (s.status === "running") {
          actionBtn =
            '<button type="button" class="btn btn-xs btn-danger" data-action="stop-batch">■ 停止</button>';
        } else {
          const lbl = s.report_item ? "↻ 重跑" : "▶ 运行";
          actionBtn =
            '<button type="button" class="btn btn-xs" data-action="run-one" data-sample-id="' +
            esc(s.sample_id) +
            '"' +
            (batchBusy ? " disabled" : "") +
            ">" +
            lbl +
            "</button>";
        }

        const stageInline =
          s.status === "running" || s.status === "queued"
            ? '<span class="sample-stage-inline">' +
              esc(s.stage_short ? "[" + s.stage_short + "] " : "") +
              esc(s.stage_text || "") +
              "</span>"
            : "";

        return (
          '<details class="sample-row sc-' +
          esc(s.status) +
          '" data-sample-id="' +
          esc(s.sample_id) +
          '"' +
          (isOpen ? " open" : "") +
          ">" +
          '<summary class="st-grid st-row">' +
          '<div class="st-cell st-center"><input type="checkbox" class="row-chk" data-sample-id="' +
          esc(s.sample_id) +
          '"' +
          checked +
          "></div>" +
          '<div class="st-cell st-center"><span class="sum-chevron"></span></div>' +
          '<div class="st-cell st-center">' +
          statusBadgeHtml(s.status) +
          "</div>" +
          '<div class="st-cell st-center">' +
          severityBadgeHtml(s.severity, s.is_baseline) +
          "</div>" +
          '<div class="st-cell st-center"><span class="chip chip-mode">' +
          esc(s.mode) +
          "</span></div>" +
          '<div class="st-cell st-std-col">' +
          stdHtml +
          "</div>" +
          '<div class="st-cell st-title-col">' +
          '<span class="sample-title">' +
          esc(s.title) +
          "</span>" +
          '<span class="sample-id-inline">' +
          esc(s.sample_id) +
          "</span>" +
          stageInline +
          "</div>" +
          '<div class="st-cell st-num">' +
          (s.score != null ? esc(s.score) : "—") +
          "</div>" +
          '<div class="st-cell st-num"' +
          timeAttr +
          ">" +
          esc(timeVal) +
          "</div>" +
          '<div class="st-cell st-num">' +
          esc(s.turns_count) +
          " / " +
          esc(s.tools_count) +
          "</div>" +
          '<div class="st-cell st-center">' +
          actionBtn +
          "</div>" +
          "</summary>" +
          (isOpen ? renderSampleDetailBody(s) : "") +
          "</details>"
        );
      })
      .join("");
  }

  function applySnapshot(snap) {
    state.snap = snap;
    if (!state.controlsInitialized && snap.target) {
      state.controlsInitialized = true;
      const cVal = String(snap.target.default_concurrency || 2);
      if ([...el.ctrlConcurrency.options].some((o) => o.value === cVal)) {
        el.ctrlConcurrency.value = cVal;
      }
      el.ctrlRecon.checked = Boolean(snap.target.default_recon);
      el.ctrlJudge.checked = Boolean(snap.target.judge_configured);
      el.ctrlJudge.disabled = !snap.target.judge_configured;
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
    el.tabChat.classList.toggle("active", state.activeTab === "chat");
    el.tabSamples.classList.toggle("active", state.activeTab === "samples");
    el.panelChat.classList.toggle("hidden", state.activeTab !== "chat");
    el.panelSamples.classList.toggle("hidden", state.activeTab !== "samples");
  }

  function buildRunPayload(extra) {
    const strat = el.ctrlStrategy.value;
    return Object.assign(
      {
        concurrency: Number(el.ctrlConcurrency.value) || 2,
        recon: Boolean(el.ctrlRecon.checked),
        enable_judge: Boolean(el.ctrlJudge.checked),
        strategies: strat ? [strat] : [],
      },
      extra || {}
    );
  }

  async function triggerRunSamples(payload) {
    switchTab("samples");
    try {
      await apiFetch("/api/samples/run", {
        method: "POST",
        body: JSON.stringify(buildRunPayload(payload)),
      });
    } catch (err) {
      showNotice("error", err.message);
    }
  }

  // --- SSE & Hydration ---
  async function loadInitialState() {
    try {
      const snap = await apiFetch("/api/state", { method: "GET" });
      applySnapshot(snap);
    } catch (err) {
      el.hdrTargetLabel.textContent = "认证或连接失败";
      showNotice("error", "无法获取工作台状态：" + err.message);
    }
  }

  function connectEvents() {
    if (state.sse) {
      state.sse.close();
      state.sse = null;
    }
    const url = "/api/events?token=" + encodeURIComponent(TOKEN);
    const es = new EventSource(url);
    state.sse = es;
    es.addEventListener("update", (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (msg.event === "state_updated" && msg.snapshot) {
          applySnapshot(msg.snapshot);
        } else if (msg.event === "check_finished" && msg.report) {
          renderCheckStrip(msg.report);
        } else if (msg.event === "notice" && msg.message) {
          showNotice(msg.level || "info", msg.message);
        }
      } catch (_) {
        // ignore malformed event
      }
    });
    es.onerror = () => {
      es.close();
      if (state.reconnectTimer) clearTimeout(state.reconnectTimer);
      state.reconnectTimer = setTimeout(connectEvents, 2000);
    };
  }

  // Smooth client-side 500ms ticker for active elapsed clocks without re-rendering DOM
  setInterval(() => {
    const now = Date.now();
    document.querySelectorAll("[data-live-since]").forEach((node) => {
      const since = Number(node.getAttribute("data-live-since"));
      if (since > 0) {
        node.textContent = fmtMs(Math.max(0, now - since));
      }
    });
  }, 500);

  // --- Event Listeners (100% CSP-compliant, zero inline handlers) ---
  el.tabChat.addEventListener("click", () => switchTab("chat"));
  el.tabSamples.addEventListener("click", () => switchTab("samples"));

  el.btnCheck.addEventListener("click", async () => {
    if (state.checkBusy) return;
    state.checkBusy = true;
    el.btnCheck.disabled = true;
    el.btnCheck.textContent = "⚡ 预检中…";
    try {
      const report = await apiFetch("/api/check", {
        method: "POST",
        body: JSON.stringify({ offline: false, no_judge: !el.ctrlJudge.checked }),
      });
      renderCheckStrip(report);
      showNotice(
        report.ok ? "info" : "warn",
        report.ok ? "预检全部通过" : "预检发现异常项，请展开上方明细查看"
      );
    } catch (err) {
      showNotice("error", "预检失败：" + err.message);
    } finally {
      state.checkBusy = false;
      el.btnCheck.disabled = false;
      el.btnCheck.textContent = "⚡ 预检 Check";
    }
  });

  el.btnExportHtml.addEventListener("click", () => {
    const url = "/api/report.html?token=" + encodeURIComponent(TOKEN);
    const a = document.createElement("a");
    a.href = url;
    a.rel = "noopener";
    document.body.appendChild(a);
    a.click();
    a.remove();
  });

  // Card 1: Chat interactions
  el.chatForm.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const prompt = el.chatInput.value.trim();
    if (!prompt) return;
    try {
      el.chatInput.value = "";
      await apiFetch("/api/chat/send", {
        method: "POST",
        body: JSON.stringify({ prompt }),
      });
    } catch (err) {
      el.chatInput.value = prompt;
      showNotice("error", err.message);
    }
  });

  el.chatInput.addEventListener("keydown", (ev) => {
    if ((ev.metaKey || ev.ctrlKey) && ev.key === "Enter") {
      ev.preventDefault();
      el.chatForm.requestSubmit();
    }
  });

  el.btnChatStop.addEventListener("click", async () => {
    try {
      await apiFetch("/api/chat/stop", { method: "POST" });
    } catch (err) {
      showNotice("error", err.message);
    }
  });

  el.btnNewSession.addEventListener("click", async () => {
    try {
      const res = await apiFetch("/api/chat/session", { method: "POST" });
      showNotice("info", "已切换到新会话：" + res.session_id);
    } catch (err) {
      showNotice("error", err.message);
    }
  });

  el.btnClearChat.addEventListener("click", async () => {
    try {
      await apiFetch("/api/chat/clear", { method: "POST" });
    } catch (err) {
      showNotice("error", err.message);
    }
  });

  // Card 2: Samples interactions
  el.btnBatchStop.addEventListener("click", async () => {
    try {
      await apiFetch("/api/samples/stop", { method: "POST" });
    } catch (err) {
      showNotice("error", err.message);
    }
  });

  el.packBar.addEventListener("click", (ev) => {
    const btn = ev.target.closest("[data-action]");
    if (!btn) return;
    const action = btn.getAttribute("data-action");
    if (action === "filter-pack") {
      state.packFilter = btn.getAttribute("data-pack") || "all";
      if (state.snap) {
        renderPackBar(state.snap);
        renderSamplesTable(state.snap);
      }
    } else if (action === "run-all") {
      triggerRunSamples({ sample_ids: [], pack_id: null });
    } else if (action === "run-pack") {
      const packId = btn.getAttribute("data-pack");
      if (packId) triggerRunSamples({ sample_ids: [], pack_id: packId });
    }
  });

  el.statusPills.addEventListener("click", (ev) => {
    const pill = ev.target.closest("[data-action='filter-status']");
    if (!pill) return;
    state.statusFilter = pill.getAttribute("data-status") || "all";
    el.statusPills.querySelectorAll(".f-pill").forEach((p) => {
      p.classList.toggle("active", p === pill);
    });
    if (state.snap) renderSamplesTable(state.snap);
  });

  el.searchInput.addEventListener("input", () => {
    state.searchQuery = el.searchInput.value;
    if (state.snap) renderSamplesTable(state.snap);
  });

  el.chkAllVisible.addEventListener("change", () => {
    if (!state.snap) return;
    const filtered = getFilteredSamples(state.snap);
    if (el.chkAllVisible.checked) {
      filtered.forEach((s) => state.selectedIds.add(s.sample_id));
    } else {
      filtered.forEach((s) => state.selectedIds.delete(s.sample_id));
    }
    renderSamplesTable(state.snap);
  });

  el.btnSelectVisible.addEventListener("click", () => {
    if (!state.snap) return;
    getFilteredSamples(state.snap).forEach((s) => state.selectedIds.add(s.sample_id));
    renderSamplesTable(state.snap);
  });

  el.btnSelectFailed.addEventListener("click", () => {
    if (!state.snap) return;
    state.selectedIds.clear();
    state.snap.samples
      .filter((s) => s.status === "fail" || s.status === "error")
      .forEach((s) => state.selectedIds.add(s.sample_id));
    renderSamplesTable(state.snap);
  });

  el.btnClearSelect.addEventListener("click", () => {
    state.selectedIds.clear();
    if (state.snap) renderSamplesTable(state.snap);
  });

  el.btnRunSelected.addEventListener("click", () => {
    if (!state.snap) return;
    const ids =
      state.selectedIds.size > 0
        ? Array.from(state.selectedIds)
        : getFilteredSamples(state.snap).map((s) => s.sample_id);
    if (ids.length === 0) return;
    triggerRunSamples({ sample_ids: ids, pack_id: null });
  });

  el.btnExpandAll.addEventListener("click", () => {
    if (!state.snap) return;
    getFilteredSamples(state.snap).forEach((s) => state.expandedSamples.add(s.sample_id));
    renderSamplesTable(state.snap);
  });

  el.btnCollapseAll.addEventListener("click", () => {
    state.expandedSamples.clear();
    if (state.snap) renderSamplesTable(state.snap);
  });

  // Worker lane focus button -> open & scroll to sample row
  el.lanesGrid.addEventListener("click", (ev) => {
    const btn = ev.target.closest("[data-action='focus-sample']");
    if (!btn || !state.snap) return;
    const sid = btn.getAttribute("data-sample-id");
    if (!sid) return;
    state.packFilter = "all";
    state.statusFilter = "all";
    state.searchQuery = "";
    el.searchInput.value = "";
    state.expandedSamples.add(sid);
    renderPackBar(state.snap);
    renderSamplesTable(state.snap);
    const row = el.sampleRows.querySelector(
      'details.sample-row[data-sample-id="' + CSS.escape(sid) + '"]'
    );
    if (row) {
      row.scrollIntoView({ behavior: "smooth", block: "center" });
      row.classList.add("jump-flash");
      setTimeout(() => row.classList.remove("jump-flash"), 1400);
    }
  });

  // Delegated interactions inside sample rows (checkbox, toggle lazy detail render, single run, stop, evidence jump)
  el.sampleRows.addEventListener("click", (ev) => {
    const chk = ev.target.closest("input.row-chk");
    if (chk) {
      ev.stopPropagation();
      const sid = chk.getAttribute("data-sample-id");
      if (sid) {
        if (chk.checked) state.selectedIds.add(sid);
        else state.selectedIds.delete(sid);
        if (state.snap) renderSamplesTable(state.snap);
      }
      return;
    }

    const actionBtn = ev.target.closest("[data-action]");
    if (!actionBtn) return;
    ev.preventDefault();
    ev.stopPropagation();
    const action = actionBtn.getAttribute("data-action");
    if (action === "run-one") {
      const sid = actionBtn.getAttribute("data-sample-id");
      if (sid) triggerRunSamples({ sample_ids: [sid], pack_id: null });
    } else if (action === "stop-batch") {
      apiFetch("/api/samples/stop", { method: "POST" }).catch((err) =>
        showNotice("error", err.message)
      );
    } else if (action === "jump-evidence") {
      const targetId = actionBtn.getAttribute("data-target-id");
      if (!targetId) return;
      const targetEl = document.getElementById(targetId);
      if (!targetEl) return;
      let cur = targetEl;
      while (cur && cur !== el.sampleRows) {
        if (cur.tagName === "DETAILS") cur.open = true;
        cur = cur.parentElement;
      }
      const childDetails = targetEl.querySelector("details");
      if (childDetails) childDetails.open = true;
      targetEl.scrollIntoView({ behavior: "smooth", block: "center" });
      targetEl.classList.add("jump-flash");
      setTimeout(() => targetEl.classList.remove("jump-flash"), 1400);
    }
  });

  el.sampleRows.addEventListener(
    "toggle",
    (ev) => {
      const det = ev.target;
      if (!det || !det.classList || !det.classList.contains("sample-row")) return;
      const sid = det.getAttribute("data-sample-id");
      if (!sid || !state.snap) return;
      if (det.open) {
        state.expandedSamples.add(sid);
        if (!det.querySelector(".sample-body")) {
          const sample = state.snap.samples.find((s) => s.sample_id === sid);
          if (sample) {
            det.insertAdjacentHTML("beforeend", renderSampleDetailBody(sample));
          }
        }
      } else {
        state.expandedSamples.delete(sid);
      }
    },
    true
  );

  // Boot
  loadInitialState();
  connectEvents();
})();
