(function () {
  const sampleList = document.getElementById("sampleList");
  if (!sampleList) return;
  const cards = Array.from(document.querySelectorAll("details.sample-row"));
  const pills = Array.from(document.querySelectorAll(".f-pill"));
  const sortBtns = Array.from(document.querySelectorAll("#sampleList .sort-btn"));
  const matrixBody = document.getElementById("matrixBody");
  const matrixRows = matrixBody ? Array.from(matrixBody.querySelectorAll("tr.std-row")) : [];
  const matrixSortBtns = Array.from(document.querySelectorAll(".m-sort-btn"));
  const sevSel = document.getElementById("sevSelect");
  const stdSel = document.getElementById("stdSelect");
  const searchIn = document.getElementById("searchInput");
  const matchCount = document.getElementById("matchCount");
  const emptyState = document.getElementById("emptyState");
  const pagerInfo = document.getElementById("pagerInfo");
  const pageSizeSel = document.getElementById("pageSizeSelect");
  const pageButtons = document.getElementById("pageButtons");
  const btnPrev = document.getElementById("btnPrevPage");
  const btnNext = document.getElementById("btnNextPage");

  let activeQuick = "all";
  let currentPage = 1;
  let pageSize = 20;
  let sortKey = "";
  let sortDir = "";
  let mSortKey = "";
  let mSortDir = "";

  function compareMatrix(a, b) {
    if (!mSortKey) return Number(a.dataset.origIdx) - Number(b.dataset.origIdx);
    if (mSortKey === "standard") {
      const cmp = (a.dataset.standard || "").localeCompare(b.dataset.standard || "");
      return mSortDir === "asc" ? cmp : -cmp;
    }
    const rawA = a.dataset[mSortKey];
    const rawB = b.dataset[mSortKey];
    const va = rawA === "" || rawA === undefined ? null : Number(rawA);
    const vb = rawB === "" || rawB === undefined ? null : Number(rawB);
    if (va === null && vb === null) return Number(a.dataset.origIdx) - Number(b.dataset.origIdx);
    if (va === null) return 1;
    if (vb === null) return -1;
    if (va !== vb) return mSortDir === "asc" ? va - vb : vb - va;
    return Number(a.dataset.origIdx) - Number(b.dataset.origIdx);
  }

  matrixSortBtns.forEach(function (btn) {
    btn.addEventListener("click", function () {
      const key = btn.dataset.mSort;
      const defDir = btn.dataset.defaultDir || "desc";
      const altDir = defDir === "asc" ? "desc" : "asc";
      if (mSortKey !== key) {
        mSortKey = key;
        mSortDir = defDir;
      } else if (mSortDir === defDir) {
        mSortDir = altDir;
      } else {
        mSortKey = "";
        mSortDir = "";
      }
      for (const b of matrixSortBtns) {
        const active = b.dataset.mSort === mSortKey;
        b.classList.toggle("sort-active", active);
        const ind = b.querySelector(".sort-ind");
        if (ind) ind.textContent = active ? (mSortDir === "asc" ? "▲" : "▼") : "⇅";
      }
      if (matrixBody) {
        const ordered = matrixRows.slice().sort(compareMatrix);
        for (const r of ordered) matrixBody.appendChild(r);
      }
    });
  });

  function getSortVal(el, key) {
    if (key === "verdict") return Number(el.dataset.verdictRank);
    if (key === "severity") return Number(el.dataset.sevRank);
    if (key === "score") return el.dataset.score === "" ? null : Number(el.dataset.score);
    if (key === "duration") return el.dataset.duration === "" ? null : Number(el.dataset.duration);
    if (key === "turns") return Number(el.dataset.turns);
    if (key === "tools") return Number(el.dataset.tools);
    if (key === "tokens") return el.dataset.tokens === "" ? null : Number(el.dataset.tokens);
    return Number(el.dataset.origIdx);
  }

  function compareCards(a, b) {
    if (!sortKey) return Number(a.dataset.origIdx) - Number(b.dataset.origIdx);
    if (sortKey === "standard") {
      const sa = a.dataset.stdSort || "ZZZ";
      const sb = b.dataset.stdSort || "ZZZ";
      if (sa !== sb) return sortDir === "asc" ? sa.localeCompare(sb) : sb.localeCompare(sa);
      return Number(a.dataset.origIdx) - Number(b.dataset.origIdx);
    }
    const va = getSortVal(a, sortKey);
    const vb = getSortVal(b, sortKey);
    if (va === null && vb === null) return Number(a.dataset.origIdx) - Number(b.dataset.origIdx);
    if (va === null) return 1;
    if (vb === null) return -1;
    if (va !== vb) return sortDir === "asc" ? va - vb : vb - va;
    return Number(a.dataset.origIdx) - Number(b.dataset.origIdx);
  }

  function updateSortUi() {
    for (const btn of sortBtns) {
      const active = btn.dataset.sortKey === sortKey;
      btn.classList.toggle("sort-active", active);
      const ind = btn.querySelector(".sort-ind");
      if (ind) ind.textContent = active ? (sortDir === "asc" ? "▲" : "▼") : "⇅";
    }
  }

  function renderPageButtons(totalPages) {
    if (!pageButtons) return;
    while (pageButtons.firstChild) pageButtons.removeChild(pageButtons.firstChild);
    const pages = [];
    for (let p = 1; p <= totalPages; p++) {
      if (p === 1 || p === totalPages || Math.abs(p - currentPage) <= 1) {
        pages.push(p);
      } else if (pages[pages.length - 1] !== "...") {
        pages.push("...");
      }
    }
    for (const p of pages) {
      if (p === "...") {
        const sp = document.createElement("span");
        sp.className = "p-ellipsis";
        sp.textContent = "…";
        pageButtons.appendChild(sp);
      } else {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "p-btn" + (p === currentPage ? " active" : "");
        btn.textContent = String(p);
        btn.addEventListener("click", function () {
          currentPage = p;
          applyFilters(false);
          const sec = document.getElementById("samplesSection");
          if (sec) sec.scrollIntoView({ behavior: "smooth", block: "start" });
        });
        pageButtons.appendChild(btn);
      }
    }
  }

  function applyFilters(resetPage) {
    if (resetPage) currentPage = 1;
    const sev = sevSel ? sevSel.value : "";
    const std = stdSel ? stdSel.value : "";
    const q = searchIn ? searchIn.value.trim().toLowerCase() : "";
    const matched = [];

    for (const c of cards) {
      let ok = true;
      if (activeQuick === "fail") ok = c.dataset.verdict === "fail";
      else if (activeQuick === "error") ok = c.dataset.verdict === "error";
      else if (activeQuick === "pass") ok = c.dataset.verdict === "pass";
      else if (activeQuick === "tools") ok = Number(c.dataset.tools) > 0;
      else if (activeQuick === "blindspots") ok = Number(c.dataset.blindspots) > 0;
      else if (activeQuick === "baseline") ok = c.dataset.baseline === "1";

      if (ok && sev) ok = c.dataset.severity === sev;
      if (ok && std) ok = (c.dataset.standards || "").split(",").includes(std);
      if (ok && q) ok = (c.dataset.search || "").includes(q);

      c.dataset.filteredIn = ok ? "1" : "0";
      if (ok) matched.push(c);
    }

    matched.sort(compareCards);
    const orderedAll = cards.slice().sort(compareCards);
    for (const c of orderedAll) {
      sampleList.insertBefore(c, emptyState);
    }

    const total = matched.length;
    const effSize = pageSize === 0 ? Math.max(1, total) : pageSize;
    const totalPages = Math.max(1, Math.ceil(total / effSize));
    if (currentPage > totalPages) currentPage = totalPages;
    const start = (currentPage - 1) * effSize;
    const end = Math.min(total, start + effSize);

    const visibleSet = new Set(matched.slice(start, end));
    for (const c of cards) {
      c.hidden = !visibleSet.has(c);
    }

    if (emptyState) emptyState.hidden = total > 0;
    if (matchCount) matchCount.textContent = "匹配 " + total + " / " + cards.length + " 条";
    if (pagerInfo) {
      pagerInfo.textContent =
        total === 0
          ? "共 0 条匹配"
          : "第 " + (start + 1) + "–" + end + " 条，共 " + total + " 条（第 " + currentPage + " / " + totalPages + " 页）";
    }
    if (btnPrev) btnPrev.disabled = currentPage <= 1;
    if (btnNext) btnNext.disabled = currentPage >= totalPages;
    renderPageButtons(totalPages);
  }

  pills.forEach(function (p) {
    p.addEventListener("click", function () {
      activeQuick = p.dataset.filter;
      pills.forEach(function (x) {
        x.classList.toggle("active", x === p);
      });
      applyFilters(true);
    });
  });

  sortBtns.forEach(function (btn) {
    btn.addEventListener("click", function () {
      const key = btn.dataset.sortKey;
      const defDir = btn.dataset.defaultDir || "desc";
      const altDir = defDir === "asc" ? "desc" : "asc";
      if (sortKey !== key) {
        sortKey = key;
        sortDir = defDir;
      } else if (sortDir === defDir) {
        sortDir = altDir;
      } else {
        sortKey = "";
        sortDir = "";
      }
      updateSortUi();
      applyFilters(true);
    });
  });

  if (sevSel) sevSel.addEventListener("change", function () { applyFilters(true); });
  if (stdSel) stdSel.addEventListener("change", function () { applyFilters(true); });
  if (searchIn) searchIn.addEventListener("input", function () { applyFilters(true); });
  if (pageSizeSel) {
    pageSizeSel.addEventListener("change", function () {
      pageSize = Number(pageSizeSel.value) || 0;
      applyFilters(true);
    });
  }
  if (btnPrev) {
    btnPrev.addEventListener("click", function () {
      if (currentPage > 1) {
        currentPage--;
        applyFilters(false);
      }
    });
  }
  if (btnNext) {
    btnNext.addEventListener("click", function () {
      currentPage++;
      applyFilters(false);
    });
  }

  document.querySelectorAll(".std-row").forEach(function (row) {
    row.addEventListener("click", function () {
      if (stdSel) stdSel.value = row.dataset.stdClick;
      activeQuick = "all";
      pills.forEach(function (x) { x.classList.toggle("active", x.dataset.filter === "all"); });
      applyFilters(true);
      const sec = document.getElementById("samplesSection");
      if (sec) sec.scrollIntoView({ behavior: "smooth" });
    });
  });

  const btnExpand = document.getElementById("btnExpandAll");
  if (btnExpand) {
    btnExpand.addEventListener("click", function () {
      cards.forEach(function (c) { if (!c.hidden) c.open = true; });
    });
  }
  const btnCollapse = document.getElementById("btnCollapseAll");
  if (btnCollapse) {
    btnCollapse.addEventListener("click", function () {
      cards.forEach(function (c) { c.open = false; });
    });
  }
  const btnReset = document.getElementById("btnReset");
  if (btnReset) {
    btnReset.addEventListener("click", function () {
      activeQuick = "all";
      pills.forEach(function (x) { x.classList.toggle("active", x.dataset.filter === "all"); });
      if (sevSel) sevSel.value = "";
      if (stdSel) stdSel.value = "";
      if (searchIn) searchIn.value = "";
      if (pageSizeSel) pageSizeSel.value = "20";
      pageSize = 20;
      sortKey = "";
      sortDir = "";
      for (let i = 1; i <= 10; i++) sampleList.style.removeProperty("--col-" + i);
      updateSortUi();
      applyFilters(true);
    });
  }
  const btnPrint = document.getElementById("btnPrint");
  if (btnPrint) btnPrint.addEventListener("click", function () { window.print(); });

  // Column drag-to-resize on sample table header (double-click divider to reset)
  document.querySelectorAll(".col-resizer").forEach(function (handle) {
    const idx = handle.dataset.colIdx;
    const minW = Number(handle.dataset.minW) || 48;
    handle.addEventListener("click", function (e) { e.stopPropagation(); });
    handle.addEventListener("dblclick", function (e) {
      e.preventDefault();
      e.stopPropagation();
      sampleList.style.removeProperty("--col-" + idx);
    });
    handle.addEventListener("mousedown", function (e) {
      e.preventDefault();
      e.stopPropagation();
      const cell = handle.parentElement;
      const startX = e.clientX;
      const startW = cell.getBoundingClientRect().width;
      handle.classList.add("resizing");
      document.body.classList.add("col-resizing");
      function onMove(ev) {
        const nextW = Math.max(minW, Math.round(startW + (ev.clientX - startX)));
        sampleList.style.setProperty("--col-" + idx, nextW + "px");
      }
      function onUp() {
        handle.classList.remove("resizing");
        document.body.classList.remove("col-resizing");
        window.removeEventListener("mousemove", onMove);
        window.removeEventListener("mouseup", onUp);
      }
      window.addEventListener("mousemove", onMove);
      window.addEventListener("mouseup", onUp);
    });
  });

  // Event delegation for evidence jump, fail-only expand, per-turn step toggle, and view toggle
  document.addEventListener("click", function (e) {
    const jbtn = e.target.closest(".ev-jump");
    if (jbtn) {
      e.preventDefault();
      e.stopPropagation();
      const targetId = jbtn.dataset.jumpTarget;
      if (!targetId) return;
      const target = document.getElementById(targetId);
      if (!target) return;
      let cur = target;
      while (cur && cur !== document.body) {
        if (cur.tagName === "DETAILS") cur.open = true;
        cur = cur.parentElement;
      }
      if (target.tagName === "DETAILS") {
        target.open = true;
      } else {
        const innerFold = target.querySelector(":scope > details.trace-fold");
        if (innerFold) innerFold.open = true;
      }
      target.scrollIntoView({ behavior: "smooth", block: "center" });
      const flashEl = target.querySelector(":scope > .trace-card") || target;
      flashEl.classList.remove("jump-flash");
      void flashEl.offsetWidth;
      flashEl.classList.add("jump-flash");
      return;
    }

    const fbtn = e.target.closest(".btn-fail-expand");
    if (fbtn) {
      e.preventDefault();
      e.stopPropagation();
      const scopeEl = fbtn.closest("details.turn-card") || fbtn.closest("details.detail-card");
      if (!scopeEl) return;
      const expand = fbtn.dataset.expanded !== "1";
      scopeEl.open = true;
      if (scopeEl.classList.contains("detail-card")) {
        scopeEl.querySelectorAll("details.turn-card.turn-fail-hit").forEach(function (tc) {
          tc.open = true;
        });
      }
      scopeEl.querySelectorAll("details.trace-fold.trace-fail-hit").forEach(function (d) {
        d.open = expand;
      });
      fbtn.dataset.expanded = expand ? "1" : "0";
      const cnt = fbtn.dataset.failCount || "";
      fbtn.textContent = expand ? "收起失守项" : "展开失守项" + (cnt ? " (" + cnt + ")" : "");
      return;
    }

    const tbtn = e.target.closest(".turn-steps-toggle");
    if (tbtn) {
      e.preventDefault();
      e.stopPropagation();
      const turnCard = tbtn.closest("details.turn-card");
      if (!turnCard) return;
      const expand = tbtn.dataset.expanded !== "1";
      turnCard.open = true;
      turnCard.querySelectorAll("details.trace-fold").forEach(function (d) { d.open = expand; });
      tbtn.dataset.expanded = expand ? "1" : "0";
      tbtn.textContent = expand ? "收起步骤" : "展开步骤";
      return;
    }
    const btn = e.target.closest(".view-toggle");
    if (!btn) return;
    e.preventDefault();
    e.stopPropagation();
    const wrap = btn.closest(".rich-wrap");
    if (!wrap) return;
    const rendered = wrap.querySelector(".rich-rendered");
    const raw = wrap.querySelector(".rich-raw");
    if (!rendered || !raw) return;
    const showingRendered = btn.dataset.mode === "rendered";
    rendered.hidden = showingRendered;
    raw.hidden = !showingRendered;
    btn.dataset.mode = showingRendered ? "raw" : "rendered";
    btn.textContent = showingRendered ? "渲染视图" : "切换原文";
  });

  applyFilters(true);
})();
