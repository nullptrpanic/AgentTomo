(function () {
  "use strict";
  // Shared event delegation for agenttomo-eval HTML fragments (offline report + Dashboard):
  // evidence jump, fail-only expand, per-turn step toggle, and rendered/raw toggle.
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
      turnCard.querySelectorAll("details.trace-fold").forEach(function (d) {
        d.open = expand;
      });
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
})();
