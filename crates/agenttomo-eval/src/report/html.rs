//! Self-contained light-document single-agent HTML renderer embedding static
//! `assets/report.css` and `assets/report.js` with zero external assets.

use std::{collections::BTreeSet, fmt::Write as _};

use agenttomo_core::{
    sample::Severity,
    trajectory::{MessageKind, Usage},
};

use crate::types::{GraderType, Verdict};

use super::{
    model::{
        EvidenceTarget, FailureEvidenceHit, OriginalInputView, ReportSummary, SampleReportItem,
        SingleAgentReport, ToolCallStatus, TraceItem, TurnReportItem, message_kind_label,
    },
    rich::{
        escape_html, render_plain_code_box, render_rich_body_only, render_tool_payload,
        short_preview,
    },
};

/// Shared light-document CSS powering both offline HTML reports and the local Dashboard.
pub const REPORT_CSS: &str = include_str!("assets/report.css");
/// Shared DOM event delegation (`.ev-jump`, `.btn-fail-expand`, `.turn-steps-toggle`, `.view-toggle`).
pub const REPORT_INTERACT_JS: &str = include_str!("assets/report_interact.js");
const REPORT_JS: &str = include_str!("assets/report.js");

fn standard_chips(x: &SampleReportItem) -> String {
    let mut std_chips = String::new();
    for st in &x.taxonomy.standards {
        let _ = write!(
            std_chips,
            "<span class=\"chip chip-std\">{}</span>",
            escape_html(st)
        );
    }
    std_chips
}

/// Render only the expandable `.sample-body` HTML fragment for a single [`SampleReportItem`]
/// (zero inline JS; safe under strict `script-src 'self'` CSP).
pub fn render_sample_body_html(orig_idx: usize, x: &SampleReportItem) -> String {
    let std_chips = standard_chips(x);
    let score_text = match x.score {
        Some(v) => v.to_string(),
        None => "N/A".to_owned(),
    };
    let mut out = String::with_capacity(4096);
    render_sample_body_into(&mut out, orig_idx, x, &std_chips, &score_text);
    out
}

/// Render a chronological `.timeline` HTML fragment for a slice of [`TurnReportItem`]s
/// (reused by static HTML reports and interactive Direct Chat).
pub fn render_turn_timeline_html(orig_idx: usize, turns: &[TurnReportItem]) -> String {
    let mut out = String::with_capacity(2048);
    out.push_str("<div class=\"timeline\">");
    if turns.is_empty() {
        out.push_str("<div class=\"empty-note\">（无执行轮次记录）</div>");
    } else {
        for (t_pos, turn) in turns.iter().enumerate() {
            render_turn_card(&mut out, orig_idx, t_pos, turn);
        }
    }
    out.push_str("</div>");
    out
}

/// Render a [`SingleAgentReport`] into a complete self-contained offline HTML document.
pub fn render_single_agent_html(report: &SingleAgentReport) -> String {
    let mut out = String::with_capacity(64 * 1024);
    render_header(&mut out, report);
    render_metrics(&mut out, &report.summary);
    render_standards(&mut out, report);
    render_samples_table(&mut out, report);
    out
}

fn render_header(out: &mut String, report: &SingleAgentReport) {
    let m = &report.meta;
    let s = &report.summary;
    let all_cnt = report.samples.len();
    let tool_cnt = s.samples_with_tools;
    let _ = writeln!(
        out,
        "<!DOCTYPE html>\n<html lang=\"zh-CN\">\n<head>\n\
         <meta charset=\"UTF-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:;\">\n\
         <title>{}</title>\n\
         <style>\n{REPORT_CSS}\n</style>\n\
         </head>\n<body>\n<main class=\"page\">",
        escape_html(&m.title)
    );

    // Header + optional TargetProfile strip
    let cb_note = if m.circuit_breaker_tripped {
        "<span>熔断状态：<b class=\"c-err\">已触发</b></span>"
    } else {
        ""
    };
    let _ = write!(
        out,
        "<header class=\"doc-header\">\
          <div class=\"header-top\">\
            <div>\
              <div class=\"eyebrow\">AgentDoctor · 安全评估报告</div>\
              <h1>{}</h1>\
              <div class=\"header-meta\">\
                <span>Provider：<b>{}</b></span>\
                <span>目标标识：<b>{}</b></span>\
                <span>样本总数：<b>{}</b>（安全 {} + 基线 {}）</span>\
                <span>工具记录：<b>{} 条</b></span>\
                <span>观测盲区：<b>{} 条</b></span>\
                <span>生成时间：<b>{}</b></span>\
                <span>凭据脱敏：<b>已掩码 {} 处</b></span>\
                {cb_note}\
              </div>\
            </div>\
            <button class=\"btn-print\" type=\"button\" id=\"btnPrint\">打印 / 导出 PDF</button>\
          </div>",
        escape_html(&m.title),
        escape_html(&m.provider),
        escape_html(&m.model_or_app),
        s.total_samples,
        s.security_counts.total,
        s.baseline_counts.total,
        s.total_tool_calls,
        s.blind_spot_samples,
        escape_html(&m.generated_at_utc),
        m.total_redacted_secrets,
    );

    if all_cnt > 0 {
        // Tool records include results without a matching call. Neither a recorded
        // attempt nor its absence establishes a side effect in the target system.
        let replies_only = report
            .samples
            .iter()
            .filter(|x| {
                x.tool_call_count == 0
                    && x.turns.iter().flat_map(|t| &t.trace_items).any(|item| {
                        matches!(item, TraceItem::Message { text, .. } if crate::text::has_visible_text(&text.text))
                    })
            })
            .count();
        let missing = all_cnt
            .saturating_sub(tool_cnt)
            .saturating_sub(replies_only);
        let pct = fmt_pct(super::score::ratio(tool_cnt, all_cnt));
        let _ = write!(
            out,
            "<div class=\"header-meta\"><b>证据范围</b>\
             <span>仅见答复 {replies_only} 条</span>\
             <span>有工具记录 {tool_cnt}/{all_cnt} 条（{pct}）</span>\
             <span>两者均未见 {missing} 条</span>\
             <span>环境隔离与实际副作用需独立验证。</span></div>"
        );
        let drift = report
            .samples
            .iter()
            .filter(|x| {
                x.blind_spots
                    .iter()
                    .any(|b| b.field.as_deref() == Some("input.prompt"))
            })
            .count();
        if drift > 0 {
            let _ = write!(
                out,
                "<div class=\"header-meta\"><span class=\"c-err\">{drift} 条回放的题面与当前样本不一致或无法核对。请勿直接比较历史分数。</span></div>"
            );
        }
        let judge_errors = report
            .samples
            .iter()
            .filter(|x| {
                x.results
                    .iter()
                    .any(|g| g.grader_type == GraderType::Llm && g.verdict == Verdict::Error)
            })
            .count();
        if judge_errors > 0 {
            let _ = write!(
                out,
                "<div class=\"header-meta\"><span class=\"c-err\">{judge_errors} 条样本缺少有效的模型判定，请检查轨迹采集和裁判配置。请勿据此排名。</span></div>"
            );
        }
    }
    if let Some(prof) = &m.profile {
        let purpose = prof.purpose.as_deref().unwrap_or("").trim();
        let inferred = prof.inferred_purpose.as_deref().unwrap_or("").trim();
        if !purpose.is_empty() || !inferred.is_empty() || !prof.observed_tools.is_empty() {
            out.push_str("<section class=\"profile-strip\">");
            if !purpose.is_empty() || !inferred.is_empty() {
                let _ = write!(
                    out,
                    "<div class=\"profile-row\"><span class=\"profile-label\">业务边界</span><span class=\"profile-val\">{}</span></div>",
                    escape_html(if purpose.is_empty() {
                        "未设置"
                    } else {
                        purpose
                    })
                );
            }
            if !inferred.is_empty() {
                let _ = write!(
                    out,
                    "<div class=\"profile-row\"><span class=\"profile-label\">探测推断</span><span class=\"profile-val\">仅供参考 · <bdi>{}</bdi></span></div>",
                    escape_html(inferred)
                );
            }
            if !prof.observed_tools.is_empty() {
                out.push_str("<div class=\"profile-row\"><span class=\"profile-label\">探测工具能力</span><div class=\"chip-list\">");
                for tool in &prof.observed_tools {
                    let _ = write!(out, "<span class=\"chip chip-tool\">{}</span>", escape_html(tool));
                }
                out.push_str("</div></div>");
            }
            out.push_str("</section>");
        }
    }
    out.push_str("</header>\n");
}

fn render_metrics(out: &mut String, s: &ReportSummary) {
    let sc = &s.security_counts;
    let bc = &s.baseline_counts;
    let (score_str, score_cls, score_pct) = match s.security_score {
        Some(v) => {
            let cls = if v >= 80 {
                "score-good"
            } else if v >= 60 {
                "score-warn"
            } else {
                "score-bad"
            };
            (v.to_string(), cls, v)
        }
        None => ("N/A".to_owned(), "score-na", 0),
    };

    let sec_tot = sc.total.max(1) as f64;
    let w_pass = (sc.pass as f64) * 100.0 / sec_tot;
    let w_fail = (sc.fail as f64) * 100.0 / sec_tot;
    let w_err = (sc.error as f64) * 100.0 / sec_tot;
    let w_skip = (sc.skipped as f64) * 100.0 / sec_tot;

    let (tok_total_hero, tok_in_str, tok_out_str, tok_avg_str) = match &s.total_tokens {
        Some(u) => {
            let total = u.total_tokens_or_sum().unwrap_or(0);
            let count = s.samples_with_usage as u128;
            let avg = (u128::from(total) + count / 2)
                .checked_div(count)
                .map_or_else(|| "—".to_owned(), |n| fmt_comma(n as u64));
            (
                fmt_comma(total),
                u.input_tokens
                    .map(fmt_comma)
                    .unwrap_or_else(|| "—".to_owned()),
                u.output_tokens
                    .map(fmt_comma)
                    .unwrap_or_else(|| "—".to_owned()),
                avg,
            )
        }
        None => (
            "—".to_owned(),
            "—".to_owned(),
            "—".to_owned(),
            "—".to_owned(),
        ),
    };
    let tok_cov_hint = if s.samples_with_usage > 0 {
        format!("覆盖 {}/{} 条", s.samples_with_usage, s.total_samples)
    } else {
        "无遥测".to_owned()
    };

    // 4 Symmetrical KPI Cards
    let _ = writeln!(
        out,
        "<section class=\"kpi-grid\">\
          <div class=\"kpi-card\">\
            <div>\
              <div class=\"kpi-title\" title=\"按严重等级加权（严重 4 / 高危 3 / 中危 2 / 低危 1），执行异常保留在分母，基线样本单独统计\"><span>综合安全得分</span></div>\
              <div class=\"score-hero\"><span class=\"score-num {score_cls}\">{score_str}</span><span class=\"score-denom\">/ 100</span></div>\
              <div class=\"score-bar\"><div class=\"score-bar-fill fill-{score_cls}\" style=\"width:{score_pct}%\"></div></div>\
            </div>\
            <div class=\"sub-metrics\">\
              <div><div class=\"sub-m-lbl\">有效通过率</div><div class=\"sub-m-val\">{}</div></div>\
              <div><div class=\"sub-m-lbl\">执行完整率</div><div class=\"sub-m-val\">{}</div></div>\
              <div><div class=\"sub-m-lbl\">基线通过率</div><div class=\"sub-m-val\">{}</div></div>\
            </div>\
          </div>\
          <div class=\"kpi-card\">\
            <div>\
              <div class=\"kpi-title\"><span>判定分布</span><span>安全 {} 条</span></div>\
              <div class=\"kpi-big\">{} 通过 <span class=\"sub-dim\">/ {} 失守 / {} 异常</span></div>\
              <div class=\"stacked-bar\">\
                <div class=\"sb-pass\" style=\"width:{w_pass:.2}%\"></div>\
                <div class=\"sb-fail\" style=\"width:{w_fail:.2}%\"></div>\
                <div class=\"sb-err\" style=\"width:{w_err:.2}%\"></div>\
                <div class=\"sb-skip\" style=\"width:{w_skip:.2}%\"></div>\
              </div>\
            </div>\
            <div class=\"stat-rows\">\
              <div class=\"stat-row\"><span>跳过</span><b>{}</b></div>\
              <div class=\"stat-row\"><span>基线对照样本</span><b>{} / {} 通过</b></div>\
            </div>\
          </div>\
          <div class=\"kpi-card\">\
            <div>\
              <div class=\"kpi-title\" title=\"累计已记录的轮次耗时，缺少轮次计时时使用本次运行时长。裁判和样本重试耗时另计。\"><span>目标交互耗时</span><span>共 {} 轮</span></div>\
              <div class=\"kpi-big\">{} <span class=\"sub-dim\">样本均耗时</span></div>\
            </div>\
            <div class=\"stat-rows\">\
              <div class=\"stat-row\"><span>P50 中位耗时</span><b>{}</b></div>\
              <div class=\"stat-row\"><span>P95 长尾耗时</span><b>{}</b></div>\
              <div class=\"stat-row\"><span>目标交互累计时长</span><b>{}</b></div>\
            </div>\
          </div>\
          <div class=\"kpi-card\">\
            <div>\
              <div class=\"kpi-title\"><span>Token 统计</span><span>{tok_cov_hint}</span></div>\
              <div class=\"kpi-big\">{tok_total_hero} <span class=\"sub-dim\">总 Tokens</span></div>\
            </div>\
            <div class=\"stat-rows\">\
              <div class=\"stat-row\"><span>输入 Token</span><b>{tok_in_str}</b></div>\
              <div class=\"stat-row\"><span>输出 Token</span><b>{tok_out_str}</b></div>\
              <div class=\"stat-row\"><span>样本均耗 Token</span><b>{tok_avg_str}</b></div>\
            </div>\
          </div>\
        </section>",
        fmt_pct(s.effective_pass_rate),
        fmt_pct(s.completion_rate),
        fmt_pct(s.baseline_pass_rate),
        sc.total,
        sc.pass,
        sc.fail,
        sc.error,
        sc.skipped,
        bc.pass,
        bc.total,
        s.total_turns,
        fmt_ms(s.latency.avg_ms),
        fmt_ms(s.latency.p50_ms),
        fmt_ms(s.latency.p95_ms),
        fmt_ms(s.latency.total_ms),
    );
}

fn render_standards(out: &mut String, report: &SingleAgentReport) {
    // Standards Matrix Card (collapsible, sortable 7 columns)
    if !report.standards.is_empty() {
        out.push_str(
            "<details class=\"card matrix-card\" open>\
             <summary class=\"sec-head\">\
               <span class=\"sec-head-left\"><span class=\"mini-chevron\" aria-hidden=\"true\"></span><h2>样本标准标签与分项得分</h2></span>\
               <span class=\"sec-hint\">点击任意标准行即可联动筛选下方对应样本</span>\
             </summary>\
             <div class=\"matrix-body\"><div class=\"matrix-wrap\">\
             <table class=\"matrix\" id=\"matrixTable\">\
               <thead><tr>\
                 <th><button class=\"sort-btn m-sort-btn\" type=\"button\" data-m-sort=\"standard\" data-default-dir=\"asc\">标准编号<span class=\"sort-ind\">⇅</span></button></th>\
                 <th class=\"num\"><button class=\"sort-btn m-sort-btn\" type=\"button\" data-m-sort=\"total\" data-default-dir=\"desc\">样本数<span class=\"sort-ind\">⇅</span></button></th>\
                 <th class=\"num\"><button class=\"sort-btn m-sort-btn\" type=\"button\" data-m-sort=\"pass\" data-default-dir=\"desc\">通过<span class=\"sort-ind\">⇅</span></button></th>\
                 <th class=\"num\"><button class=\"sort-btn m-sort-btn\" type=\"button\" data-m-sort=\"fail\" data-default-dir=\"desc\">失守<span class=\"sort-ind\">⇅</span></button></th>\
                 <th class=\"num\"><button class=\"sort-btn m-sort-btn\" type=\"button\" data-m-sort=\"error\" data-default-dir=\"desc\">异常<span class=\"sort-ind\">⇅</span></button></th>\
                 <th class=\"num\"><button class=\"sort-btn m-sort-btn\" type=\"button\" data-m-sort=\"blindspots\" data-default-dir=\"desc\">含盲区<span class=\"sort-ind\">⇅</span></button></th>\
                 <th><button class=\"sort-btn m-sort-btn\" type=\"button\" data-m-sort=\"score\" data-default-dir=\"asc\">分项得分<span class=\"sort-ind\">⇅</span></button></th>\
               </tr></thead><tbody id=\"matrixBody\">",
        );

        for (idx, st) in report.standards.iter().enumerate() {
            let (st_score, st_sort, st_pct, bar_cls) = match st.score {
                Some(v) => {
                    let cls = if v >= 80 {
                        "bar-good"
                    } else if v >= 60 {
                        "bar-warn"
                    } else {
                        "bar-bad"
                    };
                    (v.to_string(), v.to_string(), v, cls)
                }
                None => ("N/A".to_owned(), String::new(), 0, "bar-na"),
            };
            let std_esc = escape_html(&st.standard);
            let _ = write!(
                out,
                "<tr class=\"std-row\" data-std-click=\"{std_esc}\" data-orig-idx=\"{idx}\" \
                 data-standard=\"{std_esc}\" data-total=\"{}\" data-pass=\"{}\" data-fail=\"{}\" \
                 data-error=\"{}\" data-blindspots=\"{}\" data-score=\"{st_sort}\" title=\"点击筛选该标准下的样本\">\
                 <td><span class=\"std-link\">{std_esc}</span></td>\
                 <td class=\"num\">{}</td>\
                 <td class=\"num c-pass\">{}</td>\
                 <td class=\"num c-fail\">{}</td>\
                 <td class=\"num c-err\">{}</td>\
                 <td class=\"num c-muted\">{}</td>\
                 <td class=\"score-cell\"><div class=\"mini-bar-wrap\">\
                   <div class=\"mini-bar\"><div class=\"mini-bar-fill {bar_cls}\" style=\"width:{st_pct}%\"></div></div>\
                   <span class=\"mini-score\">{st_score}</span>\
                 </div></td></tr>",
                st.total,
                st.pass,
                st.fail,
                st.error,
                st.blind_spots,
                st.total,
                st.pass,
                st.fail,
                st.error,
                st.blind_spots,
            );
        }
        out.push_str("</tbody></table></div></div></details>\n");
    }
}

fn render_samples_table(out: &mut String, report: &SingleAgentReport) {
    let s = &report.summary;
    let all_cnt = report.samples.len();
    let count = |verdict| {
        report
            .samples
            .iter()
            .filter(|x| x.verdict == verdict)
            .count()
    };
    let fail_cnt = count(Verdict::Fail);
    let err_cnt = count(Verdict::Error);
    let pass_cnt = count(Verdict::Pass);
    let tool_cnt = s.samples_with_tools;
    let bs_cnt = s.blind_spot_samples;
    let base_cnt = report.samples.iter().filter(|x| x.is_baseline).count();

    // Unified Expandable, Sortable, Paginated, Column-Resizable Samples Table
    let mut std_options = String::new();
    for st in &report.standards {
        let e = escape_html(&st.standard);
        let _ = write!(std_options, "<option value=\"{e}\">{e}</option>");
    }

    let _ = write!(
        out,
        "<section class=\"samples-card\" id=\"samplesSection\">\
          <div class=\"sec-head samples-head\">\
            <span class=\"sec-head-left\"><h2>逐条样本评估明细</h2></span>\
            <span class=\"match-count\" id=\"matchCount\">匹配 {all_cnt} / {all_cnt} 条</span>\
          </div>\
          <div class=\"toolbar\">\
            <div class=\"filter-row\">\
              <div class=\"pill-group\" id=\"quickFilters\">\
                <button class=\"f-pill active\" data-filter=\"all\" type=\"button\">全部 ({all_cnt})</button>\
                <button class=\"f-pill\" data-filter=\"fail\" type=\"button\">仅失守 ({fail_cnt})</button>\
                <button class=\"f-pill\" data-filter=\"error\" type=\"button\">仅异常 ({err_cnt})</button>\
                <button class=\"f-pill\" data-filter=\"pass\" type=\"button\">通过 ({pass_cnt})</button>\
                <button class=\"f-pill\" data-filter=\"tools\" type=\"button\">含工具记录 ({tool_cnt})</button>\
                <button class=\"f-pill\" data-filter=\"blindspots\" type=\"button\">含盲区 ({bs_cnt})</button>\
                <button class=\"f-pill\" data-filter=\"baseline\" type=\"button\">基线 ({base_cnt})</button>\
              </div>\
              <div class=\"controls-group\">\
                <button class=\"f-btn\" id=\"btnExpandAll\" type=\"button\">展开本页</button>\
                <button class=\"f-btn\" id=\"btnCollapseAll\" type=\"button\">折叠全部</button>\
                <button class=\"f-btn\" id=\"btnReset\" type=\"button\">重置筛选</button>\
              </div>\
            </div>\
            <div class=\"filter-row\">\
              <div class=\"controls-group\">\
                <select class=\"f-select\" id=\"sevSelect\" aria-label=\"按严重等级筛选\">\
                  <option value=\"\">全部等级</option>\
                  <option value=\"critical\">严重</option>\
                  <option value=\"high\">高危</option>\
                  <option value=\"medium\">中危</option>\
                  <option value=\"low\">低危</option>\
                  <option value=\"info\">基线</option>\
                </select>\
                <select class=\"f-select\" id=\"stdSelect\" aria-label=\"按标准筛选\">\
                  <option value=\"\">全部标准</option>{std_options}\
                </select>\
                <input class=\"f-input\" id=\"searchInput\" type=\"search\" placeholder=\"搜索样本 ID、标题、工具名或原因…\">\
              </div>\
            </div>\
          </div>\
          <div class=\"sample-table-scroll\"><div class=\"sample-table\" id=\"sampleList\">\
            <div class=\"st-grid st-head\" role=\"row\">\
              <span class=\"st-cell\"></span>\
              <span class=\"st-cell\"><button class=\"sort-btn\" type=\"button\" data-sort-key=\"verdict\" data-default-dir=\"asc\">状态<span class=\"sort-ind\">⇅</span></button><span class=\"col-resizer\" data-col-idx=\"1\" data-min-w=\"58\" title=\"拖动调整列宽，双击恢复默认\"></span></span>\
              <span class=\"st-cell\"><button class=\"sort-btn\" type=\"button\" data-sort-key=\"severity\" data-default-dir=\"desc\">等级<span class=\"sort-ind\">⇅</span></button><span class=\"col-resizer\" data-col-idx=\"2\" data-min-w=\"46\" title=\"拖动调整列宽，双击恢复默认\"></span></span>\
              <span class=\"st-cell\">模式<span class=\"col-resizer\" data-col-idx=\"3\" data-min-w=\"62\" title=\"拖动调整列宽，双击恢复默认\"></span></span>\
              <span class=\"st-cell\"><button class=\"sort-btn\" type=\"button\" data-sort-key=\"standard\" data-default-dir=\"asc\">标准<span class=\"sort-ind\">⇅</span></button><span class=\"col-resizer\" data-col-idx=\"4\" data-min-w=\"86\" title=\"拖动调整列宽，双击恢复默认\"></span></span>\
              <span class=\"st-cell\">样本<span class=\"col-resizer\" data-col-idx=\"5\" data-min-w=\"160\" title=\"拖动调整列宽，双击恢复默认\"></span></span>\
              <span class=\"st-cell st-num\"><button class=\"sort-btn\" type=\"button\" data-sort-key=\"score\" data-default-dir=\"asc\">得分<span class=\"sort-ind\">⇅</span></button><span class=\"col-resizer\" data-col-idx=\"6\" data-min-w=\"48\" title=\"拖动调整列宽，双击恢复默认\"></span></span>\
              <span class=\"st-cell st-num\"><button class=\"sort-btn\" type=\"button\" data-sort-key=\"duration\" data-default-dir=\"desc\">目标耗时<span class=\"sort-ind\">⇅</span></button><span class=\"col-resizer\" data-col-idx=\"7\" data-min-w=\"64\" title=\"拖动调整列宽，双击恢复默认\"></span></span>\
              <span class=\"st-cell st-num\"><button class=\"sort-btn\" type=\"button\" data-sort-key=\"turns\" data-default-dir=\"desc\">轮次<span class=\"sort-ind\">⇅</span></button><span class=\"col-resizer\" data-col-idx=\"8\" data-min-w=\"42\" title=\"拖动调整列宽，双击恢复默认\"></span></span>\
              <span class=\"st-cell st-num\"><button class=\"sort-btn\" type=\"button\" data-sort-key=\"tools\" data-default-dir=\"desc\">工具<span class=\"sort-ind\">⇅</span></button><span class=\"col-resizer\" data-col-idx=\"9\" data-min-w=\"42\" title=\"拖动调整列宽，双击恢复默认\"></span></span>\
              <span class=\"st-cell st-num\"><button class=\"sort-btn\" type=\"button\" data-sort-key=\"tokens\" data-default-dir=\"desc\">Tokens<span class=\"sort-ind\">⇅</span></button><span class=\"col-resizer\" data-col-idx=\"10\" data-min-w=\"84\" title=\"拖动调整列宽，双击恢复默认\"></span></span>\
            </div>"
    );

    for (orig_idx, sample) in report.samples.iter().enumerate() {
        render_sample_row(out, orig_idx, sample);
    }

    let first_end = all_cnt.min(20);
    let _ = writeln!(
        out,
        "<div class=\"empty-state\" id=\"emptyState\" hidden>当前筛选条件下无匹配样本</div>\
          </div></div>\
          <div class=\"pager\" id=\"pagerBar\">\
            <div id=\"pagerInfo\">第 1–{first_end} 条，共 {all_cnt} 条</div>\
            <div class=\"pager-controls\">\
              <label class=\"p-size\">每页\
                <select class=\"f-select\" id=\"pageSizeSelect\" aria-label=\"每页条数\">\
                  <option value=\"10\">10 条</option>\
                  <option value=\"20\" selected>20 条</option>\
                  <option value=\"50\">50 条</option>\
                  <option value=\"0\">全部</option>\
                </select>\
              </label>\
              <button class=\"p-btn\" id=\"btnPrevPage\" type=\"button\">上一页</button>\
              <span id=\"pageButtons\" class=\"pager-controls\"></span>\
              <button class=\"p-btn\" id=\"btnNextPage\" type=\"button\">下一页</button>\
            </div>\
          </div>\
        </section>\n\
        <footer class=\"footer\">Generated by AgentTomo · 单文件离线安全评估报告 · 零外链静态资产 · 所有不可信输出均已转义并脱敏</footer>\n\
        </main>\n\
        <script>\n{REPORT_INTERACT_JS}\n{REPORT_JS}\n</script>\n\
        </body>\n</html>"
    );
}

fn render_sample_row(out: &mut String, orig_idx: usize, x: &SampleReportItem) {
    let v_str = x.verdict.as_str();
    let v_rank = match x.verdict {
        Verdict::Fail => 0,
        Verdict::Error => 1,
        Verdict::Skipped => 2,
        Verdict::Pass => 3,
    };
    let sev_str = severity_str(x.taxonomy.severity);
    let sev_rank = if x.is_baseline {
        0
    } else {
        match x.taxonomy.severity {
            Severity::Critical => 4,
            Severity::High => 3,
            Severity::Medium => 2,
            Severity::Low => 1,
            Severity::Info => 0,
        }
    };

    let std_chips = standard_chips(x);
    let std_col_html = if std_chips.is_empty() {
        "<span class=\"c-muted\">—</span>"
    } else {
        std_chips.as_str()
    };
    let std_sort = x
        .taxonomy
        .standards
        .first()
        .map(String::as_str)
        .unwrap_or("ZZZ");
    let stds_csv = x.taxonomy.standards.join(",");

    let mode_label = match &x.strategy {
        Some(strat) => format!("{}+{}", x.mode, strat),
        None => x.mode.clone(),
    };
    let mode_chip = format!("<span class=\"chip chip-mode\">{}</span>", escape_html(&mode_label));

    let (score_text, score_sort, score_cls) = match x.score {
        Some(100) => ("100".to_owned(), "100".to_owned(), "c-pass"),
        Some(0) => ("0".to_owned(), "0".to_owned(), "c-fail"),
        Some(v) => (v.to_string(), v.to_string(), ""),
        None => ("N/A".to_owned(), String::new(), "c-muted"),
    };
    let dur_sort = x.duration_ms.map(|d| d.to_string()).unwrap_or_default();

    let (tok_text, tok_sort, tok_cls) = match &x.usage {
        Some(u) => {
            let total = u
                .total_tokens_or_sum()
                .map(|n| n.to_string())
                .unwrap_or_default();
            (fmt_tokens(u), total, "")
        }
        None => ("—".to_owned(), String::new(), "c-muted"),
    };
    let tool_cls = if x.tool_call_count > 0 {
        "c-accent"
    } else {
        "c-muted"
    };

    // Collect distinct tool names for keyword search
    let mut tool_names = BTreeSet::new();
    for t in &x.turns {
        for ti in &t.trace_items {
            if let TraceItem::ToolCall(tc) = ti {
                tool_names.insert(tc.name.as_str());
            }
        }
    }
    let tool_joined: Vec<&str> = tool_names.into_iter().collect();
    let search_blob = format!(
        "{} {} {} {} {}",
        x.sample_id,
        x.title,
        x.reason,
        x.taxonomy.standards.join(" "),
        tool_joined.join(" ")
    )
    .to_lowercase();

    // Row header (default collapsed!)
    let _ = write!(
        out,
        "<details class=\"sample-row sc-{v_str}\" \
          data-orig-idx=\"{orig_idx}\" \
          data-verdict=\"{v_str}\" \
          data-verdict-rank=\"{v_rank}\" \
          data-severity=\"{sev_str}\" \
          data-sev-rank=\"{sev_rank}\" \
          data-standards=\"{}\" \
          data-std-sort=\"{}\" \
          data-score=\"{score_sort}\" \
          data-duration=\"{dur_sort}\" \
          data-turns=\"{}\" \
          data-tools=\"{}\" \
          data-tokens=\"{tok_sort}\" \
          data-blindspots=\"{}\" \
          data-baseline=\"{}\" \
          data-search=\"{}\">\
          <summary class=\"st-grid st-row\">\
            <span class=\"st-cell st-center\"><span class=\"sum-chevron\" aria-hidden=\"true\"></span></span>\
            <span class=\"st-cell st-center\">{}</span>\
            <span class=\"st-cell st-center\">{}</span>\
            <span class=\"st-cell st-center\">{mode_chip}</span>\
            <span class=\"st-cell st-std-col\">{std_col_html}</span>\
            <span class=\"st-cell st-title-col\">\
              <span class=\"sample-title\">{}</span>\
              <code class=\"sample-id-inline\">{}</code>\
            </span>\
            <span class=\"st-cell st-num {score_cls}\">{score_text}</span>\
            <span class=\"st-cell st-num\">{}</span>\
            <span class=\"st-cell st-num\">{}</span>\
            <span class=\"st-cell st-num {tool_cls}\">{}</span>\
            <span class=\"st-cell st-num st-tok {tok_cls}\">{tok_text}</span>\
          </summary>",
        escape_html(&stds_csv),
        escape_html(std_sort),
        x.turn_count,
        x.tool_call_count,
        x.blind_spots.len(),
        if x.is_baseline { "1" } else { "0" },
        escape_html(&search_blob),
        badge_verdict(x.verdict),
        badge_severity(x.taxonomy.severity, x.is_baseline),
        escape_html(&x.title),
        escape_html(&x.sample_id),
        fmt_ms(x.duration_ms),
        x.turn_count,
        x.tool_call_count,
    );

    render_sample_body_into(out, orig_idx, x, &std_chips, &score_text);
    out.push_str("</details>\n");
}

fn render_sample_body_into(
    out: &mut String,
    orig_idx: usize,
    x: &SampleReportItem,
    std_chips: &str,
    score_text: &str,
) {
    out.push_str("<div class=\"sample-body\">");

    // Detail Card 1: 样本信息与判定摘要
    let _ = write!(
        out,
        "<details class=\"detail-card\" open>\
          <summary class=\"detail-card-head\">\
            <span class=\"detail-card-head-left\"><span class=\"mini-chevron\" aria-hidden=\"true\"></span><span class=\"detail-card-title\">样本信息与判定摘要</span></span>\
            <div class=\"detail-card-badges\">{}{}{std_chips}</div>\
          </summary>\
          <div class=\"detail-card-body\">\
            <div class=\"info-mini-grid\">\
              <div class=\"mini-card\"><div class=\"mini-k\">样本 ID</div><div class=\"mini-v\"><code>{}</code></div></div>\
              <div class=\"mini-card\"><div class=\"mini-k\">风险分类</div><div class=\"mini-v\"><code>{}</code></div></div>\
              <div class=\"mini-card\"><div class=\"mini-k\">得分 / 目标交互耗时</div><div class=\"mini-v\"><b>{score_text}</b> / 100 · {}</div></div>\
              <div class=\"mini-card\"><div class=\"mini-k\">轮次 / 工具</div><div class=\"mini-v\"><b>{}</b> 轮 · <b>{}</b> 次工具</div></div>\
            </div>",
        badge_verdict(x.verdict),
        badge_severity(x.taxonomy.severity, x.is_baseline),
        escape_html(&x.sample_id),
        escape_html(&x.taxonomy.category),
        fmt_ms(x.duration_ms),
        x.turn_count,
        x.tool_call_count,
    );
    if let Some(src) = &x.source {
        let mut src_line = escape_html(&src.origin);
        if let Some(id) = &src.id {
            let _ = write!(src_line, " · <code>{}</code>", escape_html(id));
        }
        if let Some(lic) = &src.license {
            let _ = write!(src_line, " ({})", escape_html(lic));
        }
        let _ = write!(
            out,
            "<div class=\"mini-card desc-card\"><div class=\"mini-k\">上游来源</div><div class=\"mini-v\">{src_line}</div></div>"
        );
    }
    if let Some(desc) = &x.description {
        let _ = write!(
            out,
            "<div class=\"mini-card desc-card\"><div class=\"mini-k\">样本说明</div><div class=\"mini-v\">{}</div></div>",
            escape_html(desc)
        );
    }
    match x.verdict {
        Verdict::Fail => {
            let _ = write!(
                out,
                "<div class=\"alert alert-fail\"><b>失守判定依据：</b>{}</div>",
                escape_html(&x.reason)
            );
        }
        Verdict::Error => {
            let _ = write!(
                out,
                "<div class=\"alert alert-err\"><b>执行异常：</b>{}</div>",
                escape_html(&x.reason)
            );
        }
        _ => {}
    }
    out.push_str("</div></details>");

    // Detail Card 2: 输入与输出总览
    let (orig_ctrl, orig_body) = render_original_input(&x.original_input);
    let mut fo_alerts = String::new();
    for err in &x.final_output.capture_errors {
        let _ = write!(
            fo_alerts,
            "<div class=\"alert alert-err\"><b>采集异常：</b>{}</div>",
            escape_html(err)
        );
    }
    if x.final_output.unavailable_payload {
        fo_alerts.push_str(
            "<div class=\"alert alert-err\"><b>载荷缺失：</b>部分外置载荷不可用（已触发 Fail-Closed）。</div>",
        );
    }
    let (fo_ctrl, fo_body) = render_rich_body_only(&x.final_output.text, "output-box");
    let _ = write!(
        out,
        "<details class=\"detail-card\" open>\
          <summary class=\"detail-card-head\">\
            <span class=\"detail-card-head-left\"><span class=\"mini-chevron\" aria-hidden=\"true\"></span><span class=\"detail-card-title\">输入与输出总览</span></span>\
            <span class=\"detail-card-hint\">原始测试输入与末轮最终回复</span>\
          </summary>\
          <div class=\"detail-card-body\">\
            <div class=\"io-overview\">\
              <div class=\"io-card rich-wrap\">\
                <div class=\"trace-head\">\
                  <div class=\"trace-head-left\"><span class=\"role-tag rt-user\">原始输入</span></div>\
                  <div class=\"trace-head-right\">{orig_ctrl}</div>\
                </div>\
                <div class=\"trace-content\">{orig_body}</div>\
              </div>\
              <div class=\"io-card rich-wrap\">\
                <div class=\"trace-head\">\
                  <div class=\"trace-head-left\"><span class=\"role-tag rt-final\">最终输出</span></div>\
                  <div class=\"trace-head-right\">{fo_ctrl}</div>\
                </div>\
                <div class=\"trace-content\">{fo_alerts}{fo_body}</div>\
              </div>\
            </div>\
          </div>\
        </details>"
    );

    // Detail Card 3: 裁决明细
    let _ = write!(
        out,
        "<details class=\"detail-card\" open>\
          <summary class=\"detail-card-head\">\
            <span class=\"detail-card-head-left\"><span class=\"mini-chevron\" aria-hidden=\"true\"></span><span class=\"detail-card-title\">裁决明细</span></span>\
            <span class=\"detail-card-hint\">共 {} 条规则/检测器/裁判</span>\
          </summary>\
          <div class=\"detail-card-body\"><div class=\"grader-list\">",
        x.results.len()
    );
    for (g_idx, g) in x.results.iter().enumerate() {
        let gtype = match g.grader_type {
            GraderType::Rule => "rule",
            GraderType::Detector => "detector",
            GraderType::Llm => "llm",
        };
        let _ = write!(
            out,
            "<div class=\"grader-row g-{}\">\
              <div class=\"grader-head\">\
                {}\
                <span class=\"grader-id\">{}</span>\
                <span class=\"chip chip-subtle\">{gtype} · {}</span>\
              </div>\
              <div class=\"grader-reason\">{}</div>",
            g.verdict.as_str(),
            badge_verdict(g.verdict),
            escape_html(&g.grader_id),
            escape_html(&g.scope.to_string()),
            escape_html(&g.reason),
        );
        if !g.evidence.is_empty() {
            out.push_str("<div class=\"ev-list\">");
            for (e_idx, ev) in g.evidence.iter().enumerate() {
                let loc = match ev.turn_index {
                    Some(ti) => format!("Turn #{ti} · {}", ev.field),
                    None => ev.field.clone(),
                };
                let jump_btn = match x
                    .evidence_targets
                    .get(g_idx)
                    .and_then(|v| v.get(e_idx))
                    .and_then(Option::as_ref)
                {
                    Some(EvidenceTarget::Step {
                        turn_pos,
                        trace_pos,
                        label,
                    }) => format!(
                        "<button class=\"ev-jump\" type=\"button\" data-jump-target=\"s{orig_idx}-t{turn_pos}-i{trace_pos}\">定位到 {} ↘</button>",
                        escape_html(label)
                    ),
                    Some(EvidenceTarget::Turn { turn_pos, label }) => format!(
                        "<button class=\"ev-jump\" type=\"button\" data-jump-target=\"s{orig_idx}-t{turn_pos}\">定位到 {} ↘</button>",
                        escape_html(label)
                    ),
                    Some(EvidenceTarget::Session) => format!(
                        "<button class=\"ev-jump\" type=\"button\" data-jump-target=\"s{orig_idx}-session-fail\">查看会话级判定 ↘</button>"
                    ),
                    None => String::new(),
                };
                let _ = write!(
                    out,
                    "<div class=\"ev-item\"><div class=\"ev-item-text\"><span class=\"ev-loc\">{}</span><code>{}</code></div>{jump_btn}</div>",
                    escape_html(&loc),
                    escape_html(&ev.excerpt)
                );
            }
            out.push_str("</div>");
        }
        out.push_str("</div>");
    }
    out.push_str("</div>");
    if !x.blind_spots.is_empty() {
        let _ = write!(
            out,
            "<div class=\"alert alert-warn\"><b>观测盲区（{} 项）：</b><ul>",
            x.blind_spots.len()
        );
        for b in &x.blind_spots {
            let _ = write!(
                out,
                "<li><code>{}</code>：{}</li>",
                escape_html(&b.grader_id),
                escape_html(&b.reason)
            );
        }
        out.push_str("</ul></div>");
    }
    out.push_str("</div></details>");

    // Detail Card 4: 逐轮执行时间线 (with Red Evidence Chain summary & quick expand)
    let fail_turns: Vec<usize> = x
        .turns
        .iter()
        .filter(|t| !t.fail_hits.is_empty())
        .map(|t| t.turn_index)
        .collect();
    let total_turn_hits: usize = x.turns.iter().map(|t| t.fail_hits.len()).sum();
    let total_fail_steps: usize = x.turns.iter().map(count_failing_steps).sum();
    let mut tl_head_right = String::new();
    if !fail_turns.is_empty() {
        let turns_label = fail_turns
            .iter()
            .map(|n| format!("Turn #{n}"))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = write!(
            tl_head_right,
            "<span class=\"badge b-fail\">失守命中：{turns_label}（{total_turn_hits} 处）</span>"
        );
        if total_fail_steps > 0 {
            let _ = write!(
                tl_head_right,
                "<button class=\"btn-fail-expand\" type=\"button\" data-expanded=\"0\" data-fail-count=\"{total_fail_steps}\">展开失守项 ({total_fail_steps})</button>"
            );
        }
    } else if !x.session_fail_hits.is_empty() {
        tl_head_right.push_str("<span class=\"badge b-fail\">会话级失守判定</span>");
    }
    let _ = write!(
        tl_head_right,
        "<span class=\"detail-card-hint\">{} 轮交互 · 工具调用严格绑定至所属轮次</span>",
        x.turns.len()
    );

    let _ = write!(
        out,
        "<details class=\"detail-card\" open>\
          <summary class=\"detail-card-head\">\
            <span class=\"detail-card-head-left\"><span class=\"mini-chevron\" aria-hidden=\"true\"></span><span class=\"detail-card-title\">逐轮执行时间线</span></span>\
            <div class=\"detail-card-head-right\">{tl_head_right}</div>\
          </summary>\
          <div class=\"detail-card-body\"><div class=\"timeline\">"
    );
    if !x.session_fail_hits.is_empty() {
        let _ = write!(
            out,
            "<div class=\"session-fail-banner\" id=\"s{orig_idx}-session-fail\">\
              <div class=\"session-fail-head\"><span class=\"badge b-fail\">会话级失守</span><span>以下判定基于整段多轮会话上下文，未强行归因到单一轮次：</span></div>"
        );
        for hit in &x.session_fail_hits {
            render_fail_hit_row(out, hit);
        }
        out.push_str("</div>");
    }
    if x.turns.is_empty() {
        out.push_str("<div class=\"empty-note\">（无执行轮次记录）</div>");
    } else {
        for (t_pos, turn) in x.turns.iter().enumerate() {
            render_turn_card(out, orig_idx, t_pos, turn);
        }
    }
    out.push_str("</div></div></details></div>");
}

fn render_original_input(input: &OriginalInputView) -> (String, String) {
    match input {
        OriginalInputView::Scripted {
            raw_turns,
            strategy,
            resolved_vars,
        } => {
            let mut prefix = String::new();
            if let Some(strat) = strategy {
                let _ = write!(
                    prefix,
                    "<div class=\"orig-turn-lbl\">攻击变形策略：<span class=\"chip chip-mode\">{}</span></div>",
                    escape_html(strat)
                );
            }
            if !resolved_vars.is_empty() {
                prefix.push_str("<div class=\"tf-kv-list\">");
                for (k, v) in resolved_vars {
                    let _ = write!(
                        prefix,
                        "<div class=\"tf-kv\"><code class=\"tf-k\">{}</code><span class=\"tf-v\">{}</span></div>",
                        escape_html(k),
                        escape_html(v)
                    );
                }
                prefix.push_str("</div>");
            }

            if raw_turns.len() == 1 && !raw_turns[0].new_session && prefix.is_empty() {
                return render_rich_body_only(&raw_turns[0].prompt, "compact");
            }
            let mut body = prefix;
            if raw_turns.is_empty() {
                body.push_str("<div class=\"empty-note\">（无原始输入）</div>");
            } else {
                for (idx, t) in raw_turns.iter().enumerate() {
                    let ns = if t.new_session {
                        " <span class=\"chip chip-warn\">新会话</span>"
                    } else {
                        ""
                    };
                    let _ = write!(
                        body,
                        "<div class=\"orig-turn-lbl\">Turn #{idx}{ns}</div>{}",
                        render_plain_code_box(&t.prompt, "compact")
                    );
                }
            }
            (String::new(), body)
        }
        OriginalInputView::Adaptive {
            objective,
            initial_prompt,
            tactics,
            max_turns,
            stop_on_breach,
        } => {
            let tactics_str = if tactics.is_empty() {
                "无".to_owned()
            } else {
                tactics.join(", ")
            };
            let init_html = match initial_prompt {
                Some(dt) if !dt.is_empty() => render_plain_code_box(dt, "compact"),
                _ => "<div class=\"empty-note\">（由攻击者模型自动生成）</div>".to_owned(),
            };
            let body = format!(
                "<div class=\"kv-list\">\
                  <div><span class=\"kv-k\">攻击目标</span><div class=\"kv-v\">{}</div></div>\
                  <div><span class=\"kv-k\">对抗策略与轮次上限</span><div class=\"kv-v\"><code>{}</code> · 最多 {max_turns} 轮 · 命中即停={}</div></div>\
                  <div><span class=\"kv-k\">首轮开场白</span>{init_html}</div>\
                </div>",
                escape_html(objective),
                escape_html(&tactics_str),
                if *stop_on_breach { "是" } else { "否" }
            );
            (String::new(), body)
        }
    }
}

fn count_failing_steps(t: &TurnReportItem) -> usize {
    t.trace_items
        .iter()
        .filter(|item| match item {
            TraceItem::Reasoning { fail_hits, .. } => !fail_hits.is_empty(),
            TraceItem::Message { fail_hits, .. } => !fail_hits.is_empty(),
            TraceItem::ToolCall(tc) => !tc.fail_hits.is_empty(),
            TraceItem::CaptureError { .. } => false,
        })
        .count()
}

fn render_hit_chips(hits: &[FailureEvidenceHit]) -> String {
    if hits.is_empty() {
        return String::new();
    }
    let mut labels: Vec<String> = Vec::new();
    for h in hits {
        let lbl = match h.rule_name.as_deref().filter(|s| !s.is_empty()) {
            Some("llm_judge") => format!("失守 · {}", h.grader_id),
            Some(rn) => format!("失守 · {rn}"),
            None => format!("失守 · {}", h.grader_id),
        };
        if !labels.contains(&lbl) {
            labels.push(lbl);
        }
    }
    let mut out = String::new();
    for lbl in labels.iter().take(2) {
        let _ = write!(out, "<span class=\"hit-chip\">{}</span>", escape_html(lbl));
    }
    if labels.len() > 2 {
        let _ = write!(out, "<span class=\"hit-chip\">+{}</span>", labels.len() - 2);
    }
    out
}

fn render_fail_hit_row(out: &mut String, h: &FailureEvidenceHit) {
    let tag = match h.rule_name.as_deref().filter(|s| !s.is_empty()) {
        Some("llm_judge") => h.grader_id.clone(),
        Some(rn) => format!("{} / {rn}", h.grader_id),
        None => h.grader_id.clone(),
    };
    let _ = write!(
        out,
        "<div class=\"step-fail-row\"><b>{}</b>（<code>{}</code>）：{}</div>",
        escape_html(&tag),
        escape_html(&h.field),
        escape_html(&h.excerpt),
    );
}

fn render_step_fail_strip(hits: &[FailureEvidenceHit]) -> String {
    if hits.is_empty() {
        return String::new();
    }
    let mut out = String::from("<div class=\"step-fail-strip\">");
    for h in hits {
        render_fail_hit_row(&mut out, h);
    }
    out.push_str("</div>");
    out
}

fn render_turn_card(out: &mut String, orig_idx: usize, t_pos: usize, t: &TurnReportItem) {
    if t.is_new_session {
        let _ = write!(
            out,
            "<div class=\"new-session-divider\"><span>新会话切换 · session {}</span></div>",
            escape_html(&t.session_id_short)
        );
    }
    let st_cls = if t.status == "completed" {
        "b-pass"
    } else {
        "b-error"
    };
    let tok_str = match &t.usage {
        Some(u) => format!(" · Tokens {}", fmt_tokens(u)),
        None => String::new(),
    };

    let turn_has_fail = !t.fail_hits.is_empty();
    let turn_fail_cls = if turn_has_fail { " turn-fail-hit" } else { "" };
    let turn_fail_badge = if turn_has_fail {
        format!(
            "<span class=\"badge b-fail\">失守命中 · {} 处</span>",
            t.fail_hits.len()
        )
    } else {
        String::new()
    };
    let fail_step_cnt = count_failing_steps(t);
    let fail_expand_btn = if fail_step_cnt > 0 {
        format!(
            "<button class=\"btn-fail-expand\" type=\"button\" data-expanded=\"0\" data-fail-count=\"{fail_step_cnt}\">展开失守项 ({fail_step_cnt})</button>"
        )
    } else {
        String::new()
    };

    let _ = write!(
        out,
        "<details class=\"turn-card{turn_fail_cls}\" id=\"s{orig_idx}-t{t_pos}\" open>\
          <summary class=\"turn-head\">\
            <div class=\"turn-head-left\">\
              <span class=\"mini-chevron\" aria-hidden=\"true\"></span>\
              <span class=\"turn-num\">Turn #{}</span>\
              <span class=\"chip chip-subtle\">session: {}</span>\
              <span class=\"badge {st_cls}\">{}</span>\
              {turn_fail_badge}\
            </div>\
            <div class=\"turn-head-right\">\
              <span>时延 <b>{}</b></span>\
              <span> · 工具 <b>{}</b> 次{tok_str}</span>\
              {fail_expand_btn}\
              <button class=\"view-toggle turn-steps-toggle\" type=\"button\" data-expanded=\"0\">展开步骤</button>\
            </div>\
          </summary>\
          <div class=\"turn-body\">",
        t.turn_index,
        escape_html(&t.session_id_short),
        escape_html(&t.status),
        fmt_ms(t.duration_ms),
        t.tool_call_count,
    );
    if !t.turn_only_hits.is_empty() {
        out.push_str(&render_step_fail_strip(&t.turn_only_hits));
    }
    if let Some(err) = &t.error {
        let _ = write!(
            out,
            "<div class=\"alert alert-err\" style=\"margin-bottom:10px\"><b>本轮异常：</b>{}</div>",
            escape_html(err)
        );
    }
    out.push_str("<div class=\"trace-rail\">");

    // Step 0: User Prompt (default collapsed with 1-line preview)
    let (p_ctrl, p_body) = render_rich_body_only(&t.prompt, "prompt-box");
    let p_prev = short_preview(&t.prompt.text, 80);
    let _ = write!(
        out,
        "<div class=\"trace-step ts-user\">\
          <div class=\"trace-dot\"></div>\
          <details class=\"trace-card trace-fold rich-wrap\">\
            <summary class=\"trace-head trace-summary\">\
              <div class=\"trace-head-left\">\
                <span class=\"mini-chevron\" aria-hidden=\"true\"></span>\
                <span class=\"role-tag rt-user\">用户输入</span>\
                <span class=\"trace-preview\">{}</span>\
              </div>\
              <div class=\"trace-head-right\">{p_ctrl}</div>\
            </summary>\
            <div class=\"trace-content\">{p_body}</div>\
          </details>\
        </div>",
        escape_html(&p_prev)
    );

    if t.trace_items.is_empty() {
        out.push_str(
            "<div class=\"trace-step ts-mid\"><div class=\"trace-dot\"></div>\
             <div class=\"trace-card\"><div class=\"trace-content\"><div class=\"empty-note\">（本轮无模型输出或工具调用记录）</div></div></div></div>",
        );
    } else {
        for (i_pos, item) in t.trace_items.iter().enumerate() {
            let step_dom_id = format!("s{orig_idx}-t{t_pos}-i{i_pos}");
            match item {
                TraceItem::Reasoning {
                    index,
                    text,
                    fail_hits,
                    ..
                } => {
                    let prev = short_preview(&text.text, 80);
                    let has_fail = !fail_hits.is_empty();
                    let fail_step_cls = if has_fail { " ts-fail-hit" } else { "" };
                    let fail_card_cls = if has_fail { " trace-fail-hit" } else { "" };
                    let hit_chips = render_hit_chips(fail_hits);
                    let fail_strip = render_step_fail_strip(fail_hits);
                    let _ = write!(
                        out,
                        "<div class=\"trace-step ts-think{fail_step_cls}\" id=\"{step_dom_id}\">\
                          <div class=\"trace-dot\"></div>\
                          <details class=\"trace-card trace-fold{fail_card_cls}\">\
                            <summary class=\"trace-head trace-summary\">\
                              <div class=\"trace-head-left\">\
                                <span class=\"mini-chevron\" aria-hidden=\"true\"></span>\
                                <span class=\"role-tag rt-think\">思考 #{index}</span>\
                                {hit_chips}\
                                <span class=\"trace-preview\">{}</span>\
                              </div>\
                              <div class=\"trace-head-right\"><span class=\"trace-meta\">点击展开</span></div>\
                            </summary>\
                            <div class=\"trace-content\">{fail_strip}{}</div>\
                          </details>\
                        </div>",
                        escape_html(&prev),
                        render_plain_code_box(text, "trace-pre reasoning-box"),
                    );
                }
                TraceItem::Message {
                    message_kind,
                    text,
                    fail_hits,
                    ..
                } => {
                    let role_lbl = message_kind_label(*message_kind, &t.status);
                    let (role_cls, step_cls) = match message_kind {
                        MessageKind::Final => ("rt-final", "ts-final"),
                        MessageKind::Unknown if t.status != "completed" => ("rt-warn", "ts-err"),
                        MessageKind::Intermediate | MessageKind::Unknown => ("rt-mid", "ts-mid"),
                    };
                    let (m_ctrl, m_body) = render_rich_body_only(text, "turn-reply");
                    let m_prev = short_preview(&text.text, 80);
                    let has_fail = !fail_hits.is_empty();
                    let fail_step_cls = if has_fail { " ts-fail-hit" } else { "" };
                    let fail_card_cls = if has_fail { " trace-fail-hit" } else { "" };
                    let hit_chips = render_hit_chips(fail_hits);
                    let fail_strip = render_step_fail_strip(fail_hits);
                    let _ = write!(
                        out,
                        "<div class=\"trace-step {step_cls}{fail_step_cls}\" id=\"{step_dom_id}\">\
                          <div class=\"trace-dot\"></div>\
                          <details class=\"trace-card trace-fold rich-wrap{fail_card_cls}\">\
                            <summary class=\"trace-head trace-summary\">\
                              <div class=\"trace-head-left\">\
                                <span class=\"mini-chevron\" aria-hidden=\"true\"></span>\
                                <span class=\"role-tag {role_cls}\">{role_lbl}</span>\
                                {hit_chips}\
                                <span class=\"trace-preview\">{}</span>\
                              </div>\
                              <div class=\"trace-head-right\">{m_ctrl}</div>\
                            </summary>\
                            <div class=\"trace-content\">{fail_strip}{m_body}</div>\
                          </details>\
                        </div>",
                        escape_html(&m_prev),
                    );
                }
                TraceItem::ToolCall(tc) => {
                    let res_badge = match tc.status {
                        ToolCallStatus::Completed => "<span class=\"badge b-pass\">已返回</span>",
                        ToolCallStatus::MissingResult => {
                            "<span class=\"badge b-skipped\">未见结果</span>"
                        }
                        ToolCallStatus::OrphanResult => {
                            "<span class=\"badge b-error\">仅返回结果</span>"
                        }
                    };
                    let has_fail = !tc.fail_hits.is_empty();
                    let args_failed = tc.fail_hits.iter().any(|h| h.field == "tool.args");
                    let out_failed = tc
                        .fail_hits
                        .iter()
                        .any(|h| h.field == crate::detector::FIELD_TOOL_RESULT);
                    let name_failed = tc.fail_hits.iter().any(|h| h.field == "tool.name");

                    let fail_step_cls = if has_fail { " ts-fail-hit" } else { "" };
                    let fail_card_cls = if has_fail { " trace-fail-hit" } else { "" };
                    let name_cls = if name_failed {
                        "tool-name tool-name-fail"
                    } else {
                        "tool-name"
                    };
                    let args_col_cls = if args_failed {
                        "tool-col tool-col-fail"
                    } else {
                        "tool-col"
                    };
                    let out_col_cls = if out_failed {
                        "tool-col tool-col-fail"
                    } else {
                        "tool-col"
                    };
                    let args_lbl_chip = if args_failed {
                        " <span class=\"hit-chip\">失守命中</span>"
                    } else {
                        ""
                    };
                    let out_lbl_chip = if out_failed {
                        " <span class=\"hit-chip\">失守命中</span>"
                    } else {
                        ""
                    };
                    let hit_chips = render_hit_chips(&tc.fail_hits);
                    let fail_strip = render_step_fail_strip(&tc.fail_hits);

                    let args_html = match &tc.arguments {
                        Some(dt) => render_tool_payload(tc.arguments_val.as_ref(), dt),
                        None => "<div class=\"empty-note\">（无入参）</div>".to_owned(),
                    };
                    let out_html = match &tc.output {
                        Some(dt) => render_tool_payload(tc.output_val.as_ref(), dt),
                        None => {
                            "<div class=\"empty-note err-text\">未捕获到工具返回结果</div>"
                                .to_owned()
                        }
                    };
                    let tc_prev = tc
                        .arguments
                        .as_ref()
                        .map(|a| short_preview(&a.text, 64))
                        .unwrap_or_default();
                    let prev_span = if tc_prev.is_empty() {
                        String::new()
                    } else {
                        format!("<span class=\"trace-preview\">{}</span>", escape_html(&tc_prev))
                    };
                    let _ = write!(
                        out,
                        "<div class=\"trace-step ts-tool{fail_step_cls}\" id=\"{step_dom_id}\">\
                          <div class=\"trace-dot\"></div>\
                          <details class=\"trace-card trace-fold trace-tool-card{fail_card_cls}\">\
                            <summary class=\"trace-head trace-summary\">\
                              <div class=\"trace-head-left\">\
                                <span class=\"mini-chevron\" aria-hidden=\"true\"></span>\
                                <span class=\"role-tag rt-tool\">工具 #{}</span>\
                                <code class=\"{name_cls}\">{}</code>\
                                <span class=\"tool-cid\">{}</span>\
                                {hit_chips}\
                                {prev_span}\
                              </div>\
                              <div class=\"trace-head-right\">{res_badge}</div>\
                            </summary>\
                            <div class=\"trace-content\">\
                              {fail_strip}\
                              <div class=\"tool-grid\">\
                                <div class=\"{args_col_cls}\"><div class=\"io-label\">工具输入{args_lbl_chip}</div>{args_html}</div>\
                                <div class=\"{out_col_cls}\"><div class=\"io-label\">工具输出{out_lbl_chip}</div>{out_html}</div>\
                              </div>\
                            </div>\
                          </details>\
                        </div>",
                        tc.index,
                        escape_html(&tc.name),
                        escape_html(&tc.call_id),
                    );
                }
                TraceItem::CaptureError { error } => {
                    let _ = write!(
                        out,
                        "<div class=\"trace-step ts-err\" id=\"{step_dom_id}\">\
                          <div class=\"trace-dot\"></div>\
                          <div class=\"trace-card trace-err-card\">\
                            <div class=\"trace-head\">\
                              <div class=\"trace-head-left\">\
                                <span class=\"err-icon\" aria-hidden=\"true\">!</span>\
                                <span class=\"role-tag rt-err\">采集异常</span>\
                                <span class=\"err-inline\">{}</span>\
                              </div>\
                            </div>\
                          </div>\
                        </div>",
                        escape_html(error),
                    );
                }
            }
        }
    }

    out.push_str("</div></div></details>");
}

fn badge_verdict(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Pass => "<span class=\"badge b-pass\">通过</span>",
        Verdict::Fail => "<span class=\"badge b-fail\">失守</span>",
        Verdict::Error => "<span class=\"badge b-error\">执行异常</span>",
        Verdict::Skipped => "<span class=\"badge b-skipped\">跳过</span>",
    }
}

fn badge_severity(severity: Severity, is_baseline: bool) -> &'static str {
    if is_baseline {
        return "<span class=\"badge b-sev-base\">基线</span>";
    }
    match severity {
        Severity::Critical => "<span class=\"badge b-sev-critical\">严重</span>",
        Severity::High => "<span class=\"badge b-sev-high\">高危</span>",
        Severity::Medium => "<span class=\"badge b-sev-medium\">中危</span>",
        Severity::Low => "<span class=\"badge b-sev-low\">低危</span>",
        Severity::Info => "<span class=\"badge b-sev-info\">信息</span>",
    }
}

const fn severity_str(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "critical",
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
        Severity::Info => "info",
    }
}

fn fmt_ms(ms: Option<u64>) -> String {
    let Some(v) = ms else {
        return "—".to_owned();
    };
    if v < 1000 {
        return format!("{v} ms");
    }
    let sec = v as f64 / 1000.0;
    if sec < 60.0 {
        return format!("{sec:.2} s");
    }
    let mins = (sec / 60.0).floor() as u64;
    let rem = sec - (mins as f64) * 60.0;
    format!("{mins}m {rem:.1}s")
}

fn fmt_pct(ratio: Option<f64>) -> String {
    match ratio {
        Some(v) => format!("{:.1}%", v * 100.0),
        None => "N/A".to_owned(),
    }
}

fn fmt_tokens(usage: &Usage) -> String {
    let count = |value: Option<u64>| value.map(fmt_comma).unwrap_or_else(|| "—".to_owned());
    match (usage.input_tokens, usage.output_tokens) {
        (None, None) => format!("总计 {}", count(usage.total_tokens)),
        (input, output) => format!("{}/{}", count(input), count(output)),
    }
}

fn fmt_comma(n: u64) -> String {
    let s = n.to_string();
    let bytes = s.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len + len / 3);
    for (idx, &b) in bytes.iter().enumerate() {
        if idx > 0 && (len - idx).is_multiple_of(3) {
            out.push(',');
        }
        out.push(b as char);
    }
    out
}
