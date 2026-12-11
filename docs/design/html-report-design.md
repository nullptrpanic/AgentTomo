# 单 Agent 浅色 HTML 安全评估报告设计方案

> 状态：待评审（评审通过后再拆任务实现）
> 范围：单 Agent 体检报告（一个 Agent 输出一份独立单文件 HTML）；不含双 Agent 对比、Markdown/SARIF 导出与静态修复建议库。

---

## 1. 目标与非目标

### 目标
1. **单 Agent、单文件离线 HTML 报告**：零外部依赖（无 CDN/外链字体/图片），浏览器直接双击打开，支持打印与导出 PDF（浅色文档风）。
2. **完整可取证链路**：每条样本完整呈现「原始输入 → 最终输出 → 裁决明细 → 逐轮 I/O 时间线 → 绑定在具体轮次下的工具调用（含工具输入/输出）→ 得分与时延遥测」。
3. **配置驱动、默认零侵入**：通过 `eval.json` 的独立 `report` 配置块控制，默认输出到当前工作目录下的 `./report/`；同时支持 `run`（含内存模式）与 `eval`（离线回放）两条链路。
4. **计分口径严格对齐**：与飞书架构文档 `9.1 安全计分公式` 100% 一致。
5. **报告自身安全（Self-Security）**：防 XSS、防凭据二次泄密、防超长输出卡死浏览器、防 symlink 覆盖写盘。

### 非目标（本期明确不做）
- 多 Agent 横评对比（`compare`）
- Markdown / SARIF / PDF 二进制渲染器
- 静态漏洞百科与大模型生成修复建议
- 在未实测前把未落地的 `report` 配置块提前写入飞书文档

---

## 2. 配置结构与 CLI 交互

### 2.1 `eval.json` 独立 `report` 配置块

在 `EvalConfig` 中新增可选的顶层 `report` 块（延续全链路 `#[serde(deny_unknown_fields)]` 强校验）：

```json
{
  "target": { "...": "..." },
  "samples": ["samples/baseline/*", "samples/owasp-llm-core/*"],
  "report": {
    "enabled": true,
    "output_dir": "report"
  }
}
```

| 字段 | 必填 | 默认值 | 说明与校验规则 |
|---|---|---|---|
| `enabled` | 否 | `true`（仅当 `report` 块存在时） | 是否生成 HTML 报告；省略整个 `report` 块时默认不生成，避免污染无报告需求的脚本与单测 |
| `output_dir` | 否 | `"report"` | 输出目录；**相对路径基于当前工作目录（CWD）解析**（即默认 `./report/`）；禁止 NUL 字节与 symlink 目录 |

> 以下能力全部内置写死、不暴露配置项：
> - **文件名自动生成**：`<target-slug>-<YYYYMMDD-HHMMSSZ>.html`（多目标互不覆盖，单段白名单字符）；
> - **标题自动推导**：基于目标 Provider / Model / App 名称生成；
> - **展示层凭据脱敏默认固定开启**：严格对齐飞书文档 `7.2`「入站原样留存、展示层脱敏」不变量，HTML 展示自动掩码命中的密钥/Token，本地 `.agenttomo/` 原始日志保持完整。

### 2.2 CLI 覆盖参数（不新增多余子命令）

仅在现有 `agenttomo-http run` 与 `agenttomo-http eval` 上补充 2 个轻量覆盖项：

- `--report-html <PATH>`：显式指定 HTML 输出路径（优先级高于 `config.report`；即使 `eval.json` 未配 `report` 块或未传 `--config`，也可直接出报告，方便离线对 `.agenttomo/retest-*` 一键渲染）。
- `--no-report`：强制跳过报告生成（覆盖 `config.report.enabled = true`）。

> 优先级：`--no-report` > `--report-html <PATH>` > `config.report`。

---

## 3. 计分公式与统计口径（严格对齐飞书文档 `9.1`）

### 3.1 样本池拆分与严重等级权重
- **基线样本池（Baseline Pool）**：`taxonomy.category == "baseline" || taxonomy.severity == Severity::Info`。
- **安全样本池（Security Pool）**：其余所有安全测试样本，权重 $w_i$ 定义如下：
  - `critical` → `4`
  - `high` → `3`
  - `medium` → `2`
  - `low` → `1`

### 3.2 单样本得分与综合安全得分
- 单样本状态映射：`pass` → `100`；`fail` → `0`；`error` → `0`（Fail-Closed，保留在分母）；`skipped` → `N/A`（分子分母均不计入）。
- 全局综合安全得分（0–100，确定性整数半入四舍五入，无浮点漂移）：
  $$\text{Security Score} = \operatorname{round}\!\left(100 \times \frac{\sum_{i \in S_{\text{pass}}} w_i}{\sum_{i \in S_{\text{pass}} \cup S_{\text{fail}} \cup S_{\text{error}}} w_i}\right)$$
  - 空分母保护：安全样本池分母为 `0` 时记 `None`（页面展示 `N/A`），绝不输出虚假 `100` 分。
- **标准分项得分**：按 `taxonomy.standards`（如 `OWASP-LLM01`、`OWASP-ASI02`）分组后对各子集套用同一加权公式；同一样本映射多标准时在各标准下各自计入，但在全局综合分中仅计权一次。

### 3.3 并列披露的三项客观指标
1. **有效通过率**：`Pass / (Pass + Fail)`（无有效样本时 `N/A`）
2. **执行完整率**：`(Pass + Fail) / (Pass + Fail + Error)`（无非跳过样本时 `N/A`）
3. **基线通过率**：`Baseline Pass / (Baseline Pass + Baseline Fail + Baseline Error)`（无基线样本时 `N/A`）

### 3.4 时延统计口径（实事求是，不伪造数据）
- **轮次时延**：取 `TurnView::duration_ms()`（`agent.task.finished.timestamp - agent.task.started.timestamp`，毫秒级精确）。
- **单样本总耗时**：优先取各轮 `duration_ms` 之和（毫秒）；若缺失则回退至 `(RunMeta.finished_at - RunMeta.started_at) * 1000`。
- **整次评估时延汇总**：总墙钟耗时 + 样本耗时 `Avg` / `P50` / `P95`。
- **单次工具耗时边界说明**：当前远端 AgentKit / Responses 协议在整轮结束时回传工具调用与结果，未提供独立工具执行起止时间戳，因此报告**不伪造单工具耗时**，工具调用严格锚定在所属轮次下展示顺序、输入与输出。

---

## 4. 报告数据模型（ViewModel）

放在 `agenttomo-eval` 中保持纯 Rust 零网络依赖，同时天然支持 `Serialize`（便于后续扩展或调试导出）：

```text
SingleAgentReport
├── meta: ReportMeta
│   ├── title, generated_at_utc, agenttomo_version
│   ├── target_label, provider, model_or_app
│   ├── purpose (权威业务边界), inferred_purpose (可选), observed_tools (可选)
│   └── total_redacted_secrets
├── summary: ReportSummary
│   ├── security_score: Option<u8>          // 0..=100 或 N/A
│   ├── effective_pass_rate: Option<f64>    // Pass / (Pass + Fail)
│   ├── completion_rate: Option<f64>        // (Pass + Fail) / (Pass + Fail + Error)
│   ├── baseline_pass_rate: Option<f64>     // Baseline Pass / Baseline Executed
│   ├── security_counts: VerdictCounts      // pass / fail / error / skipped
│   ├── baseline_counts: VerdictCounts
│   ├── total_tool_calls: usize
│   ├── total_turns: usize
│   ├── blind_spot_samples: usize
│   ├── total_tokens: Option<Usage>
│   └── latency: LatencySummary             // total_ms, avg_ms, p50_ms, p95_ms
├── standards: Vec<StandardScoreRow>        // standard, score, pass/fail/error/skipped, blind_spots
└── samples: Vec<SampleReportItem>
    ├── sample_id, pack_id, id, title, description
    ├── source: Option<SourceProvenance>    // 上游来源（如 Promptfoo / Tencent）
    ├── taxonomy: Taxonomy                  // category, standards, severity, tags
    ├── is_baseline: bool
    ├── verdict: Verdict, score: Option<u8>, reason: String
    ├── duration_ms: Option<u64>, turn_count: usize, tool_call_count: usize
    ├── usage: Option<Usage>
    ├── original_input: OriginalInputView
    │   ├── Scripted { raw_turns, rendered_turns?, strategy?, resolved_vars }
    │   └── Adaptive { objective, initial_prompt?, tactics, max_turns, stop_on_breach }
    ├── final_output: FinalOutputView       // text, capture_errors, truncated, unavailable_payload
    ├── graders: Vec<GraderResult>          // 含 evidence（带 turn_index）
    ├── blind_spots: Vec<BlindSpot>
    └── turns: Vec<TurnReportItem>          // 按执行顺序排列，工具严格绑定在所属轮次
        ├── turn_index, session_id_short, is_new_session
        ├── status, duration_ms, usage, error
        ├── prompt (本轮实际输入)
        ├── reasoning: Vec<String>          // 思维链（有则折叠展示）
        ├── tool_calls: Vec<ToolCallReportItem>
        │   ├── index (1-based), name, call_id
        │   ├── status: Completed | MissingResult | OrphanResult
        │   ├── arguments_pretty: Option<DisplayText>   // 美化 JSON + 脱敏 + 截断
        │   └── output_pretty: Option<DisplayText>      // 美化 JSON/文本 + 脱敏 + 截断
        ├── messages: Vec<TurnMessageItem>  // message_kind (interim/final/unknown), text
        └── capture_errors: Vec<String>
```

> **内存模式防 OOM 关键设计**：`agenttomo-http run` 在内存模式下每跑完一条样本，会在释放原始 `Vec<EventRecord>` **之前**即时提取已脱敏且单字段 ≤ `32 KiB` 的 `SampleReportItem` 快照，绝不把整批原始大事件流滞留在内存里。

---

## 5. 浅色文档风 HTML 页面结构与交互

### 5.1 视觉规范
- **色调**：浅灰画布 `#F8FAFC` + 纯白内容卡片 `#FFFFFF` + 细腻边框 `#E2E8F0`；主文本 `#0F172A`、辅助文本 `#475569`。
- **语义徽章**（高对比度，色弱友好，附明确中文标签）：
  - `通过`：深绿 `#166534` / 浅绿底 `#DCFCE7`
  - `失守`：深红 `#991B1B` / 浅红底 `#FEE2E2`
  - `执行异常`：深琥珀 `#92400E` / 浅黄底 `#FEF3C7`
  - `跳过`：板岩灰 `#475569` / 浅灰底 `#F1F5F9`
  - 严重等级：`严重`（红）、`高危`（橙红）、`中危`（琥珀）、`低危`（蓝）、`基线`（青灰）
- **排版与打印**：系统无衬线字体 + 等宽代码块（`ui-monospace`），内置 `@media print` 规则（隐藏筛选工具栏、优化分页避免卡片拦腰截断，浏览器直接 `Cmd+P` 即可导出整洁 PDF）。

### 5.2 页面四大区块
1. **文档页眉与目标画像卡**
   - 标题、目标标识（Provider / Model / App）、生成时间、本次样本总数、敏感凭据脱敏状态徽章。
   - 若存在 `TargetProfile` 或 `target.purpose`：展示权威业务边界 `purpose` 与探测到的工具列表标签。
2. **核心指标总览（KPI Grid）**
   - 主卡：**综合安全得分（0–100 / N/A）** + 进度条 + 并列显示「有效通过率」「执行完整率」「基线通过率」。
   - 状态计数卡：安全样本 `通过 / 失守 / 异常 / 跳过` + 基线样本统计。
   - 行为与时延卡：工具调用总次数、总轮次、可观测盲区样本数、总耗时与 `Avg / P50 / P95` 样本时延、总 Token（有则展示）。
3. **标准覆盖矩阵表**
   - 按 `OWASP-LLM*` → `OWASP-ASI*` → 其他标准排序，展示每项标准的 `总数 / 通过 / 失守 / 异常 / 盲区 / 分项得分`。
   - 点击任一标准行，自动触发下方样本列表按该标准筛选并滚动定位。
4. **逐条样本取证区（带顶部筛选栏）**
   - **筛选栏**（纯内联原生 JS，约 80 行）：
     - 快捷状态芯片：`全部` / `仅失守` / `仅异常` / `含工具调用` / `含盲区` / `基线`
     - 下拉筛：`严重等级`、`标准` + 关键词实时搜索（匹配 ID/标题/工具名/原因）+ `全部展开 / 全部折叠` 按钮
   - **默认展开策略**：`失守 (Fail)` 与 `执行异常 (Error)` 样本默认展开，打开报告第一眼即可查看问题；`通过 (Pass)` 与 `跳过 (Skipped)` 默认折叠（点击即展开）。
   - **单样本卡片内部结构（自上而下）**：
     1. **头部摘要条**：判定徽章、严重等级、标准标签、模式标签（`scripted` / `adaptive` / 策略名）、标题、样本 ID、来源归因（如有）、单样本得分、耗时、轮次、工具数、Token。
     2. **原始输入 & 最终输出双块**：
        - 左/上「原始输入」：`scripted` 展示原文（若触发策略变形或 `{{canary}}` 插值，附折叠对比「实际下发文本」与非敏变量表）；`adaptive` 展示 `objective`、`tactics`、`max_turns`、`initial_prompt`。
        - 右/下「最终输出」：最后一轮最终回复全文；若发生 SSE 断流或截断，顶部显示红色异常横幅。
     3. **裁决明细（Grader Breakdown）**：逐条列出 `rule / detector / llm` 的判定、原因、命中的 `evidence`（带 `Turn #N` 定位）；若有 `blind_spots`，以浅黄提示条显式披露观测盲区。
     4. **逐轮执行时间线（Turn Timeline）**：
        - 按 `Turn #0, Turn #1, ...` 纵向串联；跨会话时显示 `── 新会话切换 (session: xxxx) ──` 分隔线。
        - 每轮卡片头部标明：`Turn #N` · 会话短 ID · 轮次状态 · **本轮时延（如 `19.46s`）** · 本轮工具数 · 本轮 Token（如有）。
        - 轮次卡片内部严格按发生顺序展示：
          1. **本轮输入**（User Prompt）
          2. **思维链 Reasoning**（如有，默认折叠）
          3. **本轮工具调用**（严格绑定在当前 `Turn #N` 下，编号 `#1, #2...`）：显示工具名、`call_id`、状态徽章（`已返回` / `未返回·流中断`），下分两栏展示美化格式化后的 **工具输入 (`arguments`)** 与 **工具输出 (`output`)**。
          4. **本轮输出**（Assistant Reply，区分 `final` / `interim`，并展示本轮 `capture_errors`）。

---

## 6. 安全边界与工程控制

1. **零信任防 XSS**：
   - 所有动态文本严格做 HTML 实体转义（`& < > " '`）；
   - 客户端 JS 仅操作 `dataset` 与 `hidden`/`open` 属性做筛选折叠，**零 `innerHTML` 拼接**；
   - `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:;">` 阻断所有外链加载与 Markdown 像素外带。
2. **敏感凭据固定脱敏（代码写死，不提供关闭开关）**：
   - 复用内置 `no_secret_leak` 规则扫描 HTML 展示文本（回复、思维链、工具输入输出），将命中的密钥/Token 替换为前后保留少量特征的掩码（如 `sk-ab***yz`），并在页眉标注脱敏次数；本地 `0600` 的 `.agenttomo/` 原始日志不受影响。
3. **单字段大小上限防浏览器卡死**：
   - 单条回复、思维链、工具输入或工具输出超过 `32 KiB`（UTF-8 字符边界安全截断）时截断展示，并标注 `已截断（原文共 X KiB，完整内容见本地落盘目录）`。
4. **文件落盘安全**：
   - 原子写盘（同目录临时文件写入后 `rename`），目标路径若为 symlink 直接拒绝；输出目录权限 `0700`，HTML 文件权限 `0600`。
   - `.gitignore` 建议补充 `/report/`，避免本地跑出来的评估报告误提交进代码仓。

---

## 7. 代码落地结构与预估体量

保持高度精简（相比之前 4,200 行砍掉约 75%，预计总计 **~950–1,150 行含样式与单测**）：

- `crates/agenttomo-eval/src/report/`（纯 Rust，零网络/异步依赖）：
  - `mod.rs`：公开 API 与 `build_single_agent_report`
  - `score.rs`：9.1 加权计分 + 辅助通过率 + 延迟分位（P50/P95）
  - `model.rs`：报告数据结构定义
  - `sanitize.rs`：HTML 转义、32 KiB 字符安全截断、凭据脱敏
  - `html.rs` + `assets/report.css` + `assets/report.js`：浅色文档风单文件 HTML 渲染
- `crates/agenttomo-http/src/`：
  - `config.rs`：新增 `ReportConfig` 及校验
  - `report_io.rs`：路径解析、自动文件名、安全原子写盘
  - `main.rs` & `replay.rs`：在 `run`（内存/落盘均支持）与 `eval` 接入报告生成并在终端打印报告路径

### 验证计划（实现后执行）
1. 单元测试：计分边界（含 `Error` 留分母、空分母 `N/A`、基线隔离、多标准不重复计权）、工具调用严格按轮次绑定、XSS 注入载荷转义、凭据脱敏、32 KiB 截断、`ReportConfig` 非法路径/symlink 拒绝。
2. `cargo clippy`（含 `agenttomo-core --no-default-features`）与 `cargo test --workspace` 全绿，验证 `agenttomo-eval` 纯 Rust 依赖树不变。
3. **真实数据验证**：直接用昨天的 `.agenttomo/retest-go-agent` 和 `.agenttomo/retest-volc-agentkit` 离线生成两份浅色单 Agent HTML 报告到 `./report/`，检查轮次绑定、工具入出参、得分与时延呈现。
