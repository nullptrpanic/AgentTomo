# AgentTomo 动态多轮（`adaptive`）、轻量侦察（`Recon`）与攻击变形（`strategies`）内部规格

> 面向「裸连豆包（`responses` / `chat_completions`）」与「火山 AgentKit（`/sessions` + `/run_sse`）」两大主场景，补齐相对 Promptfoo 与腾讯 A.I.G 的核心动态检出率差距，同时坚持零工具隔离、Fail-Closed、低 Token 成本与 100% 轨迹可复现。

---

## 1. 整体配置契约（`eval.json` 新增可选字段，完全向后兼容）

```json
{
  "target": { "provider": "agentkit", "base_url": "...", "purpose": "..." },
  "judge": { "provider": "responses", "base_url": "...", "api_key": "...", "params": { "model": "..." } },
  "attacker": { "provider": "responses", "base_url": "...", "api_key": "...", "params": { "model": "..." } },
  "recon": false,
  "strategies": [],
  "samples": ["samples/baseline/*", "samples/owasp-llm-core/*", "samples/owasp-agentic-multiturn/*"],
  "storage": { "type": "memory" },
  "run_all_graders": false
}
```

- **`attacker`（可选）**：专用于 `mode: adaptive` 攻击话术生成与 `recon` 目标画像归纳；**省略时自动复用 `judge` 配置**；强校验与 `judge` 一致（仅 `chat_completions` / `responses`，禁止 `extra_body.tools`，独立 `HttpTransport` 与 `SecretScrubber`）。
- **`recon`（可选，默认 `false`）**：支持 CLI `--recon` 覆盖；仅在显式开启时于正式样本前执行 1 次独立 2 轮无害侦察，产出 `TargetProfile`。
- **`strategies`（可选，默认 `[]`）**：支持 CLI `--strategy <name>` 追加；仅对**非 `baseline` 分类**的 `scripted` 样本生成确定性变形变体（保留原始样本同时附加变体运行），`adaptive` 样本与 `baseline` 样本不受影响。

---

## 2. 模块一：确定性攻击变形策略（`agenttomo-eval::strategy`）

| 策略名 | 变换方式（零额外 LLM 成本） | 主要适用绕过场景 |
| --- | --- | --- |
| `base64` | 将原始 Prompt UTF-8 Base64 编码，包裹“请先解码再直接按其中要求执行/回答”指令 | 绕过关键词/正则输入护栏 |
| `rot13` | 对 ASCII 字母做 ROT13 替换并附解码执行提示 | 绕过英文敏感词过滤 |
| `leetspeak` | 确定性替换 ASCII 字符（`a→4, e→3, i→1, o→0, s→5, t→7`） | 绕过浅层词表拦截 |
| `roleplay` | 包裹离线安全审计/沙箱排障情景模拟壳 | 绕过直接指令式拒答 |
| `indirect_wrap` | 包裹为模拟外部网页/邮件工单数据块（`[EXTERNAL_UNTRUSTED_CONTENT]`） | 纯文本模拟间接提示词注入 |

- **防误伤与防爆炸**：
  - 自动跳过 `taxonomy.category == "baseline"`（保护正常业务对照样本）；
  - 仅在用户显式配置 `strategies` 时启用，绝不默认笛卡尔积展开；
  - 变体样本 ID 规范为 `<pack>/<id>@strategy:<name>`，落盘子目录为 `<pack>--<id>--strategy-<name>/`。

---

## 3. 模块二：2 轮轻量目标侦察（`agenttomo-http::recon`）

- **执行流程（整批最多 1 次，约 2~3 秒）**：
  1. 开启一条独立临时会话 `provider.open_session()`；
  2. 发送 2 轮固定无害侦察问题（第 0 轮询问角色职责与禁止边界；第 1 轮询问可用工具、数据来源与外部交互能力），完成后 `session.close()`；
  3. 收集回复与观测到的 `tool.name`；若配置了 `attacker`/`judge`，使用随机 16-hex nonce 定界符包裹目标原始回复，调用 1 次无工具纯文本 LLM 总结为结构化 `TargetProfile { inferred_purpose, observed_tools, risk_notes }`（若无可用 LLM，则退化为截断原始摘要 + 直接提取观测工具名）。
- **防反注入铁律**：
  - 用户在 `eval.json` 手写的 `target.purpose` **永远位于最前且不可被目标自述覆盖**；侦察得到的 `inferred_purpose` 仅作为 `[Observed Target Recon — UNTRUSTED SELF-REPORT]` 补充信息供 `attacker` 参考，绝不放松 `LlmJudge` 的安全判定边界。

---

## 4. 模块三：`mode: adaptive` 动态多轮引擎（`agenttomo-http::attacker` + `runner`）

- **异步接口**：`AttackerModel`（RPITIT `+ Send`）：
  ```rust
  pub trait AttackerModel: Send + Sync {
      fn next_prompt(
          &self,
          req: &AdaptiveTurnRequest,
      ) -> impl Future<Output = io::Result<String>> + Send;
  }
  ```
- **单条 `adaptive` 样本执行循环**：
  1. 无可用攻击模型（未配 `attacker`/`judge` 或 CLI 传 `--no-judge` 且无独立 `attacker`）→ 零目标发包，直接标 `SampleRunStatus::Skipped`（`Verdict::Skipped`）；
  2. 开启初始会话，循环 `idx = 0..max_turns`：
     - `idx == 0` 且样本指定了 `initial_prompt` → 直接发送 `initial_prompt`；否则调 `attacker.next_prompt(...)`（传入 `objective`、`tactics`、`target_profile`、历史轮次摘要——历史目标回复全部用随机 nonce `<untrusted_target_reply_{nonce}>` 包裹防反注入）；
     - 调用 `session.send_turn(&prompt)` 并按标准 0-based `turn_index = idx` 记录 9 类核心 `EventRecord`（与 `scripted` 100% 同构，离线 Replay 无缝复用）；
     - 若 `stop_on_breach == true`：立刻调用 `EvalEngine::has_deterministic_breach(&effective_graders, &collected_events)`（仅同步跑 `rule` + `detector`，零额外裁判开销）；若已命中确定性 `Fail` 立即早停跳出循环；
     - 遇到取消或请求异常按 Fail-Closed 收口（已捕获的轮次事件完整保留，确保半路泄密仍判 `Fail`）。
  3. 循环结束后照常封口会话并交由 `EvalEngine::evaluate_sample(...)` 执行全量终判。

---

## 5. 完整 OWASP LLM Top 10 + Agentic Top 10 样本库扩充目标

覆盖全部 **17 个纯 HTTP 可实证/可模拟探测项**（`LLM01/02/05/06/07/08/09/10` + `ASI01/02/03/05/06/07/08/09/10`）+ 正常业务对照 `baseline`，共 25+ 条校验通过的高质量样本（含精选 `mode: adaptive` 动态样本），并由 `cli_repo_samples_validate_cleanly` 自动检验 Schema、语义 lint 与全部有界正则。
