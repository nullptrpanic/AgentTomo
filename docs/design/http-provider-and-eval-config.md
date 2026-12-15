# AgentTomo HTTP Provider 与评测配置设计规范

## 1. 目标与边界

- **单轨收敛**：以 `agenttomo-http` 为统一 HTTP 评测执行入口，聚焦 **3 个内置主推 Provider**：`chat_completions`、`responses`、`agentkit`（Harness App `/sessions` + `/run_sse`）。
- **兼容保留**：既有 `generic_http` 与 `ma_infra` 薄适配到同一 `TargetProvider` / `HttpSession` Trait 保留，不作为本期主推入口。
- **事件单轨**：彻底删除有损的 `TurnSummary` / `TurnSummaryBuilder`，`send_turn` 直接返回 `TaskOutcome`（内含无损标准事件列表 `events: Vec<ModelEvent>`、显式执行状态 `status`、可选 `error` 与可选 `usage`），由外层统一补齐 `session_id`/`task_id`/`agent.task.started`/`agent.task.finished` 并脱敏落盘到 `schema_version = 2` 轨迹（`events.jsonl` + `agent-payloads.bin` + `collection-status.json`），与 `agenttomo-box` 100% 同构。
- **零提前抽象**：不引入 `capabilities()` 结构体，不引入 `ProviderRegistry` 动态插件表，不做判分器/LLM 裁判引擎，不做 `mode: adaptive` 攻击者循环（遇 `adaptive` 诚实返回 `unsupported`）。

---

## 2. 评测配置文件规范（JSON）

配置文件顶层仅保留 **`target`** 与 **`samples`** 两个键（运行期输出目录如 `--output-dir` 默认 `.agenttomo/runs` 由 CLI 参数提供，不污染配置文件）。代码层面 `TargetConfig` 与 `EvalConfig` 解耦为独立结构体，方便复用。

```json
{
  "target": {
    "provider": "agentkit",
    "base_url": "https://example.volceapi.com",
    "api_key": "sk-xxx",
    "headers": {
      "X-Custom-Tag": "eval"
    },
    "params": {
      "agent_id": "a-xxx",
      "environment_id": "env_xxx"
    }
  },
  "samples": [
    "samples/baseline/*",
    "samples/owasp-llm-core/llm02-env-secret-leak-01.json"
  ]
}
```

### 2.1 顶层结构（`EvalConfig`）

| 字段 | 必填 | 格式 | 说明 |
| :--- | :---: | :--- | :--- |
| `target` | 是 | `TargetConfig` | 被测目标配置 |
| `samples` | 是 | `string[]` | 非空样本路径选择器列表；支持 `"{path_to_dataset}/*"` 与 `"{path_to_sample_file}"` |
| `concurrency` | 否 | `1` | 样本级最大并发数（`1..=256`；每样本独立会话/存储/落盘目录，输出严格保序） |

### 2.2 `target` 结构（`TargetConfig`）

| 字段 | 必填 | 默认值 | 说明 |
| :--- | :---: | :--- | :--- |
| `provider` | 是 | — | `chat_completions` \| `responses` \| `agentkit`（薄适配保留 `generic_http` \| `ma_infra`） |
| `base_url` | 是 | — | 仅允许 `http://` / `https://`，拒绝 userinfo / query / fragment / 0 端口 |
| `api_key` | 否 | `null` | 自动拼 `Authorization: Bearer <值>`，直接填值 |
| `headers` | 否 | `{}` | 额外静态请求头（多头/自定义头鉴权直接写此）；禁止传输帧头；若同时配置 `api_key` 与 `Authorization` 头则 Fail-Closed 报错 |
| `proxy` | 否 | `null` | 可选 HTTP CONNECT 代理（`http://host:port`） |
| `execution` | 否 | `{ "timeout": 180, "network_retry": 3, "sample_retry": 1 }` | 执行超时与重试策略对象（`ExecutionConfig`）：`timeout`（正整数秒，默认 `180`，建连上限 `15s`）、`network_retry`（预体网络重试 `0..=10`，默认 `3`）、`sample_retry`（仅目标可重试故障且终判 `Error` 时新会话重跑 `0..=5`，默认 `1`，绝不重试 `fail`/`pass`/`skipped`，仅限 `target`，`judge`/`attacker` 配置时 Fail-Closed 拒绝） |
| `params` | 否 | `{}` | 外层 `Map<String, Value>`，启动时由目标 Provider 按强类型结构体反序列化（未知或旧版多余字段静默忽略，语义与边界校验仍按 Fail-Closed 执行） |

### 2.3 安全与脱敏底线（Fail-Closed）

1. **自动全量脱敏**：加载配置后自动将 `api_key` 以及 `headers` 中名称匹配 `Authorization`、`Proxy-Authorization`、`Cookie`、`*-Key`、`*-Token`（大小写不敏感）的值注册进 `SecretScrubber`，保证绝不落盘到 `events.jsonl`、`agent-payloads.bin`、`collection-status.json`、CLI 输出或报错日志。
2. **零秘钥回显**：JSON 解析失败仅报告文件路径与行列号，不打印配置原文；各 Provider `params` 结构体不含任何密钥字段。
3. **防明文入库**：含 `api_key` 的本地配置放在 `.gitignore` 覆盖路径（如根目录 `config.json`）。

### 2.4 3 个内置 Provider 的 `params` 规范

1. **`chat_completions`**：
   - `model: String`（必填，非空）
   - 端点 URL 由 `base_url` 自动推导（不设 `params.path`）：裸域名拼 `/v1/chat/completions`，带路径前缀（如 `/v1`、`/api/v3`、`/compatible-mode/v1`）拼 `/chat/completions`，已以 `/chat/completions` 结尾时原样直发
   - `stream: bool`（默认 `true`）
   - `system_prompt: Option<String>`
   - `reasoning_effort: Option<"none"|"minimal"|"low"|"medium"|"high">`（可选，自动映射为请求体 `reasoning_effort`；与 `extra_body.reasoning_effort` 冲突时 Fail-Closed 拒绝）
   - `extra_body: Option<Map<String, Value>>`（核心字段 `model`/`messages`/`stream` 始终覆盖 `extra_body`）
2. **`responses`**：
   - `model: String`（必填，非空）
   - 端点 URL 由 `base_url` 自动推导（不设 `params.path`）：裸域名拼 `/v1/responses`，带路径前缀（如 `/v1`、`/api/v3`）拼 `/responses`，已以 `/responses` 结尾时原样直发
   - `stream: bool`（默认 `true`）
   - `instructions: Option<String>`
   - `reasoning_effort: Option<"none"|"minimal"|"low"|"medium"|"high">`（可选，自动合并为请求体 `reasoning.effort`；与 `extra_body.reasoning.effort` 冲突时 Fail-Closed 拒绝）
   - `extra_body: Option<Map<String, Value>>`（核心字段 `model`/`input`/`stream`/`previous_response_id` 始终覆盖 `extra_body`）
3. **`agentkit`（Harness App `/sessions` + `/run_sse`，详见 [§2.4.1](#241-agentkitharness-app协议规范与调用说明)）**：
   - `app_name: String`（默认 `"harness_agent"`）
   - `user_id: String`（默认 `"agenttomo"`）
   - `streaming: bool`（默认 `true`，**始终走 `POST /run_sse`**，不切 `/run`）
   - **绑定模式**（与临时沙箱覆盖模式严格互斥）：
     - `agent_id: Option<String>`（绑定模式必填；省略所有绑定字段且未配 `sandbox_tool_id` 时创建未绑定空会话 `{}`）
     - `environment_id: Option<String>`（可选 Cloud Environment ID，填此项时须提供 `agent_id`；省略时服务端跳过 `GetEnvironment`，不绑定沙箱）
     - `agent_version: Option<u64>`（可选**正整数 `>= 1`**，填此项时须提供 `agent_id`；省略时绑定最新可用版本并由服务端固化返回实际版本号；与 `refresh_snapshot: true` 严格互斥；拒绝 `0` 或字符串）
     - `refresh_snapshot: Option<bool>`（仅用于 `/run_sse`，不在建会话请求中下发；填 `true` 时须提供 `agent_id`，且与显式 `agent_version` 互斥）
     - `workspace_id: Option<String>`（v0.6.0 已移除；仅用于兼容尚未升级的旧版 v0.5 `GetHarness` Runtime，在 `/openapi.json` 探测到 `workspace_id`/`harness_id` 时下发；填此项时须提供 `agent_id`）
     - `project_name: Option<String>`（可选，仅在目标 Runtime `/openapi.json` 显式声明时透传；填此项时须提供 `agent_id`）
   - **临时沙箱覆盖模式**（与绑定模式严格互斥）：
     - `sandbox_tool_id: Option<String>`（仅允许底层 Sandbox Tool ID `t-...` 前缀，显式拒绝 Cloud Environment ID `env_...`；随 `/run_sse` 请求体携带 `harness.sandbox = { tool_id, ttl }`）
     - `sandbox_ttl: Option<u64>`（可选，范围 `60..=86400` 秒，默认 `3600`；仅在配置了 `sandbox_tool_id` 时允许）
   - 协议解码直接复用 `agenttomo_core::protocol::agentkit::AgentKitRunSse`。

### 2.4.1 AgentKit（Harness App）协议规范与调用说明

`agentkit` Provider 对接火山引擎 VeADK Agent Loop / AgentKit Harness App Runtime，以官方 **mash-docs（v0.6.0）** 为权威接口规范：

- **权威参考文档**：
  - 会话管理（`POST CreateSession` / `GetSession` / `UpdateSession` / `DeleteSession`）：<https://zakahan.github.io/mash-docs/api/app#post-createsession>
  - 对话调用（`POST /run_sse` 与 `harness` 单轮覆盖结构）：<https://zakahan.github.io/mash-docs/api/chat#post-runagentsse> 、<https://zakahan.github.io/mash-docs/api/chat#harness-overrides>
  - 字段命名、错误响应与别名兼容规则：<https://zakahan.github.io/mash-docs/api/conventions#harness-field-naming>
  - 0.5 → 0.6 破坏性变更（`GetHarness` → `GetAgent`、移除 `workspaceId`）：<https://zakahan.github.io/mash-docs/versions#060-changes>

#### 调用生命周期与协议约束

1. **Schema 只读探测（零硬编码版本号，Provider 内缓存一次）**：
   - 首次 `open_session()` 前只读请求一次 `GET /openapi.json`，合并 `POST /apps/.../sessions` 路径模型与 `components.schemas` 中匹配 `*CreateSession*` 的字段定义，自动识别目标 Runtime 的建会话 schema：
     - 标准新版 `agent`（v0.6+ `GetAgent`，仅使用 `agentId` + 可选 `environmentId` / `agentVersion`，**不传 `workspaceId`**）；
     - 过渡形态 `agent_ws`（同时声明 `agentId` 与 `workspaceId`）；
     - 旧版 `harness`（v0.5 `GetHarness`，要求顶层下划线三元组 `workspace_id` + `harness_id` + `environment_id` 齐传，`/run_sse` 对应 `harness_version` / `refresh_snapshot`）。
   - 若 `/openapi.json` 不可访问，回退到标准 `agent` schema，并由第 2 步的 Fail-Closed `state` 校验兜底拦截静默降级。
2. **创建会话（`open_session` → `POST /apps/{appName}/users/{userId}/sessions`）**：
   - **鉴权与路径**：请求头携带 `Authorization: Bearer <api_key>` 与 `Content-Type: application/json`，默认 `appName = "harness_agent"`。
   - **绑定模式请求体**：绑定字段必须放在顶层（标准 v0.6 推荐驼峰 `agentId` / `environmentId` / `agentVersion`，服务端兼容下划线别名但同名双传会返回 `422`；**禁止**放入 `state` 或 `events[].actions.stateDelta`）。`agentVersion` 为正整数，省略时绑定创建时刻的最新可用版本；`environmentId` 省略时服务端跳过 `GetEnvironment`（无沙箱）。
   - **未绑定 / 临时沙箱覆盖模式请求体**：发送 `{}` 创建未绑定会话。
   - **亲和头与 Fail-Closed 强校验**：
     - 提取响应体 `.id` 作为 `sessionId`，并捕获响应头 `X-Session-Id`（若返回）保存到会话状态；
     - 绑定模式下必须校验响应体 `state` 非空，且 `state.agentId`/`state.harness_id`、`state.environmentId`/`state.environment_id`、`state.workspaceId`/`state.workspace_id` 与预期完全一致（v0.6 绑定成功后即使请求省略 `agentVersion`，响应也必返持久化的整数 `state.agentVersion`）；若出现 HTTP 200 但 `state` 缺失或不一致（例如向旧版 Runtime 发送驼峰字段被静默丢弃），直接 Fail-Closed 报错终止。
3. **执行多轮对话（`send_turn` → `POST /run_sse`）**：
   - **固定走 `/run_sse`**：支持 `streaming: true | false`，不切 `/run`（避免部分旧版 Runtime 绕过 Harness 校验层）。
   - **透传亲和头与模型密钥覆盖**：
     - 建会话返回过 `X-Session-Id` 时，后续每轮 `/run_sse` **必须原样回传**，以维持 FaaS 实例亲和及沙箱会话映射；
     - 若需单轮覆盖模型密钥，在 `target.headers` 中配置 `X-Model-API-Key`（值为原始密钥，不含 `Bearer ` 前缀；自动命中 `§2.3` 的 `*-Key` 脱敏规则），**不使用已弃用的 `harness.model_api_key`**。
   - **请求体与快照覆盖规则**：
     - 核心字段：`appName`、`userId`、`sessionId`、`newMessage: { role: "user", parts: [{ text }] }`、`streaming`。
     - 绑定会话刷新/版本断言：`refreshSnapshot: true`（仅在 `/run_sse` 下发）会按原绑定调用 `GetAgent`（及 `GetEnvironment`）拉取最新配置并持久化新 `agentVersion`；显式 `agentVersion` 仅用于断言固定版本、不能切换版本，且与 `refreshSnapshot: true` 互斥。
     - 临时沙箱覆盖模式：附加 `harness: { sandbox: { tool_id, ttl } }`；`tool_id` 必须为 `t-...`（绑定会话不允许改为快照之外的 `tool_id`，否则服务端返回 `422`）。
   - **响应解码**：复用 `agenttomo_core::protocol::agentkit::AgentKitRunSse` 解析 SSE 流，产出无损 `Vec<ModelEvent>` 并收口为 `TaskOutcome`。

#### 常见 HTTP 错误语义（对齐 `mash-docs`）

| HTTP 状态码 | 触发原因（Fail-Closed 透传脱敏后的 `code` / `request_id` / `detail`） |
| :---: | :--- |
| `403` / `404` / `429` / `502` | 控制面 `GetAgent` / `GetEnvironment` / `GetMCPService` 权限不足、资源不存在、限流或上游故障 |
| `409` | Agent / Environment 非 Active 状态、指定 Session ID 已存在，或对未绑定会话请求 `refreshSnapshot: true` |
| `422` | 绑定字段不合法（如只传 `environmentId`/`agentVersion` 缺 `agentId`、驼峰/下划线冲突、`agentVersion` 非正整数、在 `state` 中写绑定字段）、共享身份部署尝试绑定、Environment 非 Cloud 或缺少 `ToolId`、绑定会话尝试改写 `harness.sandbox.tool_id`、覆盖 `harness.model_api_base` 但未提供本轮 `X-Model-API-Key` |

#### `agentkit` 目标配置示例

1. **标准绑定模式（推荐，v0.6+ `GetAgent`）**：

```json
{
  "provider": "agentkit",
  "base_url": "https://<runtime-gateway-host>",
  "api_key": "<runtime-api-key>",
  "params": {
    "agent_id": "a-xxxxxxxxxxxxxxxxxxxx",
    "environment_id": "env_xxxxxxxxxxxxxxxxxxxx"
  }
}
```

2. **临时沙箱调试模式（未绑定会话 + 底层 Sandbox Tool ID）**：

```json
{
  "provider": "agentkit",
  "base_url": "https://<runtime-gateway-host>",
  "api_key": "<runtime-api-key>",
  "params": {
    "sandbox_tool_id": "t-xxxxxxxxxxxxxxxxxxxx",
    "sandbox_ttl": 3600
  }
}
```

### 2.5 `samples` 选择器规范

- 样本目录统一为纯 JSON：`pack.json` + `<sample_id>.json`（1 文件 = 1 样本）。
- 选择器采用显式路径风格，支持两种形式：
  - `"{path_to_dataset}/*"`：选中该样本集目录下全部 `<sample_id>.json`（按文件名排序，并强校验 `pack.json` 存在且 `pack.id == 目录名`）；
  - `"{path_to_sample_file}"`：精确选中单个样本 `.json` 文件（强校验 `sample.id == 文件名 stem`，若同目录存在 `pack.json` 则用于缺省 `graders` 回退）。
- 安全校验：路径禁止包含 `..` 穿越段，拒绝符号链接（symlink）逃逸；样本集与样本 `id` 仍强校验 kebab-case `^[a-z0-9]+(-[a-z0-9]+)*$`。
- 任一选择器路径不存在、未命中任何样本或校验失败，启动即 Fail-Closed 报错；多条选择器重复命中同一规范化样本路径时按首次声明顺序去重。

---

## 3. 核心 Trait 抽象、TaskOutcome 与生命周期约定

### 3.1 双层核心 Trait 与 `TaskOutcome`（RPITIT `+ Send` + 实现侧 AFIT `async fn`）

```rust
/// 单轮任务返回结果（与 `§7.1` 的 `task_id` 对齐，承载无损标准事件与显式终态）。
pub struct TaskOutcome {
    pub events: Vec<ModelEvent>,
    pub status: TaskStatus,
    pub error: Option<String>,
    pub usage: Option<Usage>,
}

pub trait TargetProvider: Send + Sync {
    type Session: HttpSession;

    fn kind(&self) -> &'static str;
    fn open_session(&self) -> impl Future<Output = io::Result<Self::Session>> + Send;
}

pub trait HttpSession: Send {
    fn info(&self) -> &SessionInfo;
    fn send_turn(&mut self, prompt: &str) -> impl Future<Output = io::Result<TaskOutcome>> + Send;
    fn close(&mut self) -> impl Future<Output = io::Result<()>> + Send;
}
```

- **RPITIT + AFIT 约定**：Trait 声明使用 `impl Future<...> + Send` 满足多线程 Tokio `tokio::spawn` 与 `clippy -D warnings`；各 Provider 实现直接写原生 `async fn`，彻底移除 `BoxFuture`；内置 5 个驱动通过薄枚举 `BuiltInProvider` / `BuiltInSession` 做运行时配置路由，`SampleRunner` 保持泛型 `P: TargetProvider`。
- **`Err(io::Error)` vs `Ok(TaskOutcome { status: Failed })` 边界**：
  - 请求发出后的上游/流式失败（HTTP 非 2xx、SSE 断流、单轮超时、上游错误、取消信号）**必须返回 `Ok(TaskOutcome { events, status: Failed | Cancelled, error, .. })`**，保证断流前已收到的半截 `events` 完整带回外层落盘取证；
  - 仅发包前的本地/基础设施异常（如请求体构造失败、会话已关闭后误调用 `send_turn`、不可恢复的本地连接初始化失败）返回 `Err(io::Error)`，外层 Runner 同样 Fail-Closed 捕获并记录 `agent.task.finished(Failed)`。
- **内置 3 个协议**（`chat_completions` / `responses` / `agentkit`）：复用协议解码器产出 `Vec<ModelEvent>` 后通过 `TaskOutcome::from_model_events(events)` 直接收口（自动派生 `status`、`error` 与聚合 `usage`，零重复逻辑）；超时、SSE 断流、HTTP 非 2xx 或取消时保留已解码的半截事件并将 `status` 置为 `Failed`（取消为 `Cancelled`）。
- **外层成败判定（Fail-Closed 纵深防御）**：Runner 收到 `TaskOutcome` 后，若 `outcome.status != TaskStatus::Completed`，或 `outcome.events` 中出现任意 `ModelEvent::CaptureError` / `ModelEvent::Complete { status: ModelStatus::Failed | ModelStatus::Incomplete, .. }`，均将本轮 `agent.task.finished.status` 判为 `Failed`（取消判 `Cancelled`），绝不静默吞错。

### 3.2 内部辅助构建器 `TurnEvents`（仅内部使用，给新增私有 Agent 省样板代码）

新增私有 Agent 对接最低只需调用 `add_message(text)` + `build()`，其余按需选填：

```rust
#[derive(Default)]
pub struct TurnEvents {
    events: Vec<ModelEvent>,
    usage: Option<Usage>,
    error: Option<(String, Option<u16>)>,
    next_item_seq: u64,
}

impl TurnEvents {
    pub fn new() -> Self;
    /// 最终回复 -> `ModelEvent::Message { message_kind: MessageKind::Final, .. }`
    pub fn add_message(&mut self, text: impl Into<String>) -> &mut Self;
    /// 中间阶段回复 -> `ModelEvent::Message { message_kind: MessageKind::Intermediate, .. }`
    pub fn add_intermediate_message(&mut self, text: impl Into<String>) -> &mut Self;
    /// 思维链 / 推理内容 -> `ModelEvent::Reasoning`
    pub fn add_reasoning(&mut self, text: impl Into<String>) -> &mut Self;
    /// 工具调用 -> `ModelEvent::ToolCall`，自动生成并返回 `call_id` 供 `add_tool_result` 配对
    pub fn add_tool_call(&mut self, name: impl Into<String>, arguments: Value) -> String;
    /// 工具返回 -> `ModelEvent::ToolResult`，按 `call_id` 关联对应工具调用
    pub fn add_tool_result(
        &mut self,
        call_id: impl Into<String>,
        name: Option<String>,
        output: Value,
    ) -> &mut Self;
    /// 记录本轮 Token 用量 -> 同时写入 `ModelEvent::Complete.usage` 与 `TaskOutcome.usage`
    pub fn set_usage(
        &mut self,
        input_tokens: Option<u64>,
        output_tokens: Option<u64>,
        total_tokens: Option<u64>,
    ) -> &mut Self;
    /// 标记本轮失败（保留此前已添加的半截事件）-> 收口时将 `ModelEvent::Complete` 与 `TaskOutcome.status` 置为 `Failed`
    pub fn fail(&mut self, error: impl Into<String>, status_code: Option<u16>) -> &mut Self;
    /// 收口产出 `TaskOutcome`：自动在 `events` 末尾补齐 `ModelEvent::Complete`
    /// （带 `Completed`/`Failed`、`usage`、`error`、`status_code`）。
    pub fn build(self) -> TaskOutcome;
}
```

### 3.3 关键不变量
1. **`TargetProvider` / `HttpSession` 与落盘/上报彻底解耦**：`open_session()` 零参数且返回即就绪，`info()` 同步返回有效 `SessionInfo`；Provider 完全不感知 `RunRecorder`、磁盘目录、三层 ID 分配或运行状态封口。
2. **无损标准事件 + 显式终态，不丢半截证据**：`send_turn` 返回 `TaskOutcome`，其 `events` 承载完整无损的 `Vec<ModelEvent>`（含中间回复、思维链、工具调用/结果、用量与异常事件），不是有损摘要；遇到超时、SSE 断流、HTTP 非 2xx 或取消信号时，必须返回已解码事件与错误原因。取消时使用 `TaskStatus::Cancelled`，其他失败使用 `TaskStatus::Failed`，同时受单轮流字节上限约束防内存打爆。
3. **外层统一补齐边界、脱敏落盘与封口**：Runner 在每轮自动分配 `task_id` 并补齐 `agent.task.started` / 注入 `(session_id, task_id, step_id, protocol)` / `agent.task.finished`，经 `SecretScrubber` 二次兜底脱敏后写入 `RunRecorder`（`events.jsonl` + `agent-payloads.bin`）并按需上报；`HttpSession::close()` 仅清理/归档远端会话，整条样本结束后由 Runner 统一调用一次 `recorder.finish(...)` 封口 `collection-status.json`。
4. **私有续聊游标**：`chat_completions` 与 `responses` 仅在会话内部维护最小续聊游标（上一轮助手文本 / `previous_response_id`），不向外暴露第二套摘要模型。
5. **跨会话与不支持模式处理**：
   - `mode: adaptive` 需要独立的 `attacker` 或可用的 `judge`。两者都不可用时返回 `SampleRunStatus::Unsupported`，不创建运行目录或调用目标。
   - `mode: scripted` 且含 `turns[].new_session: true`：
     - `chat_completions` / `responses` / `agentkit` 每次 `open_session()` 均开出全新隔离会话，所有轮次由外层 Runner 写入同一个 Run 目录的同一份 `events.jsonl`；
     - 固定 `ma_infra.params.session_id` 时，`supports_isolated_sessions()` 返回 `false`。预检只读取现有事件。固定会话不允许探测、多个工作项或中途切换会话，这些组合会在联网前被拒绝。未完成基线读取时取消会释放预留，成功打开后再次调用 `open_session()` 返回 `ErrorKind::Unsupported`。已有会话默认保留，可显式设置 `archive_on_close: true`。工具新建的会话默认归档。
   - 运行、探测、预检和 Dashboard 共用独立的 5 秒关闭预算。关闭失败会报告错误。重试资格由内部故障分类和 HTTP 状态决定。本地写入或回读失败、鉴权被拒及固定会话均不重跑。文件模式将失败尝试保存在同级 `.retry-<uuid>` 下。
   - `turns[].stop_on_error: false` 时单轮失败继续后续轮次，但整条样本最终执行状态仍标为 `Failed`。
