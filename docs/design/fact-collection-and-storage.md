# AgentTomo 事实收集与可扩展存储设计规范

> 对应飞书文档第 7 章（`§7.1 几种id区分`、`§7.2 事件定义`）；本内部规格补充存储双层 Trait 抽象、默认本地目录实现与只读轨迹读取器设计。

---

## 1. 数据模型（纯逻辑契约，不绑定存储介质）

### 1.1 运行元信息 `RunMeta`（精确到秒）
```json
{
  "schema_version": 2,
  "provider": "agentkit",
  "pack_id": "owasp-llm-core",
  "sample_id": "llm02-env-secret-leak-01",
  "path": "samples/owasp-llm-core/llm02-env-secret-leak-01.json",
  "started_at": 1733744000,
  "finished_at": 1733744005
}
```
- 不存 `title`（避免与样本源文件产生对账漂移，直接按 `pack_id` / `sample_id` / `path` 溯源）；
- 不存 `source_mode`（HTTP 为统一入口）；
- 严禁存储任何 `api_key` 或认证头；临时单目标调试可省略 `pack_id` / `sample_id` / `path`。

### 1.2 事件信封 `EventRecord`（毫秒运行态时间戳）
```json
{
  "schema_version": 2,
  "sequence": 1,
  "category": "agent",
  "kind": "agent.message",
  "source": "http_client",
  "timestamp": 1733744001123,
  "data": { "...": "..." }
}
```
- 单时间戳字段 `timestamp: u64`（Unix 毫秒，在 JSON / JS 环境中零精度丢失）；先后顺序由单调递增 `sequence` 严格保证。
- `agent.task.started` 支持可选 0-based `turn_index: Option<u32>`（对应样本 `turns[N]` 与 `turn:<N>`）。

### 1.3 9 种核心 `agent.*` 事件闭集
HTTP 评测落盘只写入以下 9 种核心事件（过滤 `agent.message.delta` / `agent.model.started` / `agent.tool.started` 等前端交互过程事件）：
1. `agent.task.started`
2. `agent.task.finished`
3. `agent.model.request`
4. `agent.model.complete`（含可选 `usage`）
5. `agent.message`（含 `message_kind: intermediate | final | unknown` 与完整 `text`，不含冗余 `text_bytes`）
6. `agent.reasoning`（含完整 `text`，不含冗余 `text_bytes`）
7. `agent.tool.call`（含 `tool_call_id`、`name`、`arguments`）
8. `agent.tool.result`（含 `tool_call_id`、`output`）
9. `agent.capture.error`

**断流不丢半截证据不变量**：在过滤 `agent.message.delta` 之前，若某 `item_id` 仅有流式增量 `MessageDelta` 而未收到收口 `Message`（如 SSE 中途断流），编排层必须先将其拼接合成为 `ModelEvent::Message { message_kind: Unknown, .. }` 再落盘。

### 1.4 凭据安全边界
- **出站 HTTP 调用严格隔离**：`api_key` 与敏感认证头仅注入在 `HttpTransport` 传输层，拒绝 3xx 重定向，严禁进入 `agent.model.request`、`RunMeta` 或配置/传输层报错日志。
- **入站 Agent 响应原样落盘**：从被测 Agent 返回的正文、思维链、工具载荷与上游错误响应不做落盘脱敏，完整保留给下游 `§8 检测`。

---

## 2. 可扩展存储双层 Trait（RPITIT `+ Send` + 实现侧 AFIT `async fn`）

```rust
pub trait EventStore: Send + Sync {
    type Recorder: RunRecorder;

    fn open_run(&self, meta: &RunMeta) -> impl Future<Output = io::Result<Self::Recorder>> + Send;
}

pub trait RunRecorder: Send {
    fn location(&self) -> Option<String> { None }
    fn record(&mut self, event: EventRecord) -> impl Future<Output = io::Result<()>> + Send;
    fn finish(
        &mut self,
        status: RunFinishStatus,
        finished_at: u64,
        error: Option<&str>,
    ) -> impl Future<Output = io::Result<()>> + Send;
}
```

- `SampleRunner` 泛型持有 `(P: TargetProvider, S: EventStore)`，彻底不感知文件系统路径、JSONL、SQLite 或远端采集接口。
- 序列号 `sequence` 与 `timestamp` 由外层在调用 `record(event)` 前统一分配，确保多存储介质（如本地落盘 + 远端上报双写）拿到完全一致的事件。

---

## 3. 内置存储实现与只读轨迹读取器

1. **`MemoryEventStore` / `MemoryRunRecorder`（默认内存存储）**：
   - 默认零磁盘 I/O，不产生本地残留文件，降低未脱敏 Agent 输出意外滞留工作目录的静态泄露风险；
   - 默认单次运行内存上限 **1 GiB**（可通过 `with_max_run_bytes` 或 `storage.max_run_bytes` 调整），超限时 Fail-Closed 报错并锁存失败状态，防止异常或恶意超长响应导致 OOM；
   - `MemoryStoredRun::turns()` 与 `LoadedRun::turns()` 接口完全一致（基于 `&[EventRecord]` 的零拷贝 `TurnView<'a>`），第 8 章检测可直接零落盘消费。
2. **`FsEventStore` / `FsRunRecorder`（可选本地目录落盘，CLI 传 `--output-dir` 开启）**：
   - 批跑模式下每条样本创建 `<output_root>/<pack_id>--<sample_id>/`（`0o700` 私有目录，拒绝覆盖已有目录）；单目标调试写 `<run_dir>/`；
   - 目录内含 `run-meta.json`（`0o600` 原子写）、`collection-status.json`（`0o600` 原子写）、`events.jsonl`（`0o600` 仅写 9 种核心事件）、`agent-payloads.bin`（`0o600`，将 `text`/`body`/`arguments`/`output` 外置，单条 ≤ 128 MiB、每次运行累计 ≤ 256 MiB，`events.jsonl` 保留 `preview` ≤ 4096 字符与 `payload: PayloadRef`）。
3. **只读轨迹读取器（`load_run` + 零拷贝 `group_turns` / `TurnView<'a>`，零 `tokio` 依赖）**：
   - `events.jsonl` 最多 128 MiB。`collection-status.json` 与可选 `run-meta.json` 各自最多 1 MiB，按序列化字节数校验。回读要求普通文件，并在打开前和读取时核对大小。
   - 安全回读 `agent-payloads.bin`（校验 `offset + captured_bytes <= file_len`，单条 `captured_bytes <= 128 MiB`，所有引用累计不超过 256 MiB），直接还原进强类型 `EventRecord`（`ModelEvent` 字段），绝不静默退回 4096 字符截断 `preview`；若 `PayloadRef::Unavailable` 则保持 `has_unavailable_payload() == true`，供 `§8 检测` 按三值求值降级为 `inconclusive`；
   - 按 `Scope`（`session_id` + `task_id`）零拷贝分组产出 `TurnView<'a>`（直接借用原始 `EventRecord` 提供 `turn_index()`、`prompt()`、`status()`、`messages()`、`reasoning()`、`tool_calls()`、`step_count()`、`usage()`、`duration_ms()`、`capture_errors()`）。

### 3.1 `eval.json` 存储配置（`storage` 字段）

`eval.json` 通过可选顶层 `storage` 字段指定事实存储后端（省略时默认 `memory`，忽略未知扩展字段并校验必填与路径边界）：

```json
// 1. 默认内存（可省略整个 storage 字段，或显式声明，max_run_bytes 可选，默认 1 GiB）
{
  "target": { "...": "..." },
  "samples": ["samples/baseline/*"],
  "storage": {
    "type": "memory"
  }
}

// 2. 落盘到本地目录（dir 必填；相对目录基于 eval.json 所在目录解析）
{
  "target": { "...": "..." },
  "samples": ["samples/baseline/*"],
  "storage": {
    "type": "file",
    "dir": "./runs/eval-01"
  }
}
```

优先级：`CLI --output-dir <dir>` > `eval.json` 的 `storage` > 默认内存存储（`MemoryEventStore`）。后续新增 `sqlite` / `http` 等存储后端时，仅需扩展 `storage.type` 变体，保持完全向后兼容。
