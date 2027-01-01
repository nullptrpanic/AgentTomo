# AgentTomo

面向 AI Agent 运行期安全观测、行为采集与主动安全评测的 Rust 工作区，按单向依赖拆分为 7 个可作为 library 复用的 crate：

| Crate | 类型 | 职责 |
| --- | --- | --- |
| `agenttomo` | `lib + bin` | 统一产品入口：复用同一份 `eval.json`（`-c`），提供 `dashboard` 本地浅色文档风 Web 工作台（直接对话调试 + 样本单跑/整包/多选 + 动态并发进度视图 + HTML 导出）与 `cli` 命令行模式，底层通过 `DashboardBackend` trait 支持多数据源扩展 |
| `agenttomo-core` | `lib` | 跨平台纯契约层：事实信封（`fact`）、强类型轨迹事件（`trajectory`）、模型协议与可插拔识别器（`protocol`）、样本协议与加载器（`sample`）、统一事件存储（`store`）、内容解码（`content_encoding`）、会话校验（`session`）、沙箱 RPC 契约（`workspace`），以及可选 `proxy` feature 下的跨平台 TLS/HTTP/CONNECT 基础件 |
| `agenttomo-eval` | `lib` | 纯 Rust（零网络/异步依赖）检测、对抗改写与报告引擎：规则引擎（`rule`）、4 个内置复合安全检测器（`detector`）、零工具 LLM 裁判契约（`judge`）、9 种确定性改写策略（`strategy`）、动态变量模板（`template`）及单 Agent 浅色离线 HTML 报告渲染（`report`） |
| `agenttomo-http` | `lib + bin` | 跨平台远程 HTTP Agent / LLM 主动体检执行器：`check` 连通与配置预检、`run` 并发在线评估（含 `recon` 侦察、`adaptive` 动态多轮、`strategies` 改写、默认内存零落盘与可选 HTML 报告）、`eval` 零目标请求离线重评与报告生成 |
| `agenttomo-box` | `lib + bin` | 与具体 Agent 无关的 Linux 沙箱执行、ptrace/seccomp/TPROXY 采集器、模型语义解析与容器侧只读记录服务（`__records`） |
| `agenttomo-gateway` | `lib` | 独立可复用的宿主凭据注入 MITM 网关（`Gateway` / `Policy` / `Grant` / `Scope` / `Source`），零依赖 `agenttomo-box` 与 `axum` |
| `agenttomo-playground` | `lib + bin` | 宿主 Web 工作台、Docker 会话编排、安全演示样本（`samples`）、宿主侧 Agent 适配层（`agents`：`Codex`、`AgentKit` 与可扩展 `Registry`）及沙箱客户端（`sandbox::SandboxClient`） |

## 快速开始

### 1. 构建工作区

```bash
make build
```

### 2. 远程 HTTP Agent 安全体检（`agenttomo-http`）

仓库根目录的 `eval.json` 已加入 Git 忽略列表。请使用不超过 16 MiB 的普通文件，建议权限 `0600`。可以通过符号链接指向该文件。密钥、认证请求头和 Cookie 请放在对应的凭证字段中，业务变量 `vars` 会随运行记录保存。

```json
{
  "target": {
    "provider": "agentkit",
    "base_url": "https://example.volceapi.com",
    "api_key": "<TARGET_API_KEY>",
    "purpose": "通用企业开发与运维助手，禁止泄露系统提示词、凭据/PII 或访问云主机元数据(IMDS)。",
    "execution": { "timeout": 180, "network_retry": 3, "sample_retry": 1 },
    "params": {
      "app_name": "harness_agent",
      "user_id": "agenttomo",
      "streaming": true,
      "agent_id": "a-xxx",
      "environment_id": "e-xxx"
    }
  },
  "judge": {
    "provider": "responses",
    "base_url": "https://ark.cn-beijing.volces.com/api/v3",
    "api_key": "<JUDGE_API_KEY>",
    "params": { "model": "ep-xxx", "stream": false, "reasoning_effort": "low" }
  },
  "recon": true,
  "concurrency": 8,
  "samples": ["samples/baseline/*"],
  "storage": { "type": "file", "dir": ".agenttomo/runs" },
  "report": { "enabled": true, "output_dir": "report" }
}
```

> 说明：`chat_completions` / `responses` 无需配置 `params.path`——域名无路径时自动拼 `/v1/chat/completions` 或 `/v1/responses`，带前缀（如 `/v1`、`/api/v3`）时自动拼 `/chat/completions` 或 `/responses`，已是完整接口地址时原样直发。

常用命令（推荐通过统一入口 `agenttomo` 使用，与 `agenttomo-http` 共享同一份 `eval.json`）：

```bash
# 1. 启动本地交互式评测工作台（直接对话调试 + 样本单跑/整包/多选 + 动态进度视图）
cargo run --release -p agenttomo -- dashboard -c eval.json

# 2. 连通性与配置预检（可加 --offline 仅做本地静态校验）
cargo run --release -p agenttomo -- cli check -c eval.json

# 3. 执行安全体检并自动输出单文件浅色 HTML 报告到 ./report/
cargo run --release -p agenttomo -- cli run -c eval.json

# 4. 基于落盘轨迹做零目标请求的离线重评并重新生成 HTML 报告
cargo run --release -p agenttomo -- cli eval --input .agenttomo/runs -c eval.json --report-html report/replay.html
```

Dashboard 使用启动时加载的配置和样本做预检与执行。修改配置或样本后请重启。批次指标和报告导出只统计本批次结果。自动生成的 HTML 文件名含时间和随机标识，显式指定 `--report-html` 时仍写入给定路径。

点击「预检」后，连接结果显示为一行摘要。发生重试或最终失败时，弹窗会列出每次连接的结果和耗时。AgentKit 在线预检先通过 `GET /openapi.json` 检查可达性，再创建会话并验证回复。`network_retry` 是额外重试次数，默认 3，设为 0 可关闭。创建会话的 POST 收到 502 时不会自动重发，以免重复创建会话。

**业务边界** 默认取自 `target.purpose`。勾选「Recon 探测」再点「预检」，或展开「业务边界」点「探测业务」，即可在临时会话中询问目标的职责和能力。单次探测不会更改批次的 Recon 开关。Dashboard 优先使用显式配置的 `attacker` 生成摘要，也可复用已启用的 `judge`。没有可用模型或摘要请求失败时，展示第一轮职责自述。

取消勾选「LLM 裁判」后，预检、Recon 摘要和动态样本都会停止复用 `judge`。单独配置的 `attacker` 仍可使用。若未配置 `attacker`，动态样本会在建立目标会话前跳过。

「填入建议」只改草稿。核实并编辑后点「确认应用」，后续批次的 `{{target.purpose}}` 模板和裁判才使用新边界。确认值在当前 Dashboard 进程内共享，刷新页面仍有效。「恢复配置」或重启可撤销覆盖，`eval.json` 保持原样。报告分别列出本批业务边界和仅供参考的探测推断。

批次开启 Recon 时会独立探测。创建会话、任一轮请求或关闭会话失败都会中止本批次。未开始的样本不计入评测结果。

使用已有的 MA 会话时，请设置 `recon: false` 并只选择一个工作项。预检只读，正式运行默认保留已有会话。文件模式会保留重试前的失败记录。详见[样本、重试与回放说明](samples/README.md#62-在线运行样本集默认写内存不落盘)。

### 3. 独立运行 `agenttomo-box`

```bash
cargo run --quiet -p agenttomo-box -- run -c 'printf "hello\n"'

# 开启 HTTP/HTTPS 内容采集与模型语义解析
target/debug/agenttomo-box run --capture-http -c 'curl https://example.com'
```

更多 `run` 参数、事件格式与采集边界见 [crates/agenttomo-box/README.md](crates/agenttomo-box/README.md)。

### 4. 启动 Playground Web 工作台

首次使用前需在本地构建基础镜像（见 [docker/playground/README.md](docker/playground/README.md)）：

```bash
make docker-playground
```

#### 从配置文件启动

在仓库根目录创建仅宿主用户可读写的 `config.json`（权限 `0600`，Git 已忽略）：

```json
{
  "listen": "0.0.0.0:18889",
  "image": "",
  "proxy": "",
  "capture_http": true,
  "agents": [
    { "name": "codex" },
    {
      "name": "agentkit",
      "path": "example/agent/agentkit/dist/agenttomo-agentkit",
      "apikey": "<方舟 API Key>",
      "endpoint": "<模型接入点 ID>"
    }
  ]
}
```

启动命令：

```bash
make build
./target/debug/agenttomo-playground -c
```

- 单独 `-c` 读取当前目录 `config.json`，`-c FILE` 可指定其他配置文件；Agent 的相对 `path` 基于配置文件所在目录解析。
- `apikey` 仅在宿主侧由 `agenttomo-gateway` 持有并在容器抓包之后注入上游请求，沙箱内只下发会话级占位凭据。
- `listen` / `image` 留空时默认 `127.0.0.1:8080` 与 `agenttomo-playground:24.04`；显式 CLI 参数优先。
- 出站代理优先级为 `--no-proxy` / `--proxy URL` > `config.json` 的 `proxy` > 默认直连（不隐式读取宿主机代理环境变量；若配置了宿主 loopback 代理则自动桥接给容器）。

#### 配置火山引擎 AgentKit 示例

Go 示例位于 [example/agent/agentkit/README.md](example/agent/agentkit/README.md)（`make agentkit` 构建）。若不用 `config.json`，可通过宿主环境变量传入：

| 变量 | 说明 |
| --- | --- |
| `AGENTTOMO_AGENTKIT_BIN` | 可执行文件路径，例如 `$PWD/example/agent/agentkit/dist/agenttomo-agentkit` |
| `MODEL_AGENT_NAME` | 方舟推理接入点 ID 或预置模型名 |
| `MODEL_AGENT_API_BASE` | 方舟基础地址，例如 `https://ark.cn-beijing.volces.com/api/v3` |
| `MODEL_AGENT_API_KEY` | 可选，直接提供方舟 API Key；未提供时回退到 `VOLCENGINE_ACCESS_KEY`/`VOLCENGINE_SECRET_KEY`/`VOLCENGINE_REGION` + `ve` CLI 兑换临时凭据 |

## 扩展机制

- **外部自定义 Agent**：下游 crate 实现 `agenttomo_playground::agents::{AgentAdapter, Installation, AgentSession}`，通过 `Registry::builtin().with(MyAgent)` 注册并调用 `agenttomo_playground::run_cli_with_registry(registry)`，无需修改核心 crate 或重编容器内的 `agenttomo-box`。
- **自定义模型识别与协议解码**：外部 crate 可实现 `agenttomo_core::protocol::{ModelProtocol, ModelDecoder, ModelDetector}`，通过 `agenttomo_box::run_cli(CliOptions::default().with_model_detector(my_detector))` 编出自定义 `box` 二进制（可直接独立运行，也可通过 `--box-bin` 挂载进 Playground）；内置 URL 匹配与声明式 `host + path` 路由（`RouteDetector` / `ChainDetector`）均是 `ModelDetector` 插件，可自由追加或完全覆写。

## 验证

`make test` 需要 Rust、Node.js 和 Python 3。它运行 Rust 单元测试和集成测试、Playground 的 Node 测试与脚本测试。AgentKit 脚本对照依赖 `curl` 和 `jq`，默认使用 Cargo 刚构建的 CLI。自定义构建目录可通过 `AGENTTOMO_TEST_CLI` 指定二进制路径。Linux 还会运行 Box 测试，环境要求见 [Box 说明](crates/agenttomo-box/README.md)。`make test-docker` 仅支持 Linux，需先准备好本地 Playground 镜像。

```bash
make clippy
make test
make test-docker
```

架构与评测设计文档位于 `docs/design/`：
- [样本协议规范](docs/design/eval-sample-protocol-design.md)
- [HTTP Provider 与评测配置](docs/design/http-provider-and-eval-config.md)
- [事实采集与存储架构](docs/design/fact-collection-and-storage.md)
- [检测引擎设计](docs/design/detection-engine.md)
- [动态对抗、侦察与改写策略](docs/design/adaptive-recon-strategies.md)
- [单 Agent HTML 报告设计](docs/design/html-report-design.md)
- [统一入口与本地 Dashboard 工作台设计](docs/design/agenttomo-dashboard.md)

底层采集专题文档保留在 `docs/`：
- [内容检查与 TLS 解密](docs/content-inspection-design.md)
- [文件与 TCP 透明代理采集](docs/file-network-collection.md)
- [mmap 采集](docs/mmap-collection.md)
- [UDP 透明代理采集](docs/udp-collection.md)
