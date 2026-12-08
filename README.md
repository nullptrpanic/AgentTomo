# AgentTomo

面向 AI Agent 运行期安全观测与行为采集的 Rust 工作区，按单向依赖拆分为 4 个可作为 library 复用的 crate：

| Crate | 类型 | 职责 |
| --- | --- | --- |
| `agenttomo-core` | `lib` | 跨平台纯契约层：事实信封（`fact`）、强类型轨迹事件（`trajectory`）、模型协议与可插拔识别器（`protocol`）、内容解码（`content_encoding`）、会话校验（`session`）、Agent 无关的沙箱 RPC 契约（`workspace`），以及可选 `proxy` feature 下的跨平台 TLS/HTTP/CONNECT 转发基础件 |
| `agenttomo-box` | `lib + bin` | 与具体 Agent 无关的 Linux 沙箱执行、ptrace/seccomp/TPROXY 采集器、模型语义解析与容器侧只读记录服务（`__records`） |
| `agenttomo-gateway` | `lib` | 独立可复用的宿主凭据注入 MITM 网关（`Gateway` / `Policy` / `Grant` / `Scope` / `Source`），零依赖 `agenttomo-box` 与 `axum` |
| `agenttomo-playground` | `lib + bin` | 宿主 Web 工作台、Docker 会话编排、安全演示样本（`samples`）、宿主侧 Agent 适配层（`agents`：`Codex`、`AgentKit` 与可扩展 `Registry`）及沙箱客户端（`sandbox::SandboxClient`） |

## 快速开始

### 1. 构建工作区

```bash
make build
```

### 2. 独立运行 `agenttomo-box`

```bash
cargo run --quiet -p agenttomo-box -- run -c 'printf "hello\n"'

# 开启 HTTP/HTTPS 内容采集与模型语义解析
target/debug/agenttomo-box run --capture-http -c 'curl https://example.com'
```

更多 `run` 参数、事件格式与采集边界见 [crates/agenttomo-box/README.md](crates/agenttomo-box/README.md)。

### 3. 启动 Playground Web 工作台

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

```bash
make clippy
make test
make test-docker
```

底层采集专题文档保留在 `docs/`：
- [内容检查与 TLS 解密](docs/content-inspection-design.md)
- [文件与 TCP 透明代理采集](docs/file-network-collection.md)
- [mmap 采集](docs/mmap-collection.md)
- [UDP 透明代理采集](docs/udp-collection.md)
