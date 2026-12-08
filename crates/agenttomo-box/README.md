# agenttomo-box

`agenttomo-box` 是与具体 Agent 实现无关的 Linux 沙箱运行与行为采集二进制，公开子命令为 `run`。整体架构、Playground Web 工作台、Agent 适配与配置见仓库根目录 [README.md](../../README.md)。

`run` 通过 `/bin/sh -c` 启动目标命令，记录标准流、进程生命周期（`fork`/`vfork`/`clone`/`exec`/`exit`）、文件打开路径与前缀快照、原生 `mmap` 调用，并将支持的 TCP 连接和单播 UDP 报文经独立 user/net namespace 的 TPROXY 透明转发到同进程代理。前台随根命令退出，后台采集器继续追踪存活后代直至全部退出并排空代理事件。

当前 syscall 后端支持 Linux 5.3+ 原生 x86_64，运行需要 `ip`、`iptables`、`ip6tables`、user/net namespace、namespace 内 `NET_ADMIN`/`NET_RAW` 以及对子进程的 `ptrace`/seccomp/`/proc` 访问；无需宿主 root、eBPF、TUN 或 FUSE。目标启动前清空 capabilities 并启用 `no_new_privs`。

## 基本用法

```bash
# 运行命令并记录进程/文件/网络事件（默认输出到 .agenttomo/runs/<timestamp>-<pid>/）
cargo run --quiet -p agenttomo-box -- run -c 'printf "hello\n"'

# 开启 HTTP/HTTPS 内容采集与模型语义解析
target/debug/agenttomo-box run --capture-http \
  --http-body-max-bytes 65536 --http-body-total-bytes 67108864 \
  -c 'curl https://example.com'

# 默认直连；需要走代理时通过 --proxy 显式指定出站 HTTP CONNECT 代理
target/debug/agenttomo-box run --proxy http://127.0.0.1:8118 -c 'curl https://example.com'
target/debug/agenttomo-box run --no-proxy -c 'curl https://example.com'
```

- `--output-dir` 指定的目录必须不存在，避免覆盖已有记录。
- `--file-preview-max-bytes` / `--file-preview-total-bytes` 控制文件预览上限（默认单文件 64 KiB、总计 64 MiB，设为 0 关闭）。
- `--stream-message-max-bytes` / `--stream-window-bytes` / `--stream-window-messages` 控制 SSE/WebSocket 滑窗保留上限。
- `--overlay-root` 可选对根目录可整目录挂载的一级目录与 `/etc/ssl` 启用 OverlayFS 写入隔离。

## 产物文件

| 文件 | 说明 |
| --- | --- |
| `command.txt` | `-c` 原始命令 |
| `stdin.log` / `stdout.log` / `stderr.log` | 原始标准流字节 |
| `exit-code.txt` | 根命令退出码 |
| `events.jsonl` | `schema_version = 2` 规范事件流（`process.*`、`file.open`、`memory.mmap`、`network.*`、`agent.*`） |
| `http-bodies.bin` | HTTP 请求/响应正文前缀快照 |
| `file-previews.bin` | 文件打开前缀快照 |
| `agent-payloads.bin` | 模型语义大载荷存储 |
| `collection-status.json` | 采集状态（`running` / `complete` / `failed`） |

## 内部模块

- `cli.rs`：命令行参数定义。
- `execution/`：前台、采集器主循环、启动握手、OverlayFS 与控制 IPC。
- `tracing/` & `syscall/`：seccomp 过滤、ptrace 状态机与目标内存读取。
- `collectors/{file,memory,network}`：各类 syscall 与事件解释器。
- `network/`：user/net namespace、TPROXY socket 与私有五元组关联表。
- `proxy/`：基于 `agenttomo-core::proxy` 的 HTTP/HTTPS/SSE/WebSocket 与 TCP/UDP 转发检查。
- `agent/`：模型协议关联（`wire.rs`）、进程绑定（`bindings.rs`）、大载荷存储（`store.rs`）与纯 OS 级通用沙箱原语（`workspace/`）。
- `recording/` & `records/`：日志落盘与容器侧 `__records` 只读回放服务。
- `terminal.rs`：PTY 封装。

## 设计参考

- [内容检查与 TLS 解密](../../docs/content-inspection-design.md)
- [文件与 TCP 透明代理采集](../../docs/file-network-collection.md)
- [mmap 采集](../../docs/mmap-collection.md)
- [UDP 透明代理采集](../../docs/udp-collection.md)
