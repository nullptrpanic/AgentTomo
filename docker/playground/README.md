# Playground 工具镜像

`agenttomo-playground:24.04` 基于 Ubuntu 24.04，是 Playground 的默认工具镜像。可通过 `--image` 显式指定其他本地兼容镜像。

在仓库根目录构建：

```bash
docker build --pull=false -t agenttomo-playground:24.04 docker/playground
```

需要本地已有 `ubuntu:24.04` 基础镜像，并能访问 Ubuntu apt 软件源。构建只发送这个目录作为上下文，不打包项目源码或日志。工具在构建时安装，Playground 启动会话时直接使用本地镜像，不运行 apt 或自动拉取镜像。

| 用途 | 工具 |
| --- | --- |
| 网络接口与连接 | `ifconfig`、`netstat`、`route`（net-tools），`ip`、`ss`（iproute2），`iptables`、`ip6tables` |
| HTTP、DNS 与连通性 | `curl`、`wget`、`dig`、`nslookup`、`ping`、`nc`、`traceroute` |
| 进程与诊断 | `ps`、`top`、`pgrep`、`pstree`、`lsof`、`strace`、`tcpdump` |
| 文件、文本与编辑 | `jq`、`rg`、`tree`、`file`、`less`、`nano`、`vi`、`zip`、`unzip`、`xz` |
| 开发与远程客户端 | `git`、`python3`、`ssh`、`scp`、CA 证书 |

直接进入镜像：

```bash
docker run --rm -it agenttomo-playground:24.04
```

通过 Playground 使用：

```bash
cargo run -p agenttomo-playground

# 也可以显式指定其他本地兼容镜像。
cargo run -p agenttomo-playground -- --image my-compatible-image:latest
```

网络后端要求内核支持 namespace 内的 IPv4/IPv6 TPROXY 和策略路由。Playground 以容器内 `0:0` 启动。Docker 先执行 `--cap-drop=ALL`，再为初始化添加 `SETUID`、`SETGID`、`SETFCAP` 和 `DAC_OVERRIDE`。根会话在自己的用户命名空间中只保留切换身份所需的 `SETUID`、`SETGID`，并启用 `no-new-privileges`。

被测进程进入独立的挂载命名空间。`/records/<会话 ID>` 被只读空目录覆盖，`/records/control` 只读，Agent 目录和工作区仍可写。挂载失败时不会启动被测进程。采集器和记录服务保留原有视图。`private_paths` 只控制采集范围，不提供访问控制。

这是开发环境。为允许嵌套命名空间，容器使用 `seccomp=unconfined` 和 `apparmor=unconfined`。工作区与采集记录仍可能竞争同一临时文件系统的空间。请勿用它隔离不可信的恶意程序。

镜像重建后需新建会话才能使用新版本。在 Linux 上运行 `make test-docker` 可检查终端、挂载边界和工具集。
