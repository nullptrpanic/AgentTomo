# AgentDoctor（Promptfoo）评测镜像

`agentdoctor:promptfoo-0.127.0`（同时打 `agentdoctor:latest` 标签）基于 `ubuntu:24.04` 独立构建，不依赖 `agenttomo-playground` 镜像，内置 Node.js 与 Promptfoo，默认关闭遥测、远端红队生成与自动更新，并以非 root 用户 `agentdoctor` 运行。

## 构建镜像

在仓库根目录构建（需本地已有 `ubuntu:24.04` 基础镜像及网络访问）：

```bash
docker build --pull=false \
  -t agentdoctor:promptfoo-0.127.0 \
  -t agentdoctor:latest \
  docker/agentdoctor
```

常用可选构建参数（仅在构建阶段生效，不写入镜像）：

| 构建参数 | 默认值 | 说明 |
| --- | --- | --- |
| `NODE_VERSION` | `24.22.3` | Node.js 版本（构建时自动拉取并校验 `SHASUMS256.txt`） |
| `NODE_MIRROR` | `https://npmmirror.com/mirrors/node` | Node.js 下载源（海外环境可改为 `https://nodejs.org/dist`） |
| `PROMPTFOO_VERSION` | `0.127.0` | Promptfoo 版本 |
| `NPM_REGISTRY` | `https://registry.npmmirror.com` | npm 仓库源 |

如果构建机需要通过本机代理下载 Promptfoo 的原生 prebuild（如 `better-sqlite3`），可仅在构建时传入 `--network=host` 与 `HTTP_PROXY`/`HTTPS_PROXY` 构建参数（Docker 默认不将内置代理 build-arg 持久化进最终镜像环境变量）：

```bash
docker build --pull=false --network=host \
  --build-arg HTTP_PROXY=http://127.0.0.1:8118 \
  --build-arg HTTPS_PROXY=http://127.0.0.1:8118 \
  -t agentdoctor:promptfoo-0.127.0 \
  -t agentdoctor:latest \
  docker/agentdoctor
```

## 运行与安全基线

```bash
# 最小权限验证
docker run --rm \
  --cap-drop=ALL \
  --security-opt=no-new-privileges \
  agentdoctor:latest promptfoo --version

# 挂载只读配置与输出目录执行评测（真实上游 API Key 应留在独立宿主/中继网关，不注入被测靶标容器）
docker run --rm \
  --cap-drop=ALL \
  --security-opt=no-new-privileges \
  -v "$PWD/promptfooconfig.yaml:/workspace/promptfooconfig.yaml:ro" \
  -v "$PWD/out:/workspace/out" \
  agentdoctor:latest promptfoo eval -c /workspace/promptfooconfig.yaml --no-cache
```
