# prebuilt/ — 构建上下文预置件（离线 / 内网构建用）

本目录是 **Dockerfile 的"离线优先"输入**，让平台镜像在**不访问 registry、不访问 GitHub Releases、不访问 PyPI**
的环境下也能构建出带完整引擎工具的镜像。

- 目录里只有本 README 与 `.gitkeep` 时：构建行为与改动前完全一致（联网获取）。
- 目录里放了预置件时：优先用预置件，跳过对应的联网步骤。

> 预置件通过 BuildKit `--mount=type=bind` 在构建期挂载，**不写进镜像层**。
> 不要改回 `COPY`：预置件会永久留在镜像里（实测 `prebuilt/` 层 316MB、osv-scanner 层 57.5MB），
> 后面在 `RUN` 里 `rm` 也删不掉层。

## 命名约定（固定，不要改名）

| 文件 | 用途 | 谁来产生 |
|---|---|---|
| `trivy_linux_<arch>` | trivy 二进制（官方镜像内 `/usr/local/bin/trivy` 的拷贝） | `python scripts/verify-engine-versions.py --stage-prebuilt` |
| `osv-scanner_linux_<arch>` | osv-scanner 二进制（按架构的预置位置） | 同上（从官方 release 下载并校验 sha256） |
| `wheels/*.whl` | `semgrep` / `zizmor` / `depreach` / `guarddog` 及传递依赖的离线 wheel | 同上（`pip download`，在目标镜像内解析） |
| `jelly/` | 编译好的 jelly（`lib/` + prod `node_modules/` + `package.json`），自包含 | 同上（在 `node:22-slim` 容器内 `npm ci && build && prune --omit=dev`） |

`<arch>` 取 Docker 的 `TARGETARCH`：`amd64` 或 `arm64`。

> wheel 必须在**与构建镜像一致的解释器**里解析：`python:3.13-slim` 容器内跑 `pip download`，
> 落地前还会断言“就是 Dockerfile 固定的那几个版本”，断言不过就拒绝落地。
> （用宿主机 + `--platform/--python-version` 交叉解析会静默降级到“有 wheel 的旧版本”，
> 实测 semgrep 会变成 1.121.0、guarddog 会变成 2.7.0。）

> osv-scanner 另有一条历史约定：仓库根目录的 `osv-scanner_linux_amd64`（Git LFS 托管）是 **amd64 专用**首选。
> 它在，且构建目标架构是 amd64 时优先使用它；其它架构看本目录的 `osv-scanner_linux_<arch>`。

## 两种构建形态并行（BUILD_MODE）

同一份 Dockerfile 同时支持「零联网」与「联网」两种构建，靠一个参数选：

| BUILD_MODE | 行为 | 适用 |
|---|---|---|
| `auto`（默认） | 预置件优先 → 缺什么联网拿什么 | 本机开发、`docker compose build` |
| `offline` | **只用**预置件，缺任何一个开头就失败 | 内网/隔离环境（CI 逐条断言四个引擎都走预置件分支） |
| `online` | 忽略预置件，强制联网 | 验证联网路径（CI 双模验证） |

```bash
# 离线模式：四个引擎（trivy / osv-scanner / pip 工具 / jelly）全部只从 prebuilt/ 取
docker build --build-arg BUILD_MODE=offline \
  --build-arg INSTALL_SCANNER_TOOLS=true -t opensca-scanner:offline .

# 强制联网构建（忽略预置件）
docker build --build-arg BUILD_MODE=online \
  --build-arg INSTALL_SCANNER_TOOLS=true -t opensca-scanner:online .
```

> 已知边界：`--network=none` 不能直接用来验证“整镜像零联网”——网络模式也是 BuildKit 的缓存键，
> 加上它会让平台自身的 `apt-get install gcc` / `pip install` 阶段全部重跑，无网时直接失败。
> 现状是：**引擎获取**已可零联网并逐条断言；**平台自身依赖（apt/pip）**要零联网需另做（缓存预热/预置 wheel）。
## 一键产出

```bash
# 在**有网环境**执行：拉官方 trivy 镜像抽二进制、下载 osv-scanner、预下 wheel、编译 jelly
python scripts/verify-engine-versions.py --stage-prebuilt
```

## 哪些预置件入库（2026-09-23 定）

**一个都不入库**，全部现场生成：

| 预置件 | 是否入库 | 现场怎么补 |
|---|---|---|
| `jelly-<版本>.tar.gz`（7.4MB） | ❌ 不入库 | `--stage-prebuilt`（容器内 `npm ci && build && prune`） |
| `trivy_linux_<arch>`（161MB） | ❌ 不入库 | `--stage-prebuilt`（从官方镜像抽二进制） |
| `wheels/*.whl`（140MB） | ❌ 不入库 | `--stage-prebuilt`（目标镜像内 `pip download`） |

三者均已在 `.gitignore` 里忽略，避免自动同步或其他 `git add -A` 误提交。

现场（有网环境）一条命令即可全部补齐：

```bash
python scripts/verify-engine-versions.py --stage-prebuilt
```

> 为什么一个都不入库：实测到 GitHub LFS 存储端点（`github-cloud.s3.amazonaws.com`）的上传连接会被反复重置。
> 347MB 失败（日志里 `1% (1/131)` 后满屏 `wsarecv: An existing connection was forcibly closed`），
> 降到 7.4MB 仍失败，而普通 git 通道是通的——所以改为：**仓库只存代码，二进制件现场生成**。
> `.gitattributes` 里的 LFS 规则保留着，防止将来误以普通对象提交大文件；
> `prebuilt/jelly/`（解包后的目录形态）也是本地产物，同样已忽略。

## 版本从哪来

各引擎的版本固定值**唯一来源是 `Dockerfile` 的 ARG**：

```
TRIVY_VERSION / OSV_SCANNER_VERSION / SEMGREP_VERSION / DEPREACH_VERSION / GUARDDOG_VERSION / ZIZMOR_VERSION / JELLY_VERSION
```

`scripts/verify-engine-versions.py` 会拿本地源码仓库（`../trivy/trivy` 等）的 tag 与这些 ARG 校核，
不一致就报错退出，避免"源码升级了但构建还钉在旧版本"。
