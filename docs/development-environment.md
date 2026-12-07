# 开发环境搭建与回归基线

> 更新：2026-11-15　适用：Windows（MSYS bash / PowerShell）与 Linux
> 本文只描述**当前可复现**的环境搭建方式与回归数字；历史环境（含已失效的 `.venv` 与硬编码路径）见文末"踩过的坑"。

本仓库有三个可独立回归的子系统：

| 子系统 | 技术栈 | 测试命令 | 当前基线（2026-11-15） |
|---|---|---|---|
| 扫描服务 | Python 3.12 + pytest | `pytest tests`（见 §1.3） | **1799 passed / 0 failed / 4 skipped** |
| 业务中台 | Java 21 + Maven 3.9 | `mvn -o test`（见 §2.3） | **224 passed / 0 failed / 1 skipped** |
| 前端 | React 18 + Vitest | `npx vitest run`（见 §3） | **251 passed / 0 failed** |

---

## 1. Python（扫描服务）

### 1.1 安装

```bash
# 在仓库根（opensca/）执行
python -m venv .venv                      # 需要 Python ≥3.10（本文用 3.12.9）
.venv/Scripts/python.exe -m pip install --upgrade pip setuptools wheel     # Windows
# Linux/macOS: .venv/bin/python -m pip install --upgrade pip setuptools wheel

# 可编辑安装：dev（测试工具）+ postgres（psycopg2）+ ai（onnxruntime/transformers，不含 torch）
.venv/Scripts/python.exe -m pip install -e "opensca_scanner[dev,postgres,ai]"
```

**为什么不用 `constraints.txt`**：该文件头部已注明由容器内 `pip freeze` 生成，**绑定 linux-amd64 + Python 3.13**。在 Windows/3.12 上用它锁版本会装到不匹配的轮子。容器构建继续用它（`Dockerfile`），本地开发用 `pyproject.toml`。

### 1.2 可选 extras（默认不装，装了对应用例才不 skip）

| extra | 内容 | 不装的影响 |
|---|---|---|
| `pdf` | playwright（还需 `playwright install chromium`） | PDF 渲染相关用例跳过 |
| `fine-tune` | torch / datasets / onnx / onnxscript | `test_ai_malicious`、ONNX 导出用例跳过（3 例） |
| `ai` | onnxruntime + transformers | **建议装上**：AI 恶意包检测走 ONNX 推理；不装则该检测器"不可用"（会被如实记录进 `detector_status`） |
| `signing` | cryptography | SBOM 签名降级为"仅写算法标记 + note"；`test_batch5` 会因缺依赖报错，故已并入 `dev` |

### 1.3 跑测试

```bash
cd opensca_scanner                # pyproject.toml 所在目录
../.venv/Scripts/python.exe -m pytest tests            # Windows
../.venv/bin/python -m pytest tests                    # Linux/macOS
```

预期：`1799 passed, 4 skipped`。4 个跳过均为**环境性**而非失败：

- 3 × `could not import 'torch'`（`test_ai_malicious` 2 例、ONNX 导出 1 例）——未装 `fine-tune` extra；
- 1 × Windows `os.access(X_OK)` 恒 True（`test_scan_guard` 的平台性跳过）。

> 注意：**从 `opensca_scanner/` 目录里跑**。仓库根下存在同名目录 `opensca_scanner/`（非包），在根目录跑会让 `import opensca_scanner` 命中命名空间包而非可编辑安装。

### 1.4 CLI

```bash
../.venv/Scripts/opensca-scanner.exe scan <项目路径> -o ./output --format json
```

---

## 2. Java（spring-api）

系统上**没有**全局 JDK/Maven 时，用仓库内便携工具链（放在 `供应链/tools/`，位于 `opensca/` git 仓库之外，不会进版本库）：

| 组件 | 版本 | 来源 | 体积 |
|---|---|---|---|
| JDK | Microsoft OpenJDK **21.0.13** | `https://aka.ms/download-jdk/microsoft-jdk-21-windows-x64.zip` | 329M |
| Maven | Apache Maven **3.9.9** | `https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/3.9.9/apache-maven-3.9.9-bin.zip` | 11M |

> 源的选择有讲究：`archive.apache.org` 实测 ~22KB/s、Adoptium API 会卡在 0 字节；**Maven Central**（~1MB/s）与**微软 CDN**（~350KB/s）可用。

### 2.1 目录布局

```
供应链/
├── tools/jdk21/        # JAVA_HOME
├── tools/maven/        # bin/mvn.cmd
└── opensca/spring-api/ # pom.xml
```

### 2.2 环境变量（每次会话设置，或由脚本自动探测）

```bash
export JAVA_HOME="D:/Thinkpad/Desktop/新的/供应链/tools/jdk21"
export PATH="$JAVA_HOME/bin:$JAVA_HOME/../maven/bin:$PATH"
```

仓库根下的 `with-env.ps1`、`reverify.ps1`、`run-spring-8090.ps1` 已改为**自动探测**该工具链（找不到才回落 PATH），无需手工设置。

### 2.3 构建与测试

```bash
cd opensca/spring-api
../../tools/maven/bin/mvn -o test                    # 预期 227 run / 0 failure / 4 skipped
../../tools/maven/bin/mvn -o -DskipTests package     # 产出 target/spring-api-0.1.0.jar
```

**首次必须联网**（去掉 `-o`）：`~/.m2/repository` 需要填充（约 107M）。两个额外注意点：

1. `test` 与 `package` 用的插件集不同——只跑过 `test` 时 `-o package` 会 `PluginResolutionException`，**联网跑一次 `package`** 即可缓存；
2. 之后 `-o` 全程可用（离线构建，约 30s 跑完测试）。

#### JDK 版本与临时目录（Windows 实测踩坑，2026-12-07）

本地默认 JDK 是 25，Mockito 5.11 + ByteBuddy 1.14.19 在 JDK 25 上**初始化失败**
（`Could not initialize plugin: MockMaker`），一次跑出 150 个 error。必须用 JDK 21
（与容器内一致：Temurin 21.0.13.1）：

```powershell
$env:JAVA_HOME = "D:\AI编程项目\供应链\_tools\jdk-21.0.13.1+2"   # 免安装 zip 解压即可
$env:PATH = "$env:JAVA_HOME\bin;$env:PATH"
```

换成 JDK 21 后仍可能报 `Mockito could not self-attach a Java agent` /
`Failed to create default temp directory`。原因不在 JDK，而在**临时目录不可写**：
本机沙箱下 Java 子进程只能写工作区内的路径。把临时目录指到仓库内即可：

```powershell
$tmp = "$PWD\target\tmp"                 # 当前在 spring-api/ 下
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
$env:TMP = $tmp; $env:TEMP = $tmp        # surefire fork 继承这两个变量
mvn -B -ntp test                         # Tests run: 227, Failures: 0, Errors: 0, Skipped: 4
```

跳过项说明：3 项为 Testcontainers 租户隔离集成测试（需要 Docker，本机有 Docker 时会执行），
1 项为 libpack 的路径依赖用例。


### 2.4 现状说明

- Java 测试是**纯单元测试**（Mockito + AssertJ，无 Testcontainers / 无集成库），因此**不覆盖 SQL 语义**。参数顺序这类问题靠断言"占位符个数 = 参数个数 + 参数顺序"来兜（见 `AssetServiceSyncTest`）。
- 评测用的租户隔离静态守卫在 Python 侧：`opensca_scanner/tests/test_tenant_isolation_guard.py`，会扫 `spring-api/**/*.java` 里的 SQL 文本块。

---

## 3. 前端（web）

```bash
cd opensca/web
npm install          # 已有 node_modules 则跳过
npx vitest run       # 预期 251 passed
npm run dev          # 本地开发（/api 代理到 localhost:8000）
npm run build        # 产物在 dist/
```

E2E（可选，需先装浏览器）：

```bash
npx playwright install chromium
npm run test:e2e
```

前端构建期变量见 [`web/.env.example`](../web/.env.example)：目前只有 `VITE_DTRACK_URL`（DT 控制台外链，留空则按钮提示缺配置）与 `VITE_ENABLE_MOCK_DATA`（仅 DEV 生效）。Vite 只暴露 `VITE_` 前缀，**不要放密钥**。

---

## 4. CI 门禁（.github/workflows/ci.yml）

三条门禁与本地命令一一对应，**CI 跑的就是这里列的同一组检查**，不要另造一套：

| 作业 | 步骤 | 本地等价命令 | 失败含义 |
|---|---|---|---|
| `python`（矩阵 3.10–3.13） | `ruff check .` | `cd opensca_scanner && ruff check .` | 静态检查/未定义名字/导入顺序 |
| | `pytest --cov --cov-fail-under=68` | 同左 | 测试失败，或语句覆盖率跌破 68%（实测 71%） |
| `frontend` | `npm run lint` | `cd web && npm run lint` | ESLint 错误（存量已用 suppressions 抑制，新增即失败） |
| | `npm run typecheck` | `npm run typecheck` | tsc 类型/未定义引用 |
| | `npm run test:coverage` | 同左 | 测试失败或覆盖率低于 50/42/40/52 |
| `java` | `mvn -B -ntp test` | 见 §2.3 | 单测失败 |
| | 断言 `AssetServiceTenantIsolationTest` 的 `Skipped: 0` | — | **集成测试被 skip**（runner 无 Docker）时 CI 失败 |

设计要点：

- **覆盖率阈值只当棘轮**：Python 68%（实测 71%）、前端 50/42/40/52（实测 52/44/42/54）。要抬高先补测试，别为过门调低。
- **集成测试禁止静默 skip**：Testcontainers 用例在无 Docker 时 `disabledWithoutDocker` 会自动跳过——CI 里额外断言 `Skipped: 0`，否则"门禁在岗"就是假的。
- 静态检查的存量豁免都写在 `pyproject.toml` / `eslint-suppressions.json` 里并附理由；清理用 `ruff check --fix`、`npm run lint:prune`。

## 5. 一键自检

```bash
# Python
cd opensca/opensca_scanner && ../.venv/Scripts/python.exe -m pytest tests -q
# Java
cd opensca/spring-api && JAVA_HOME=... ../../tools/maven/bin/mvn -o -q test
# 前端
cd opensca/web && npx vitest run --reporter=dot
```

三者全绿即环境可用。任一失败先看下一节的已知坑。

---

## 6. 踩过的坑（都已在代码/脚本里修掉，列出来避免复发）

| 现象 | 根因 | 现在的处理 |
|---|---|---|
| `.venv` 里 python 找不到 | venv 创建于旧路径（`D:\AI编程项目\供应链`）后整体移动，`pyvenv.cfg` 仍指旧解释器 | 删除重建；`.venv` 可随时丢弃重装（§1.1） |
| PowerShell 脚本报"括号不匹配" | `.ps1` 含中文但**无 UTF-8 BOM**，PowerShell 5.1 按 ANSI 解码导致语法错位 | 仓库根 `.ps1` 统一存 UTF-8 **BOM**；改脚本后请确认 BOM 仍在 |
| `with-env.ps1` / `reverify.ps1` 跑不起来 | 硬编码了另一台机器的解释器 / 裸 `mvn` | 改为按 `.venv`、`tools/jdk21`、`tools/maven` 顺序探测，找不到才回落 PATH |
| 测试"全绿"但一行 Java 都没检查 | `test_tenant_isolation_guard.py` 里 `SPRING_SRC` 硬编码旧机器路径，目录不存在时 `_java_files()` 返回空 | 改仓库相对路径，并新增 `test_guard_actually_scans_spring_sources`（扫不到源码就失败） |
| `mvn -o package` 报插件解析失败 | 离线仓库只有 `test` 阶段用到的插件 | 先联网跑一次 `package` 缓存插件 |
| 从仓库根跑 pytest 时 import 到错误包 | 根目录存在同名目录 `opensca_scanner/` | 在 `opensca_scanner/` 目录内跑测试 |

---

## 7. 磁盘占用与清理

| 路径 | 体积 | 是否可删 |
|---|---|---|
| `供应链/tools/jdk21` | 329M | 可（Java 构建需要时重下） |
| `供应链/tools/maven` | 11M | 可 |
| `~/.m2/repository` | 107M | 可（删后首次构建需联网重下） |
| `opensca/.venv` | ~400M | 可（§1.1 一键重建） |
| `opensca/web/node_modules` | 视安装而定 | 可（`npm install` 重建） |

`tools/` 与 `~/.m2` 都在 git 仓库之外（仓库根 `供应链/` 本身不是 git 仓库，`opensca/` 才是），因此不会污染提交。
