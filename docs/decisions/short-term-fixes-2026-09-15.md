# 短期整改变更记录（2026-09-15）

| 项目 | 值 |
| --- | --- |
| 范围 | ① 边界收敛清单：`boundary-convergence-plan-2026-09-15.md`；② 短期整改：ruff 豁免、依赖声明、docxtpl/torch 导入 |
| 仓库 | `opensca/`（分支 `master`，基线 HEAD `7027aa31`） |
| 改动文件 | 9 个（含本次新增 7 个源码/配置文件的修改） |
| 验证 | `py_compile` 6 个 Python 文件通过；`pyproject.toml` TOML 解析通过；**未运行 ruff / pytest / 未构建镜像** |

---

## 一、逐文件改动说明

### 1. `opensca_scanner/pyproject.toml`

| 改动 | 原因 |
| --- | --- |
| `dependencies` 新增 `fastapi>=0.110`、`uvicorn[standard]>=0.29` | 服务层实际依赖 FastAPI，但此前只在 `Dockerfile` 用裸 `pip install` 临时补装，`pip install opensca-scanner` 无法启动服务 |
| `dependencies` 新增 `docxtpl>=0.16` | `core/report/docx_renderer.py` 依赖它生成 Word 报告，此前完全未声明 |
| 新增 extra `ai = ["onnxruntime>=1.18", "transformers>=4.40"]` | AI 推理是可选能力；把重型依赖与核心运行时分离 |
| 移除 per-file-ignore `service/auth.py = ["S105"]` | 对应问题（硬编码密码）已在本批次真修，见第 4 节 |
| 移除 per-file-ignore `service/db.py = ["S608"]` | 对应问题（动态 SQL）已在本批次真修，见第 5 节 |
| 移除 per-file-ignore `core/report/html_renderer.py = ["S701"]` | 对应问题（Jinja2 autoescape 关闭）已在本批次真修，见第 6 节 |
| 保留 `dast_engine.py` 的 `S104` 但**补充注释说明理由** | ZAP 必须监听容器内所有网卡，真实收敛点在 `-p` 发布地址（见第 7 节）；从"静默压制"变为"已记录豁免" |
| `ignore` 中的 `S110` **补充注释说明属已知债务** | 全局豁免 `try-except-pass` 与 AGENTS.md"禁止吞异常"冲突，但需逐处判定，不属本批次，改为显式记账 |

> **未被本次修复的 2 条豁免**（`S104`、`S110`）已在配置中写明理由，不再是无声压制。

### 2. `opensca_scanner/opensca_scanner/core/report/docx_renderer.py`

- 删除顶层 `from docxtpl import DocxTemplate`，改为 `_load_docx_template_class()` 延迟导入。
- 原因：顶层导入使该模块在缺 `docxtpl` 时直接 `ImportError`；延迟导入后错误在真正生成 Word 报告时才抛出，且给出可操作提示（`pip install docxtpl`）。
- 行为影响：无（依赖齐全时链路完全一致）。

### 3. `opensca_scanner/opensca_scanner/core/nlp/detector.py`

- 删除顶层 `import torch` / `from transformers import ...`，改为 `_load_transformers()` 延迟导入。
- `_predict_pytorch` 内部改为局部 `import torch`。
- **`_predict_onnx` 中的 `torch.softmax(torch.tensor(logits), dim=-1)` 改为 numpy 实现**。
- 新增顶层 `import numpy as np`（numpy 本就是 `dependencies` 中的核心依赖）。
- 原因：原实现中 ONNX 路径也调用 `torch`，导致"用 ONNX Runtime 免装 torch"的设计意图完全不成立；第 2 点与第 3 点合起来才真正解除 torch 硬依赖。
- 行为影响：ONNX 推理的 softmax 数值实现改变（改为数值稳定版：先减去每行最大值再取指数），结果应一致但**未经模型对齐验证**。

### 4. `opensca_scanner/opensca_scanner/service/auth.py`

| 改动 | 原因 |
| --- | --- |
| 删除 `_DEFAULT_USERS`（含 `admin`/`admin123`、`user`/`user123`） | AGENTS.md 明令禁止硬编码密码；内置默认账号等同于公开凭据 |
| 删除 `_ALLOW_DEFAULT_USERS` | 默认账号已移除，该开关失去意义；改为在检测到 `OPENSCA_ALLOW_DEFAULT_USERS=true` 时打 warning 提示已废弃 |
| `_JWT_SECRET` 移除 `"opensca-dev-secret-change-in-production"` 回退 | 该默认值公开在仓库中，任何部署未覆盖环境变量即可被伪造 token |
| 无密钥时改为 `secrets.token_urlsafe(48)` 生成进程级随机密钥 + warning | fail-closed：不使用可预测值；代价是重启后旧 token 失效（安全侧） |
| `_REQUIRE_AUTH` 默认值 `"false"` → `"true"` | 安全默认值方向错误是本次评审的根因之一，认证应默认强制 |
| `_USERS` 解析加类型校验，非法 JSON / 非对象时记录 error 且不加载任何用户 | 原实现解析失败会"回退到默认用户配置"，属失败时的降级放行 |
| 无任何用户配置时记录 error | 让"登录必然失败"这件事显式可见，而不是静默 401 |

### 5. `opensca_scanner/opensca_scanner/service/db.py`

- 新增模块级 `_SCAN_TASK_COLUMNS` 白名单（`scan_tasks` 的 22 个真实列）。
- `PostgresStorage.update()`：
  - 列名必须命中白名单，否则 `raise ValueError`（不再静默接受任意键）；
  - SQL 组装改用 `psycopg2.sql.Identifier` / `sql.SQL`，由驱动安全引用标识符；
  - 值仍全部走 `%s` 参数绑定。
- 原因：原实现 `f"{key} = %s"` 直接插值调用方传入的键名。评审时确认现有调用点都传内部固定字段（因此当时判定"不可达"），但这是**语法层面的注入面**，一旦后续新增透传请求体的接口即被触发。

### 6. `opensca_scanner/opensca_scanner/core/report/html_renderer.py`

- `Environment(loader=...)` 增加 `autoescape=select_autoescape(["html", "htm", "xml"])`，并补充注释说明原因。
- 原因：Jinja2 默认 `autoescape=False`，而模板确实用 `{{ project_name }}` 插值（`templates/evaluation/index.html:6`），被扫描项目的项目名/组件名会以原始 HTML 渲染进报告 → 存储型 XSS。

### 7. `opensca_scanner/opensca_scanner/core/engines/dast_engine.py`

| 改动 | 原因 |
| --- | --- |
| `-p 8090:8090` → `-p 127.0.0.1:8090:8090` | ZAP API 端口不再对宿主机外网暴露（真实的暴露面收敛点） |
| `zap_api_key` 由硬编码 `"opensca-scan-2026"` 改为 `secrets.token_urlsafe(24)` | 每次运行随机密钥；新增 `import secrets` |
| 移除 `-config api.disablekey=true` | 原先**同时**设置 `api.key` 与 `api.disablekey=true`，后者会关闭密钥校验使前者失效；`_zap_api_scan` 本就按 key 鉴权，移除后链路自洽 |
| 新增类常量 `_ZAP_CONTAINER_BIND_HOST = "0.0.0.0"` + 注释 | 保留容器内监听（否则端口转发无法命中），把"必须绑所有网卡"的原因写在代码里 |

### 8. `Dockerfile`

- 运行时阶段的显式 `pip install` 列表补入 `docxtpl`。
- 原因：该阶段是硬编码包列表；即使 `pyproject.toml` 已声明，也要保证容器路径不缺依赖（构建产物阶段 `pip install dist/*.whl` 是否带入依赖未在本环境实证，两处都补上才不会漏）。

---

## 二、验证结果

| 验证项 | 命令 | 结果 |
| --- | --- | --- |
| Python 语法 | `python -B -m py_compile`（db.py、auth.py、dast_engine.py、html_renderer.py、docx_renderer.py、detector.py） | ✅ `PY_COMPILE_OK` |
| TOML 合法性 | `python -B -c "import tomllib; tomllib.load(...pyproject.toml)"` | ✅ `PYPROJECT_TOML_OK` |

**未执行（本环境缺工具，需在你的环境补跑）**：

| 未执行项 | 原因 | 建议命令 |
| --- | --- | --- |
| `ruff check` | 本机无 ruff 可执行文件，仓库内也无 venv（仅有历史 `.ruff_cache`） | `cd opensca/opensca_scanner && ruff check .` —— 用于确认移除 3 条豁免后确实无新增 S105/S608/S701 命中 |
| `pytest` | 未安装项目依赖；测试会产生 `.pytest_tmp` | `pytest`（注：`test_docx_renderer.py`/`test_ai_malicious.py` 可能因延迟导入改造需要调整断言） |
| 构建镜像 | 需要拉取基础镜像，会改外部状态 | `docker build -t opensca-scanner:latest opensca/` |
| ZAP 扫描回归 | 需要 Docker 与目标应用 | 验证随机 key + 移除 `disablekey` 后 DAST 仍可用 |

---

## 三、⚠️ 行为变更与必须立即处理的事项

### 3.1 认证已改为 fail-closed，必须先注入用户，否则无法登录

本批次后 `auth.py` **不再内置任何账号**。当前 `opensca/.env` 里是：

```
OPENSCA_REQUIRE_AUTH=false
OPENSCA_ALLOW_DEFAULT_USERS=true
```

**上线前必须设置**：

```
OPENSCA_REQUIRE_AUTH=true
OPENSCA_JWT_SECRET=<强随机串>
OPENSCA_USERS={"admin": {"password": "pbkdf2_sha256$...", "role": "admin", ...}}
```

否则 `/auth/login` 将始终失败（会打 error 日志，不会静默）。

### 3.2 部署配置里仍有不安全默认值（**本次未改动，需你确认**）

这些属部署/环境配置，改动会影响你本机运行环境，因此我未擅自修改：

| 文件 | 行 | 现状 |
| --- | --- | --- |
| `opensca/docker-compose.yml` | 150-154 | `OPENSCA_REQUIRE_AUTH: ${OPENSCA_REQUIRE_AUTH:-false}`、`OPENSCA_ALLOW_DEFAULT_USERS: ${...:-true}`、`OPENSCA_JWT_SECRET: ${...:-dev-secret-do-not-use-in-prod}` |
| `opensca/docker-compose.api.yml` | 51-55 | 同上 |
| `opensca/deploy/helm/opensca-scanner/templates/deployment.yaml` | 26-33 | 依赖 `values.yaml` 的 `auth.requireAuth` / `auth.allowDefaultUsers` |
| `opensca/.env` | — | `OPENSCA_REQUIRE_AUTH=false`、`OPENSCA_ALLOW_DEFAULT_USERS=true` |

`OPENSCA_ALLOW_DEFAULT_USERS` 现已是废弃变量（代码不再读取其真值，只会在设为 true 时告警）。

### 3.3 其他行为变更

| 变更 | 影响面 |
| --- | --- |
| ZAP 端口改为仅宿主机回环可达 | 若外部有直连 `http://<host>:8090` 的调用，将失败 |
| 移除 ZAP `api.disablekey=true` | ZAP API 现在真正要求 key；扫描链路内部已带上 key，但建议回归一次 |
| `db.py` 的 `update()` 对未知字段改为抛 `ValueError` | 若有未纳入白名单的键被传入，将从"静默忽略"变为报错；本次已核对现有调用点全部命中白名单 |
| ONNX softmax 改为 numpy 数值稳定版 | 理论等价，未做模型输出对齐验证 |

---

## 四、后续建议（未在本批次执行）

1. **按 `boundary-convergence-plan-2026-09-15.md` 第 6 节先拍板 4 个决策点**，再进入阶段 1（nginx 收敛）。
2. `S110`（全局 `try-except-pass` 豁免）单独开一个批次：先跑 `ruff check --select S110` 得到清单，再逐处判定"记录日志 / 显式忽略 / 真修"。
3. `S104` 若要彻底移除豁免，需把 ZAP 改为不经宿主机端口通信（例如同网络内 `docker exec` 或直接调用容器内 CLI），属设计改动。
4. 依赖锁定：`Dockerfile` 与 `pyproject.toml` 均未锁版本，建议引入 `uv`/`pip-tools` 生成 lock + `--require-hashes`。
5. `core/report/docx_renderer.py` 目前无生产引用（仅测试），需决定"接入报告流程"还是"删除并清理 `templates/docx/` 三个模板"。
