# 边界收敛改造清单（Python / Java / Web 职责与接口契约）

| 项目 | 值 |
| --- | --- |
| 目标 | 消除"双后端 + 双持久化 + 双鉴权"，把 Python 收敛为"扫描引擎 + AI + 报告"内部服务 |
| 依据 | `.project/decisions/tech-selection-evaluation-2026-09-15.md`、`.project/reviews/opensca-baseline-review-2026-09-15.md` |
| 前置约束 | **不改语言**；分阶段可回滚；每阶段结束前后端可独立运行 |
| 状态 | 待评审（尚未执行任何删除或契约变更） |

---

## 1. 现状：两套后端在抢同一个命名空间

`opensca/nginx.conf` 的路由表决定了谁真正对外提供服务：

| nginx 行 | location | 转发目标 | 说明 |
| --- | --- | --- | --- |
| 49-50 | `^~ /api/internal/` | **opensca-api:8000（Python）** | 不带尾斜杠，URI 原样保留 → 命中 Python 的 `/api/internal/scanner/**` |
| 59-60 | `~ ^/api/(auth\|projects\|scans\|reports\|findings\|sbom\|audit\|assets\|suppliers\|enterprise\|health)(/\|$)` | **spring-api:8080（Java）** | 11 个业务资源名走 Java |
| 82-83 | `/api/`（兜底） | **opensca-api:8000/**（Python，**尾斜杠 = 路径重写**） | `/api/foo` 被改写为 `/foo` |

而 Python 侧 `service/fastapi_app.py:107` 定义 `_api_router = APIRouter(prefix="/api")`，并把 13 个子路由全部挂在 `/api/*` 下：

```python
# service/fastapi_app.py:107-120
_api_router = APIRouter(prefix="/api")
_api_router.include_router(create_auth_router())   # → /api/auth/*
_api_router.include_router(ai_router)              # → /api/ai/*
_api_router.include_router(impact_router)          # → /api/vulnerabilities/*
_api_router.include_router(fix_router)             # → /api/ai/*（与上重叠）
_api_router.include_router(intel_router)           # → /api/intel/*
_api_router.include_router(webhook_router)         # → /api/webhooks/*
_api_router.include_router(registry_router)        # → /api/registries/*
_api_router.include_router(crypto_router)          # → /api/crypto/*
_api_router.include_router(firmware_router)        # → /api/projects/*（与 Java 的 /api/projects 冲突）
_api_router.include_router(binary_router)          # → /api/binary/*
_api_router.include_router(enterprise_router)      # → /api/enterprise/*
_api_router.include_router(runtime_deps_router)    # → /api/runtime-deps/*
_api_router.include_router(scanner_router)         # → /api/internal/scanner/*
app.include_router(_api_router)                     # service/fastapi_app.py:2701
```

### 1.1 由此产生的三类实质性冲突

| 冲突 | 证据 | 后果 |
| --- | --- | --- |
| **同名路径双实现**：`/api/projects`、`/api/scans`、`/api/reports`、`/api/findings`、`/api/sbom`、`/api/assets`、`/api/suppliers`、`/api/auth` 在 Java 与 Python 中**各有一份完整实现** | Java：`ProjectController`/`ScanController`/`ReportController`/`FindingController`/`SbomController`/`AssetController`/`SupplierController`/`AuthController`；Python：`fastapi_app.py` 同路径定义 + `includes` | nginx location 顺序决定谁赢，出现"改了一个后端不生效"的排查黑洞 |
| **路径重写吞掉 Python 自身路由**：兜底 location 带尾斜杠（`nginx.conf:83`），`/api/ai/...` → `/ai/...`，但 Python 的路由全部挂在 `/api` 前缀下 | `nginx.conf:82-83` vs `fastapi_app.py:107` | Python 独有的 AI/情报/加密/固件/二进制/Runtime 端点经 nginx **大概率 404**（高置信度推断，需按第 5 节实测确认）。`/api/ai/*`、`/api/intel/*`、`/api/crypto/*`、`/api/binary/*`、`/api/registries/*`、`/api/runtime-deps/*` 都属此类 |
| **命名空间抢占**：`service/firmware.py:15` 用 `APIRouter(prefix="/projects")`，经 `/api` 前缀后成为 `/api/projects/*`，与 Java 的 `ProjectController` 同路径 | `service/firmware.py:15` + `nginx.conf:59` | 固件分析端点在集成部署下被 Java 的 `/api/projects` 拦截 |

> 上一轮评审提到的 `fix: 修复前端404问题，统一后端API路由到/api前缀`（HEAD 提交 `7027aa31`）正是这条链路的补丁痕迹：**问题不是路由前缀写错，而是两个后端都在用 `/api`。修前缀治不了根因。**

### 1.2 双持久化的实际形态

| | Java（spring-api） | Python（opensca_scanner） |
| --- | --- | --- |
| 后端 | MySQL（`application.yml:9`） | 生产编排下 **JSON 文件**（`docker-compose.yml:143,238,272` 全部 `DATABASE_URL: ""`）；代码另支持 PostgreSQL（`db.py:719`，未启用） |
| 迁移 | Flyway（`V1__init_core_schema.sql`、`V2__add_role_tables.sql`） | 无；`PostgresStorage._init_db()` 运行时自建表 |
| 访问方式 | `JdbcTemplate` + 参数化 SQL | 手写 SQL（`db.py` 2093 行） |

### 1.3 双鉴权的实际形态

| | Java | Python |
| --- | --- | --- |
| 实现 | `auth/AuthService.java`（JJWT）+ `config/AuthInterceptor.java` | `service/auth.py`（手写 HMAC JWT）+ 9 个 router 的 `Depends` |
| 权威性 | 拦截器对 `/api/**` 强制（豁免 `/api/internal/**`） | `REQUIRE_AUTH` 默认 false，`.env` 亦显式为 false |
| 结论 | **Java 是事实上的鉴权权威；Python 那份是重复且被绕过的第二权威** | — |

---

## 2. 目标边界（收敛后）

```
浏览器 ──► nginx ──► spring-api(Java)  ──► MySQL / Redis / MinIO
                          │
                          └──► opensca-api(Python)  ◄── 仅内部，不对外
                                   职责：扫描执行、引擎编排、AI/NLP、报告渲染、SBOM 生成
                                   契约：/api/internal/** 单一命名空间
```

**一句话规则**：**用户态接口只有 Java 一套；Python 只暴露 `/api/internal/**`，且只被 Java 调用。**

---

## 3. 删除清单

> 原则：先"停止对外暴露"，再"删除代码"。每步单独可回滚。

### 3.1 立即删除（无引用/残留/数据文件，零风险）

| 路径 | 理由 | 证据 |
| --- | --- | --- |
| `opensca_scanner/opensca_scanner/service/fastapi_app.py.bak` | 未跟踪的备份文件，死代码 | `git status` 未跟踪 |
| `opensca/_migrate_routes.py` | 一次性迁移脚本，未跟踪 | `git status` 未跟踪 |
| `opensca_scanner/opensca_scanner/service/scan_results.json` | JSON 存储的运行时数据文件混入源码目录 | `service/db.py:188` 定义其为 FileStorage 落盘位置 |
| `opensca_scanner/opensca_scanner/find_out.txt`、`find_out2.txt`、`pytest_*.txt`、`qa-report.md`、`opensca_scanner.egg-info/` | 运行产物/临时输出 | `opensca_scanner/` 根目录清单 |

### 3.2 阶段二删除（需先完成契约切换）

| 路径 | 理由 | 前置条件 |
| --- | --- | --- |
| `opensca_scanner/opensca_scanner/service/auth.py` | 重复鉴权实现，且是 P0-2 的载体 | Java 侧对 Python 的调用改为内网互信 + 共享密钥；`/api/internal/**` 做来源校验 |
| `opensca_scanner/opensca_scanner/service/routers/auth.py` | 同上（登录/刷新/登出只在 Java 保留） | 前端确认不再调用 `/api/auth/*` 到 Python |
| `opensca_scanner/opensca_scanner/service/db.py` 中 `PostgresStorage`（约 719-2200 行）与 `_get_pg_connection` | 若真相源选 MySQL，则 Python 不再需要关系存储；当前生产编排下它本就不生效 | 先定第 6 节决策点 1；`FileStorage` 保留供单测 |
| `service/routers/ai.py`、`fix.py`、`impact.py`、`intel.py`、`enterprise.py`、`runtime_deps.py`、`webhooks.py` 的**对外暴露**（不是删能力） | 这些是 Python 独有能力，应改为 `/api/internal/**` 下的内部接口 | 见 4.2 契约改造 |
| `service/registry.py`、`crypto.py`、`binary.py`、`firmware.py` 的 `APIRouter` 包装 | 同上是能力而非对外接口；`firmware.py` 的 `/projects` 前缀必须消掉 | 同上 |
| `core/report/docx_renderer.py`（或接入流程） | **当前无任何生产代码引用**（`grep DocxRenderer` 仅命中自身定义与 `tests/test_docx_renderer.py`），3 个模板文件 `templates/docx/*.docx` 成为孤儿资产 | 二选一：删除，或在报告流程中真正接入并补测试 |

### 3.3 明确不删（保留）

| 路径 | 理由 |
| --- | --- |
| `cli/` 全部（`entry.py`、`parser.py`、`scan_engine.py`、`opensca_wrapper.py`） | 离线单机 CLI 是产品交付形态之一 |
| `core/` 全部（engines、aggregator、analysis、compliance、intel、nlp、report、rules、scoring、vulndb） | Python 的核心价值区 |
| `service/routers/scanner.py`、`service/scanner_models.py`、`service/scanner_runtime.py`、`service/scanner_tasks.py`、`service/celery_app.py`、`service/artifacts.py` | 内部扫描编排契约与执行器 |
| `service/fastapi_app.py` | 保留，但**瘦身到应用装配 + `/health` + `/internal/**`** |

---

## 4. 接口契约变更清单

### 4.1 nginx 收敛（最小改动、最大收益）

| 动作 | 现状 | 改为 |
| --- | --- | --- |
| 删除兜底到 Python 的重写 | `nginx.conf:82-83` `location /api/ { proxy_pass http://opensca-api:8000/; }` | `location /api/ { proxy_pass http://spring-api:8080; }`（不带尾斜杠） |
| 保留内部通道 | `nginx.conf:49-50` `location ^~ /api/internal/` | **保留不变**（这是唯一合法的 Python 入口） |
| 移除重复 CORS 头 | 4 组 `add_header Access-Control-Allow-Origin "*"` | 收敛为单一来源白名单 + 增加 `Content-Security-Policy` |
| 删除直通 Python 文档 | `nginx.conf:107-108,113-114`（`/docs`、`/openapi.json`） | 内部服务不应对外暴露 OpenAPI；如需调试改走管理网络 |

**收益**：一次性消除 1.1 节的三类冲突，且不需要改一行业务代码，可单独回滚。

### 4.2 Python 端点收敛（冻结对外契约）

**唯一对外契约（保留）**：

| 方法 | 路径 | 调用方 | 证据 |
| --- | --- | --- | --- |
| `POST` | `/api/internal/scanner/tasks` | `ScannerClient.createTask` | `spring-api/.../scanner/ScannerClient.java:35-38` |
| `GET` | `/api/internal/scanner/tasks/{id}` | `ScannerClient.getTask` | `ScannerClient.java:53-57` |
| `POST` | `/api/internal/scanner/tasks/{id}/cancel` | `ScannerClient.cancelTask` | `ScannerClient.java:80-84` |
| `POST` | `/api/internal/scanner/callback` | Python → Java 反向回调 | `scan/ScannerCallbackController.java:12-13` |

**建议新增的内部契约（承载 Python 独有能力，供 Java 转发）**：

| 建议路径 | 承载能力 | 对应的现存 Python 实现 |
| --- | --- | --- |
| `/api/internal/ai/**` | AI 误报分析、修复建议 | `service/routers/ai.py`、`fix.py` |
| `/api/internal/intel/**` | 情报采集与匹配 | `service/routers/intel.py` |
| `/api/internal/analysis/**` | 漏洞影响分析、加密算法合规、固件/二进制分析 | `service/routers/impact.py`、`crypto.py`、`firmware.py`、`binary.py`、`runtime_deps.py` |
| `/api/internal/reports/**` | 报告渲染（HTML/Word/PDF）、SBOM 生成 | `core/report/**` |

**必须去掉的对外路径（改为内部或删除）**：`/api/auth/*`、`/api/tenants`、`/api/workspaces`、`/api/projects/*`、`/api/members`、`/api/assets`、`/api/suppliers`、`/api/sbom/*`、`/api/findings/*`、`/api/policy/*`、`/api/reports`、`/api/users/*`、`/api/system/*`、`/api/enterprise/*`、`/api/webhooks/*`、`/api/registries/*`、`/api/scans`（`/api/scan` 单数形式在 Python，复数在 Java，需一并统一到 Java）。

> 其中 `/api/scan`、`/api/scan/{id}`、`/api/scan/{id}/cancel`、`/api/scan/{id}/log`（Python，单数）与 `/api/scans`（Java，复数）**语义重复但命名不同**，属最容易漏掉的重复实现，须单独确认删除哪一份。

### 4.3 Java 侧需要承接的缺口

| 缺口 | 说明 | 依据 |
| --- | --- | --- |
| **资源归属校验** | Python 侧有 `_ensure_scope_access`（约 30 处）；Java 侧 `currentUser` 写入后无人读取 | `AuthInterceptor.java:81`；评审报告 P1-1 |
| **多租户/工作区/项目三级模型** | 当前只在 Python 侧实现（`tenants`/`workspaces` 表在 Python 的 JSON/PG 里，Java 的 Flyway 迁移中只有 `sys_user`/`role` 等） | `V1__init_core_schema.sql`、`V2__add_role_tables.sql` vs `fastapi_app.py:902-963` |
| **审计事件** | Java 有 `audit/AuditService.java`，Python 侧 `add_audit_event` 是另一份 | 双方并存 |
| **AI/情报等能力的转发接口** | Java 需为前端提供 `/api/ai/**` 等，内部转调 Python | 见 4.2 |
| **报告/SBOM 存储** | Java 走 MinIO（`SbomService.putJsonObject`），Python 也有 `service/artifacts.py` | 二选一，建议以 Java + MinIO 为准 |

### 4.4 前端契约

| 动作 | 说明 |
| --- | --- |
| `API_BASE` 保持 `/api` 不变 | `web/src/api/client.js:3` 无需改动——这正是"前端只连 Java"的天然基础 |
| 移除前端对 Python 独有路径的直接调用 | 需逐条核对 `client.js` 的 `/ai/*`、`/intel/*`、`/enterprise/*`、`/vulnerabilities/*` 等调用，改为经 Java 转发 |
| 修正 token 传递 | `client.js:254,426`、`SBOMCenter.jsx:101`、`SBOMDetail.jsx:59` 的 `?token=` 改为 Authorization 头 + blob 下载（评审报告 P1-3） |

---

## 5. 分阶段执行顺序（每阶段可独立验证与回滚）

| 阶段 | 内容 | 验证方式 | 回滚 |
| --- | --- | --- | --- |
| **0** | 删除 3.1 的残留文件；补 `fastapi`/`uvicorn`/`docxtpl` 依赖声明（本次②已做） | `git status` 干净；容器内可 import | 直接 revert |
| **1** | nginx 收敛（4.1）：兜底 `/api/` 改指向 Java，保留 `/api/internal/` | 对全部现存前端路由做冒烟：`curl -o /dev/null -w '%{http_code}'` 逐个比对，重点确认 `/api/ai/*`、`/api/intel/*` 的归属（即 1.1 第 2 条冲突的实测结论） | 改回 nginx 一行 |
| **2** | Python 侧冻结对外路由：仅保留 `/health` 与 `/api/internal/**`；`service/auth.py` 停用 | `curl` 断言 Python 的 `/api/projects` 等返回 404；Java 侧回归测试通过 | 恢复 `include_router` 列表 |
| **3** | 定真相源（第 6 节决策 1）；删另一侧实现 | Flyway 迁移在空库可重建全部表；Python 侧不再建表 | 保留旧代码一个迭代 |
| **4** | 补 4.3 的 Java 缺口（归属校验优先） | 越权用例：用户 A 无法读取用户 B 的 scan/finding 资源 | 单测 + 代码 revert |
| **5** | 删除 3.2 的代码 | 全量测试 + 一次端到端扫描 | 分支保留 |

---

## 6. 需要先拍板的决策（阻塞阶段 2-3）

1. **真相源数据库：MySQL 还是 PostgreSQL？**
   建议 MySQL——Java 侧 Flyway 迁移与 11 个资源的访问层已成型；Python 侧 PostgreSQL 在当前编排下未启用（`DATABASE_URL: ""`），删除成本低于迁移 Java。
2. **Python 是否彻底放弃 Web 鉴权？**
   建议放弃。这样 P0-2（默认零认证 + 默认密钥 + 默认账号）不是"改默认值"，而是整段删除。
3. **Python 独有能力的归属**：是"经 Java 转发调用 Python"（推荐，改动小），还是"把 AI 能力下沉为离线批处理"（更彻底的解耦，但前端交互需重设计）？
4. **`/api/scan`（Python 单数）与 `/api/scans`（Java 复数）保留哪一份？**
   建议保留 Java 的 `/api/scans`，Python 那份随阶段 2 一并冻结。

---

## 7. 本清单未包含的内容

- 未包含任何代码改写方案（如 `fastapi_app.py` 2424 行的拆分粒度）——属实现计划范畴，应在决策 1-4 明确后由 `workflow-spec-write` + 计划阶段产出。
- 未包含数据迁移脚本（JSON 文件 / PostgreSQL → MySQL 的历史数据搬迁）。
- 未包含前端页面级的改动清单（仅列出契约层面的 3 处修正）。
