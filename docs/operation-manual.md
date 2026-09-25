# 供应链安全风险评估软件操作手册

> 版本：v2.0  
> 更新日期：2026-06-14  
> 适用对象：实施人员、测评人员、项目管理员、复核人员

---

## 1. 操作前准备

### 1.1 环境要求

| 类型 | 要求 |
|------|------|
| 操作系统 | Windows/Linux/macOS 均可开发运行 |
| Python | 3.10-3.13（CI 覆盖）；Docker 生产镜像使用 3.13 |
| Node.js | 前端构建需要 Node.js/npm |
| 数据库 | 默认 JSON 文件；生产建议 PostgreSQL |
| 外部引擎 | 可选：Trivy、Semgrep、OSV-Scanner、Nuclei/ZAP 等 |

### 1.2 目录说明

| 路径 | 说明 |
|------|------|
| `opensca_scanner/` | Python 后端与扫描引擎 |
| `web/` | React 前端 |
| `docs/` | 项目文档 |
| `scripts/init-db.sql` | PostgreSQL 初始化脚本 |
| `output/` | 默认报告输出目录 |

### 1.3 本地源码安装

在仓库根目录执行：

```bash
pip install -e ./opensca_scanner
```

如需运行测试、格式检查或 PDF 报告能力，可按需安装扩展依赖：

```bash
pip install -e "./opensca_scanner[dev]"
pip install -e "./opensca_scanner[pdf]"
pip install -e "./opensca_scanner[postgres]"
pip install fastapi uvicorn
```

安装完成后，`opensca-scanner` 命令可在任意目录使用。未安装时，也可以进入 `opensca_scanner/` 目录后使用 `python -m opensca_scanner.cli.entry` 或通过 uvicorn 直接启动服务。

---

## 2. 启动系统

### 2.1 启动后端 API

```bash
opensca-scanner serve --host 0.0.0.0 --port 8000
```

或使用 uvicorn：

```bash
uvicorn opensca_scanner.service.fastapi_app:app --host 0.0.0.0 --port 8000
```

健康检查：

```bash
curl http://127.0.0.1:8000/health
```

正常返回：

```json
{
  "status": "ok",
  "version": "..."
}
```

后端启动时会自动恢复持久化存储中状态为 `pending` 或 `running` 的扫描任务。恢复依赖扫描记录中的 `request_data` 字段；如果历史记录缺少 `project_path` 等必要信息，系统会将该任务标记为失败并写入审计事件。当前恢复机制适用于单实例部署，多副本生产部署建议继续接入 Redis/Celery/RQ 等共享队列。

### 2.2 启动前端

进入前端目录：

```bash
cd web
npm install
npm run dev
```

生产构建：

```bash
npm run build
```

### 2.3 Docker Compose 部署

```bash
docker compose up -d
```

服务通常包括：

- API 服务
- Web/Nginx 服务
- PostgreSQL 数据库

Compose 配置中历史环境变量前缀 `OPESCA_*` 与当前推荐前缀 `OPENSCA_*` 均可被后端识别；新部署建议统一使用 `OPENSCA_*`，便于后续维护。

---

## 3. 登录与认证

### 3.1 账号来源

生产部署默认不启用内置账号，应通过 `OPENSCA_USERS` 注入用户配置，并设置：

```bash
OPENSCA_REQUIRE_AUTH=true
OPENSCA_ALLOW_DEFAULT_USERS=false
```

开发环境如确需使用内置账号，可临时设置 `OPENSCA_ALLOW_DEFAULT_USERS=true`，但不得用于演示、验收和生产环境。

### 3.2 启用强制认证

设置环境变量：

Windows CMD：

```bat
set OPENSCA_REQUIRE_AUTH=true
set OPENSCA_JWT_SECRET=change-me-to-a-strong-secret
set OPENSCA_ALLOW_DEFAULT_USERS=false
```

Windows PowerShell：

```powershell
$env:OPENSCA_REQUIRE_AUTH='true'
$env:OPENSCA_JWT_SECRET='change-me-to-a-strong-secret'
$env:OPENSCA_ALLOW_DEFAULT_USERS='false'
```

Linux/macOS：

```bash
export OPENSCA_REQUIRE_AUTH=true
export OPENSCA_JWT_SECRET=change-me-to-a-strong-secret
export OPENSCA_ALLOW_DEFAULT_USERS=false
```

系统兼容历史变量名 `OPESCA_REQUIRE_AUTH`、`OPESCA_JWT_SECRET`、`OPESCA_ALLOW_DEFAULT_USERS`、`OPESCA_USERS`，但建议新环境使用 `OPENSCA_*`。

用户配置可通过 `OPENSCA_USERS` 传入 JSON。密码支持明文、`sha256$...` 和 `pbkdf2_sha256$...` 格式；正式环境建议使用 PBKDF2 哈希密码，例如：

```json
{
  "admin": {
    "password": "pbkdf2_sha256$260000$<salt>$<hash>",
    "role": "admin",
    "name": "管理员",
    "tenant_id": "tenant_a",
    "workspace_ids": ["ws_a"],
    "project_ids": ["project_a"],
    "permissions": ["*"]
  }
}
```

### 3.3 登录获取 Token

```bash
curl -X POST http://127.0.0.1:8000/auth/login \
  -H "Content-Type: application/json" \
  -d "{\"username\":\"admin\",\"password\":\"<your-password>\"}"
```

返回示例：

```json
{
  "token": "jwt-token",
  "username": "admin",
  "role": "admin",
  "message": "登录成功"
}
```

后续接口请求加入：

```bash
Authorization: Bearer <token>
```

---

## 4. 初始化租户、工作区和项目

### 4.1 创建租户

```bash
curl -X POST http://127.0.0.1:8000/tenants \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <token>" \
  -d "{\"tenant_id\":\"tenant_a\",\"name\":\"客户A\"}"
```

### 4.2 创建工作区

```bash
curl -X POST http://127.0.0.1:8000/workspaces \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <token>" \
  -d "{\"workspace_id\":\"ws_a\",\"tenant_id\":\"tenant_a\",\"name\":\"供应链评估工作区\"}"
```

### 4.3 创建评估项目

```bash
curl -X POST http://127.0.0.1:8000/projects \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <token>" \
  -d "{
    \"tenant_id\":\"tenant_a\",
    \"workspace_id\":\"ws_a\",
    \"project_id\":\"project_a\",
    \"project_name\":\"客户A供应链安全评估\",
    \"customer_name\":\"客户A\",
    \"owner\":\"auditor\",
    \"tags\":[\"2026\", \"正式评估\"],
    \"description\":\"供应链安全风险评估项目\"
  }"
```

### 4.4 添加项目成员

```bash
curl -X POST http://127.0.0.1:8000/projects/project_a/members \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <token>" \
  -d "{\"username\":\"auditor\",\"role\":\"viewer\",\"permissions\":[\"finding:read\"]}"
```

---

## 5. 发起扫描

### 5.1 基础扫描

```bash
curl -X POST http://127.0.0.1:8000/scan \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <token>" \
  -d "{
    \"tenant_id\":\"tenant_a\",
    \"workspace_id\":\"ws_a\",
    \"project_id\":\"project_a\",
    \"project_name\":\"客户A供应链安全评估\",
    \"project_path\":\"D:/projects/demo\",
    \"formats\":[\"json\", \"html\"],
    \"output_dir\":\"./output/project_a\"
  }"
```

返回：

```json
{
  "scan_id": "xxxx",
  "status": "accepted",
  "message": "扫描任务已提交，scan_id: xxxx",
  "queue_position": 1
}
```

### 5.2 查询扫描状态

```bash
curl http://127.0.0.1:8000/scan/<scan_id> \
  -H "Authorization: Bearer <token>"
```

### 5.3 查询扫描列表

```bash
curl http://127.0.0.1:8000/scan \
  -H "Authorization: Bearer <token>"
```

### 5.4 取消扫描

```bash
curl -X POST http://127.0.0.1:8000/scan/<scan_id>/cancel \
  -H "Authorization: Bearer <token>"
```

说明：当前主要支持取消排队任务，运行中任务暂不强杀。

### 5.5 重试扫描

```bash
curl -X POST http://127.0.0.1:8000/scan/<scan_id>/retry \
  -H "Authorization: Bearer <token>"
```

---

## 6. 启用扩展检测引擎

### 6.1 Trivy

```json
{
  "trivy_path": "/usr/bin/trivy",
  "trivy_scan_type": "fs"
}
```

镜像扫描：

```json
{
  "trivy_path": "/usr/bin/trivy",
  "trivy_scan_type": "image",
  "project_path": "nginx:latest"
}
```

### 6.2 Semgrep

```json
{
  "semgrep_path": "/usr/bin/semgrep",
  "semgrep_config": "auto"
}
```

### 6.3 DAST

```json
{
  "dast_url": "http://127.0.0.1:8080",
  "dast_path": "/usr/bin/nuclei"
}
```

### 6.4 IAST

导入外部 IAST 报告：

```json
{
  "enable_iast": true,
  "iast_report_path": "./reports/iast.json"
}
```

### 6.5 Fuzzing

```json
{
  "enable_fuzzing": true,
  "fuzzing_path": "./reports/fuzzing.json",
  "fuzzing_corpus_path": "./corpus"
}
```

### 6.6 Secret 与 Provenance

```json
{
  "enable_secret_scan": true,
  "enable_provenance_check": true
}
```

---

## 7. 查看资产和供应商

### 7.1 查询资产列表

```bash
curl "http://127.0.0.1:8000/assets?project=客户A供应链安全评估" \
  -H "Authorization: Bearer <token>"
```

### 7.2 新增手工资产

```bash
curl -X POST http://127.0.0.1:8000/assets \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <token>" \
  -d "{
    \"tenant_id\":\"tenant_a\",
    \"workspace_id\":\"ws_a\",
    \"project_id\":\"project_a\",
    \"name\":\"pkg-demo\",
    \"version\":\"1.0.0\",
    \"ecosystem\":\"npm\",
    \"project\":\"客户A供应链安全评估\",
    \"license\":\"MIT\",
    \"score\":35
  }"
```

### 7.3 创建供应商

```bash
curl -X POST http://127.0.0.1:8000/suppliers \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <token>" \
  -d "{
    \"tenant_id\":\"tenant_a\",
    \"workspace_id\":\"ws_a\",
    \"supplier_id\":\"supplier_a\",
    \"name\":\"示例供应商\",
    \"qualification_status\":\"已审核\",
    \"risk_level\":\"medium\",
    \"blacklist\":false
  }"
```

---

## 8. SBOM 操作

### 8.1 上传 SBOM

```bash
curl -X POST http://127.0.0.1:8000/sbom \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <token>" \
  -d "{
    \"tenant_id\":\"tenant_a\",
    \"workspace_id\":\"ws_a\",
    \"project_id\":\"project_a\",
    \"project_name\":\"客户A供应链安全评估\",
    \"format\":\"cyclonedx\",
    \"version\":\"1.5\",
    \"sbom_data\":{
      \"bomFormat\":\"CycloneDX\",
      \"specVersion\":\"1.5\",
      \"components\":[
        {\"name\":\"pkg-demo\",\"version\":\"1.0.0\",\"purl\":\"pkg:npm/pkg-demo@1.0.0\"}
      ]
    }
  }"
```

### 8.2 查询 SBOM 列表

```bash
curl "http://127.0.0.1:8000/sbom?project=客户A供应链安全评估" \
  -H "Authorization: Bearer <token>"
```

### 8.3 查询 SBOM 详情

```bash
curl http://127.0.0.1:8000/sbom/project_a \
  -H "Authorization: Bearer <token>"
```

### 8.4 对比两个 SBOM

```bash
curl "http://127.0.0.1:8000/sbom/compare?base=<base_id>&target=<target_id>" \
  -H "Authorization: Bearer <token>"
```

对比结果包括：

- `added`
- `removed`
- `changed`
- `license_changed`
- `counts`

---

## 9. 风险复核与复测

### 9.1 查询风险列表

```bash
curl "http://127.0.0.1:8000/findings?project=客户A供应链安全评估" \
  -H "Authorization: Bearer <token>"
```

可选参数：

- `severity`
- `status`
- `project`
- `component`
- `search`

### 9.2 查看风险详情

```bash
curl http://127.0.0.1:8000/findings/<finding_id> \
  -H "Authorization: Bearer <token>"
```

### 9.3 更新风险状态

```bash
curl -X PUT http://127.0.0.1:8000/findings/<finding_id>/status \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <token>" \
  -d "{\"status\":\"整改中\",\"comment\":\"已通知研发整改\"}"
```

支持状态：

- 待确认
- 已确认
- 整改中
- 已复测
- 已关闭
- 接受风险
- 误报

### 9.4 批量更新风险状态

```bash
curl -X PUT http://127.0.0.1:8000/findings/status \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <token>" \
  -d "{
    \"finding_ids\":[\"id1\", \"id2\"],
    \"status\":\"整改中\",
    \"comment\":\"批量进入整改\"
  }"
```

### 9.5 添加人工复核记录

```bash
curl -X POST http://127.0.0.1:8000/findings/<finding_id>/review \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <token>" \
  -d "{
    \"reviewer\":\"auditor\",
    \"decision\":\"confirmed\",
    \"comment\":\"确认风险有效\",
    \"evidence\":{\"note\":\"人工复核通过\"}
  }"
```

### 9.6 添加复测记录

```bash
curl -X POST http://127.0.0.1:8000/findings/<finding_id>/retest \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <token>" \
  -d "{
    \"tester\":\"qa\",
    \"result\":\"passed\",
    \"status\":\"已复测\",
    \"comment\":\"复测通过\",
    \"evidence\":{\"screenshot\":\"evidence-001.png\"}
  }"
```

---

## 10. 报告与证据包

### 10.1 查询报告列表

```bash
curl http://127.0.0.1:8000/reports \
  -H "Authorization: Bearer <token>"
```

### 10.2 下载报告

```bash
curl -L "http://127.0.0.1:8000/reports/<scan_id>/download?format=html" \
  -H "Authorization: Bearer <token>" \
  -o report.html
```

### 10.3 导出项目证据包

```bash
curl -L http://127.0.0.1:8000/projects/project_a/evidence/export \
  -H "Authorization: Bearer <token>" \
  -o project_a_evidence.zip
```

证据包包含：

- 项目信息
- 扫描任务
- 扫描结果
- 资产清单
- 风险发现
- SBOM 记录
- 审计日志
- 报告路径和已有报告文件

---

## 11. 合规检查

### 11.1 查询控制项

```bash
curl http://127.0.0.1:8000/compliance/controls \
  -H "Authorization: Bearer <token>"
```

### 11.2 对扫描结果执行合规检查

```bash
curl http://127.0.0.1:8000/compliance/check/<scan_id> \
  -H "Authorization: Bearer <token>"
```

---

## 12. CLI 操作

### 12.1 单项目扫描

```bash
opensca-scanner scan ./my-project --format html,json --output-dir ./output
```

### 12.2 启用 AI/LLM

```bash
opensca-scanner scan ./my-project \
  --enable-llm \
  --llm-api-key "sk-xxxx" \
  --llm-endpoint "https://api.deepseek.com/v1/chat/completions"
```

### 12.3 启用外部引擎

```bash
opensca-scanner scan ./my-project \
  --trivy-path /usr/bin/trivy \
  --semgrep-path /usr/bin/semgrep \
  --format html,json
```

### 12.4 批量扫描

```bash
opensca-scanner scan-multi ./projects.txt --output-dir ./output
```

---

## 13. 常见问题

### 13.1 接口返回 401

原因：启用了强制认证但未传 Token。

处理：

1. 调用 `/auth/login` 获取 Token。
2. 请求头加入 `Authorization: Bearer <token>`。

### 13.2 接口返回 403

原因：当前用户无权访问该租户、工作区或项目。

处理：

1. 检查用户的 `tenant_id`、`workspace_ids`、`project_ids`。
2. 检查项目成员授权。
3. 管理员确认权限矩阵配置。

### 13.3 扫描一直 pending

可能原因：

- 后台 Worker 未启动
- 服务异常
- 项目路径不可访问

处理：

1. 检查 API 服务日志。
2. 确认 `project_path` 存在。
3. 重试扫描。

### 13.4 报告下载 404

可能原因：

- 扫描未完成
- 指定格式报告未生成
- 报告文件被移动或删除

处理：

1. 查询 `/scan/{scan_id}` 确认任务完成。
2. 检查扫描请求中的 `formats`。
3. 检查 `output_dir`。

### 13.5 pytest 临时目录权限问题

Windows 环境如遇默认临时目录权限问题，可指定：

```powershell
$env:TMP='D:\tmp'
$env:TEMP='D:\tmp'
python -m pytest opensca_scanner\tests\test_service.py -q
```

---

## 14. AI 误报识别

### 14.1 分析单个发现

```bash
curl -X POST http://127.0.0.1:8000/api/ai/false-positive \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <token>" \
  -d '{"finding_id": "finding-001"}'
```

### 14.2 批量分析

```bash
curl -X POST http://127.0.0.1:8000/api/ai/false-positive/batch \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <token>" \
  -d '{"project_id": "project_a"}'
```

---

## 15. 固件分析

### 15.1 上传固件

```bash
curl -X POST http://127.0.0.1:8000/api/firmware/upload \
  -H "Authorization: Bearer <token>" \
  -F "file=@firmware.bin" \
  -F "project_id=project_a" \
  -F "tenant_id=tenant_a"
```

### 15.2 查询分析结果

```bash
curl http://127.0.0.1:8000/api/firmware/<task_id> \
  -H "Authorization: Bearer <token>"
```

---

## 16. 漏洞影响范围追溯

### 16.1 查询漏洞影响范围

```bash
curl "http://127.0.0.1:8000/api/impact/vulnerability/CVE-2021-44228" \
  -H "Authorization: Bearer <token>"
```

### 16.2 查询组件关联漏洞

```bash
curl "http://127.0.0.1:8000/api/impact/component/log4j-core" \
  -H "Authorization: Bearer <token>"
```

### 16.3 查询项目影响摘要

```bash
curl "http://127.0.0.1:8000/api/impact/project/project_a" \
  -H "Authorization: Bearer <token>"
```

---

## 17. Webhook 自动扫描

### 17.1 注册 Webhook

```bash
curl -X POST http://127.0.0.1:8000/api/webhooks/register \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <token>" \
  -d '{
    "platform": "gitlab",
    "url": "https://gitlab.example.com",
    "secret": "your-webhook-secret",
    "project_id": "project_a",
    "events": ["push", "merge_request"]
  }'
```

### 17.2 删除 Webhook

```bash
curl -X DELETE http://127.0.0.1:8000/api/webhooks/<hook_id> \
  -H "Authorization: Bearer <token>"
```

---

## 18. 私有仓库扫描

### 18.1 扫描 Nexus 仓库

```bash
curl -X POST http://127.0.0.1:8000/api/registry/scan \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <token>" \
  -d '{
    "platform": "nexus",
    "url": "https://nexus.example.com",
    "repository": "npm-releases",
    "username": "scanner",
    "password": "secret",
    "format": "npm"
  }'
```

### 18.2 扫描 Artifactory 仓库

```bash
curl -X POST http://127.0.0.1:8000/api/registry/scan \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <token>" \
  -d '{
    "platform": "artifactory",
    "url": "https://artifactory.example.com",
    "repository": "npm-local",
    "username": "scanner",
    "password": "secret",
    "format": "npm"
  }'
```

---

## 19. 加密算法合规检测

### 19.1 启动检测

```bash
curl -X POST http://127.0.0.1:8000/api/crypto/scan \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <token>" \
  -d '{"project_path": "/path/to/project", "project_id": "project_a"}'
```

### 19.2 查询结果

```bash
curl http://127.0.0.1:8000/api/crypto/result/<task_id> \
  -H "Authorization: Bearer <token>"
```

---

## 20. AI 自动修复建议

### 20.1 为单个发现生成建议

```bash
curl -X POST http://127.0.0.1:8000/api/fix/suggest \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <token>" \
  -d '{
    "finding_id": "finding-001",
    "llm_provider": "deepseek",
    "llm_api_key": "sk-xxxx"
  }'
```

### 20.2 批量生成

```bash
curl -X POST http://127.0.0.1:8000/api/fix/suggest/batch \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <token>" \
  -d '{
    "project_id": "project_a",
    "llm_provider": "deepseek",
    "llm_api_key": "sk-xxxx"
  }'
```

---

## 21. 多源情报采集

### 21.1 触发采集

```bash
curl -X POST http://127.0.0.1:8000/api/intel/collect \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <token>" \
  -d '{
    "sources": ["nvd", "github", "osv"],
    "cve_ids": ["CVE-2021-44228"]
  }'
```

### 21.2 查询情报

```bash
curl "http://127.0.0.1:8000/api/intel/query/CVE-2021-44228" \
  -H "Authorization: Bearer <token>"
```

---

## 22. 分布式任务队列

### 22.1 启动完整服务栈

```bash
docker compose up -d
```

### 22.2 手动启动 Worker

```bash
celery -A opensca_scanner.service.celery_app worker --loglevel=info
```

### 22.3 手动启动 Beat

```bash
celery -A opensca_scanner.service.celery_app beat --loglevel=info
```

---

## 23. 建议操作规范

1. 每个客户或组织创建独立租户。
2. 每类评估活动创建独立工作区。
3. 每个正式评估对象创建独立项目。
4. 扫描、SBOM 上传、风险复核和复测均绑定项目。
5. 项目交付前导出证据包并归档。
6. 生产环境必须关闭默认账号、设置强 JWT 密钥并启用强制认证。
7. 高危风险必须经过人工复核、整改记录和复测记录后再关闭。

---

## 附：SCM 接入（按仓库扫描 / 私有仓库 / Webhook）—— 2026-09-25 新增

> 口径与边界见 `docs/decisions/dependency-source-and-capability-boundary-2026-09-25.md`（决定 1–7）。
> 一句话：**平台能被 CI/PR 事件触发扫描、支持内网与私有仓库，并自动做复测；但尚不能反向操作 SCM（建 PR / 回写门禁）。**

### 1. 按仓库扫描（CI/PR 触发的推荐方式）

平台不需要先拿到代码——只下发仓库地址，由扫描器 clone 后走与手动扫描完全相同的流程（含回调），因此 findings 会**正常落平台库**，参与风险中心、报告、复测联动。

```bash
# 1) 登录取令牌
TOKEN=$(curl -s -X POST http://<平台>:8080/api/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"<口令>"}' | jq -r .token)

# 2) 按仓库创建扫描（repoBranch 留空则用仓库默认分支）
curl -s -X POST http://<平台>:8080/api/scans/repo \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"projectId":50,"repoUrl":"http://gitlab.intranet/group/proj.git","repoBranch":"main",
       "formats":"json,html",
       "flags":{"cnVuln":true,"malicious":true,"sourceRisk":true,"versionPolicy":true,
                "licenseCheck":true,"secretScan":true,"cicdCheck":true}}'
```

- `flags` 可省略：省略时按 multipart 接口的默认值（规则级开、引擎级关）。
- **必须指定 `projectId`**：结果会归属该项目（见决定 7 口径 1，状态待确认）。

### 2. 私有仓库凭据

| 变量 | 说明 |
|---|---|
| `OPENSCA_SCM_TOKEN` | 私有仓库令牌（GitLab 默认用户名 `oauth2`；GitHub 用 `x-access-token`） |
| `OPENSCA_SCM_USERNAME` | 需要时显式指定用户名 |

- 令牌**只经环境变量**注入 git（`GIT_CONFIG_* → http.extraHeader`），**不出现在命令行、不落日志**；
- **非 https 地址一律拒绝注入**凭据（避免明文泄露）；
- 未配置令牌时仅能扫公开仓库。

### 3. 内网仓库（自建 GitLab / GitHub Enterprise）

出站默认只允许公网地址；把内网主机名加进白名单即可：

```ini
# .env
OPENSCA_ALLOWED_OUTBOUND_HOSTS=spring-api,gitlab.intranet
```

改完重建扫描器容器：`docker compose up -d --force-recreate api worker`。

### 4. Webhook 自动触发（GitLab / GitHub）

- 端点：`POST /webhooks/gitlab`、`POST /webhooks/github`；**fail-closed 验签**（未配密钥 → 401，禁用 → 403）；
- 配置：`GET/POST /webhooks/configs`、`DELETE /webhooks/configs/{id}`（密钥在列表中已屏蔽）；
- **配置已持久化**（写入存储层 `configs` 区），重启/多副本不会丢；
- 支持 `branch_filter` 分支过滤、`auto_scan`、`scan_formats`。

### 5. 自动复测（CI 闭环）

仓库扫描完成后，平台会自动：取"**同项目 + 同 repoUrl + 同 repoBranch 的上一次 COMPLETED 扫描**"里未关闭的发现 → 登记复测 → 与本次结果比对（口径：同组件名 + 同 rule_id）→ 自动置「已修复」或「仍存在」。

- 仅对**仓库扫描**生效（手动上传扫描没有稳定的仓库身份）；
- 只登记、不派发新扫描（避免"扫描→复测→再扫描"自我循环）。

### 6. 动态测试（DAST / IAST / 模糊测试）

三者均为**接入通道**：引擎适配已就绪，但需外部工具或探针；扫描页可填目标 URL、工具路径、IAST 探针报告路径、模糊测试工具与语料目录。

- 未接入时扫描会记录**降级项**（不是"没漏洞"）——请以报告里的降级列表为准；
- DAST 本地无 nuclei/ZAP 时自动尝试 Docker 镜像模式。

### 7. Renovate（自动升级 PR）

见决策文档中的「Renovate 启用清单」：脚本 `scripts/set-renovate-token.ps1` 已就绪，需提供 PAT；
策略在仓库根 `renovate.json`（安全告警随时提 PR、patch/minor 合并、major 逐个评审、锁文件月维护）。

### 8. 已知限制

- 不能创建 PR/MR、不能发内联评论、不能回写 Commit Status / Check Run（门禁需靠 CI 脚本自行判定）；
- 凭据是**服务级单一令牌**，非按仓库粒度；
- 扫描器镜像需包含 `git`（Dockerfile 已加；就地重建见 `scripts/qa/deploy-containers.ps1` 的 f) 段）。
