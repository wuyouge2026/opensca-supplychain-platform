# 功能模块覆盖率台账（按端点核算）

- 端点位总数 **214**，其中已执行并取得确定结论 **146**（68.2%）；未执行 **68**。
- 「已覆盖」= sweep 中该端点返回 2xx/4xx（含 401/403 预期的鉴权拒绝），或由显式用例直接命中。- 「未覆盖」主要是写操作与需要真实业务对象的端点。

| 模块 | 端点 | GET | 写 | 已覆盖 | 未覆盖 | 401/403(预期) | 5xx(缺陷) |
|---|---|---|---|---|---|---|---|
| untagged | 55 | 27 | 28 | 29 | 26 | 19 | 0 |
| ChecklistAssessmentController | 15 | 7 | 8 | 15 | 0 | 0 | 0 |
| ModelAdminController | 10 | 6 | 4 | 10 | 0 | 0 | 0 |
| internal-models | 10 | 6 | 4 | 6 | 4 | 4 | 0 |
| FindingController | 8 | 4 | 4 | 8 | 0 | 0 | 0 |
| LicensePolicyController | 8 | 5 | 3 | 7 | 1 | 0 | 0 |
| SbomController | 7 | 7 | 0 | 7 | 0 | 0 | 0 |
| 私有仓库扫描 | 7 | 3 | 4 | 5 | 2 | 3 | 0 |
| CopilotController | 6 | 3 | 3 | 5 | 1 | 0 | 0 |
| RemediationDraftController | 5 | 2 | 3 | 1 | 4 | 0 | 0 |
| Webhook 自动扫描 | 5 | 1 | 4 | 2 | 3 | 1 | 0 |
| internal-checklist | 5 | 0 | 5 | 1 | 4 | 0 | 0 |
| scanner | 5 | 3 | 2 | 2 | 3 | 2 | 0 |
| auth | 4 | 1 | 3 | 2 | 2 | 1 | 0 |
| 加密算法合规 | 4 | 1 | 3 | 1 | 3 | 1 | 0 |
| AssetController | 3 | 1 | 2 | 3 | 0 | 0 | 0 |
| ChecklistTemplateController | 3 | 0 | 3 | 0 | 3 | 0 | 0 |
| SupplierController | 3 | 1 | 2 | 0 | 3 | 0 | 0 |
| UserAdminController | 3 | 1 | 2 | 3 | 0 | 0 | 0 |
| 情报预警 | 3 | 1 | 2 | 1 | 2 | 1 | 0 |
| AI 修复建议 | 2 | 0 | 2 | 1 | 1 | 0 | 0 |
| AI 分析 | 2 | 0 | 2 | 2 | 0 | 0 | 0 |
| AiConfigController | 2 | 1 | 1 | 2 | 0 | 0 | 0 |
| AiController | 2 | 0 | 2 | 2 | 0 | 0 | 0 |
| AuthController | 2 | 1 | 1 | 2 | 0 | 0 | 0 |
| ComplianceController | 2 | 2 | 0 | 2 | 0 | 0 | 0 |
| EnterpriseController | 2 | 2 | 0 | 2 | 0 | 0 | 0 |
| EvidenceController | 2 | 2 | 0 | 2 | 0 | 0 | 0 |
| GraphController | 2 | 2 | 0 | 2 | 0 | 0 | 0 |
| ReportController | 2 | 2 | 0 | 2 | 0 | 0 | 0 |
| ScanController | 2 | 1 | 1 | 2 | 0 | 0 | 0 |
| SystemSettingsController | 2 | 1 | 1 | 2 | 0 | 0 | 0 |
| internal-ai | 2 | 0 | 2 | 0 | 2 | 0 | 0 |
| internal-copilot | 2 | 1 | 1 | 1 | 1 | 1 | 0 |
| 二进制制品分析 | 2 | 1 | 1 | 1 | 1 | 1 | 0 |
| 企业Dashboard | 2 | 2 | 0 | 2 | 0 | 2 | 0 |
| 固件分析 | 2 | 1 | 1 | 2 | 0 | 1 | 0 |
| 漏洞影响分析 | 2 | 2 | 0 | 2 | 0 | 2 | 0 |
| BinaryController | 1 | 0 | 1 | 0 | 1 | 0 | 0 |
| ChecklistFactsController | 1 | 1 | 0 | 1 | 0 | 0 | 0 |
| HealthController | 1 | 1 | 0 | 1 | 0 | 0 | 0 |
| LibpackController | 1 | 1 | 0 | 1 | 0 | 0 | 0 |
| ProjectController | 1 | 1 | 0 | 1 | 0 | 0 | 0 |
| ScannerCallbackController | 1 | 0 | 1 | 0 | 1 | 0 | 0 |
| internal-graph | 1 | 0 | 1 | 1 | 0 | 0 | 0 |
| 许可证 | 1 | 1 | 0 | 1 | 0 | 1 | 0 |
| 运行时追踪 | 1 | 0 | 1 | 1 | 0 | 0 | 0 |

## 未覆盖端点明细（按模块）

### untagged
- `DELETE /api/suppliers/{supplier_id}`
- `DELETE /api/users/{username}`
- `GET /api/findings/{finding_id}`
- `GET /api/reports/{scan_id}/download`
- `GET /api/scan/{scan_id}`
- `GET /api/scan/{scan_id}/log`
- `GET /api/users/{username}`
- `POST /api/findings/{finding_id}/accept`
- `POST /api/findings/{finding_id}/false-positive`
- `POST /api/findings/{finding_id}/retest`
- `POST /api/findings/{finding_id}/review`
- `POST /api/findings/{finding_id}/review-sign`
- `POST /api/scan`
- `POST /api/scan/{scan_id}/cancel`
- `POST /api/scan/{scan_id}/retry`
- `POST /api/tenants`
- `POST /api/users`
- `POST /api/workspaces`
- `PUT /api/findings/status`
- `PUT /api/findings/{finding_id}/status`
- `PUT /api/policy/gates`
- `PUT /api/policy/thresholds`
- `PUT /api/policy/weights`
- `PUT /api/system/config`
- `PUT /api/users/{username}`
- `PUT /api/users/{username}/role`

### internal-models
- `GET /api/internal/models/artifacts/{version}/onnx/zip`
- `GET /api/internal/models/training-jobs/{job_id}`
- `POST /api/internal/models/artifacts/{version}/activate`
- `POST /api/internal/models/artifacts/{version}/export-onnx`

### LicensePolicyController
- `POST /api/license-policy/template`

### 私有仓库扫描
- `DELETE /api/registries/configs/{config_id}`
- `POST /api/registries/test-connection`

### CopilotController
- `POST /api/ai/copilot/chat`

### RemediationDraftController
- `DELETE /api/ai/remediation-drafts/{id}`
- `GET /api/ai/remediation-drafts/{id}`
- `POST /api/ai/remediation-drafts/{id}/review`
- `PUT /api/ai/remediation-drafts/{id}`

### Webhook 自动扫描
- `DELETE /api/webhooks/configs/{config_id}`
- `POST /api/webhooks/github`
- `POST /api/webhooks/gitlab`

### internal-checklist
- `POST /api/internal/checklist/render`
- `POST /api/internal/checklist/resolve`
- `POST /api/internal/checklist/summarize`
- `POST /api/internal/checklist/templates/parse`

### scanner
- `GET /api/internal/scanner/tasks/{scanner_task_id}`
- `POST /api/internal/scanner/tasks`
- `POST /api/internal/scanner/tasks/{scanner_task_id}/cancel`

### auth
- `POST /api/auth/logout`
- `POST /api/auth/refresh`

### 加密算法合规
- `POST /api/crypto/scan/code`
- `POST /api/crypto/scan/directory`
- `POST /api/crypto/scan/file`

### ChecklistTemplateController
- `POST /api/checklist/templates/import/commit`
- `POST /api/checklist/templates/import/preview`
- `POST /api/checklist/templates/versions/{versionId}/release`

### SupplierController
- `DELETE /api/suppliers/{id}`
- `GET /api/suppliers/{id}`
- `PUT /api/suppliers/{id}`

### 情报预警
- `POST /api/intel/collect`
- `POST /api/intel/sources`

### AI 修复建议
- `POST /api/ai/fix-suggestion/from-finding`

### internal-ai
- `POST /api/internal/ai/remediation`
- `POST /api/internal/ai/suggestion`

### internal-copilot
- `POST /api/internal/copilot/chat`

### 二进制制品分析
- `POST /api/binary/upload`

### BinaryController
- `POST /api/binary/upload`

### ScannerCallbackController
- `POST /api/internal/scanner/callback`

