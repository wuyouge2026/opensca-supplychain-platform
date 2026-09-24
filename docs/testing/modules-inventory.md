# 功能模块清单（后端真实路由，机器解析）

- 解析来源：`spring-api/src/main/java/**/*Controller.java`（代码解析）+ FastAPI 清单来源 `live:/openapi.json`
- 模块数：**47**，去重端点数：**214**（Spring 97 / FastAPI 117）

| 模块 | 栈 | 端点数 | 读写 | 代表路径 | 来源 |
|---|---|---|---|---|---|
| AI 修复建议 | fastapi | 2 | GET 0 / 写 2 | `/api/ai/fix-suggestion` | `live:/openapi.json` |
| AI 分析 | fastapi | 2 | GET 0 / 写 2 | `/api/ai/findings/batch-suggest` | `live:/openapi.json` |
| AiConfigController | spring | 2 | GET 1 / 写 1 | `/api/system/ai-config` | `spring-api/src/main/java/com/opensca/api/system/AiConfigController.java:31` |
| AiController | spring | 2 | GET 0 / 写 2 | `/api/ai/findings/{findingId}/remediation-drafts` | `spring-api/src/main/java/com/opensca/api/ai/AiController.java:47` |
| AssetController | spring | 3 | GET 1 / 写 2 | `/api/assets/{id}` | `spring-api/src/main/java/com/opensca/api/asset/AssetController.java:44` |
| AuthController | spring | 2 | GET 1 / 写 1 | `/api/auth/me` | `spring-api/src/main/java/com/opensca/api/auth/AuthController.java:38` |
| BinaryController | spring | 1 | GET 0 / 写 1 | `/api/binary/upload` | `spring-api/src/main/java/com/opensca/api/binary/BinaryController.java:33` |
| ChecklistAssessmentController | spring | 15 | GET 7 / 写 8 | `/api/checklist/assessments/{id}` | `spring-api/src/main/java/com/opensca/api/checklist/ChecklistAssessmentController.java:73` |
| ChecklistFactsController | spring | 1 | GET 1 / 写 0 | `/api/checklist/facts` | `spring-api/src/main/java/com/opensca/api/checklist/ChecklistFactsController.java:38` |
| ChecklistTemplateController | spring | 3 | GET 0 / 写 3 | `/api/checklist/templates/import/commit` | `spring-api/src/main/java/com/opensca/api/checklist/ChecklistTemplateController.java:64` |
| ComplianceController | spring | 2 | GET 2 / 写 0 | `/api/compliance/check/{scanTaskId}` | `spring-api/src/main/java/com/opensca/api/compliance/ComplianceController.java:49` |
| CopilotController | spring | 6 | GET 3 / 写 3 | `/api/ai/copilot/conversations` | `spring-api/src/main/java/com/opensca/api/ai/CopilotController.java:116` |
| EnterpriseController | spring | 2 | GET 2 / 写 0 | `/api/enterprise/dashboard` | `spring-api/src/main/java/com/opensca/api/enterprise/EnterpriseController.java:24` |
| EvidenceController | spring | 2 | GET 2 / 写 0 | `/api/evidence` | `spring-api/src/main/java/com/opensca/api/evidence/EvidenceController.java:37` |
| FindingController | spring | 8 | GET 4 / 写 4 | `/api/findings/vex/appendix` | `spring-api/src/main/java/com/opensca/api/finding/FindingController.java:106` |
| GraphController | spring | 2 | GET 2 / 写 0 | `/api/projects/{id}/supply-chain-graph` | `spring-api/src/main/java/com/opensca/api/graph/GraphController.java:38` |
| HealthController | spring | 1 | GET 1 / 写 0 | `/api/health` | `spring-api/src/main/java/com/opensca/api/health/HealthController.java:28` |
| LibpackController | spring | 1 | GET 1 / 写 0 | `/api/system/libpack` | `spring-api/src/main/java/com/opensca/api/system/LibpackController.java:24` |
| LicensePolicyController | spring | 8 | GET 5 / 写 3 | `/api/license-policy/{licenseId}` | `spring-api/src/main/java/com/opensca/api/license/LicensePolicyController.java:60` |
| ModelAdminController | spring | 10 | GET 6 / 写 4 | `/api/system/models/artifacts` | `spring-api/src/main/java/com/opensca/api/system/ModelAdminController.java:76` |
| ProjectController | spring | 1 | GET 1 / 写 0 | `/api/projects/{id}` | `spring-api/src/main/java/com/opensca/api/project/ProjectController.java:27` |
| RemediationDraftController | spring | 5 | GET 2 / 写 3 | `/api/ai/remediation-drafts/{id}` | `spring-api/src/main/java/com/opensca/api/ai/RemediationDraftController.java:94` |
| ReportController | spring | 2 | GET 2 / 写 0 | `/api/reports/{id}` | `spring-api/src/main/java/com/opensca/api/report/ReportController.java:28` |
| SbomController | spring | 7 | GET 7 / 写 0 | `/api/sbom/compare` | `spring-api/src/main/java/com/opensca/api/sbom/SbomController.java:39` |
| ScanController | spring | 2 | GET 1 / 写 1 | `/api/scans/{id}` | `spring-api/src/main/java/com/opensca/api/scan/ScanController.java:30` |
| ScannerCallbackController | spring | 1 | GET 0 / 写 1 | `/api/internal/scanner/callback` | `spring-api/src/main/java/com/opensca/api/scan/ScannerCallbackController.java:21` |
| SupplierController | spring | 3 | GET 1 / 写 2 | `/api/suppliers/{id}` | `spring-api/src/main/java/com/opensca/api/supplier/SupplierController.java:44` |
| SystemSettingsController | spring | 2 | GET 1 / 写 1 | `/api/system/settings` | `spring-api/src/main/java/com/opensca/api/system/SystemSettingsController.java:31` |
| UserAdminController | spring | 3 | GET 1 / 写 2 | `/api/system/users` | `spring-api/src/main/java/com/opensca/api/system/UserAdminController.java:36` |
| Webhook 自动扫描 | fastapi | 5 | GET 1 / 写 4 | `/api/webhooks/configs/{config_id}` | `live:/openapi.json` |
| auth | fastapi | 4 | GET 1 / 写 3 | `/api/auth/me` | `live:/openapi.json` |
| internal-ai | fastapi | 2 | GET 0 / 写 2 | `/api/internal/ai/remediation` | `live:/openapi.json` |
| internal-checklist | fastapi | 5 | GET 0 / 写 5 | `/api/internal/checklist/autofill` | `live:/openapi.json` |
| internal-copilot | fastapi | 2 | GET 1 / 写 1 | `/api/internal/copilot/status` | `live:/openapi.json` |
| internal-graph | fastapi | 1 | GET 0 / 写 1 | `/api/internal/graph/supply-chain` | `live:/openapi.json` |
| internal-models | fastapi | 10 | GET 6 / 写 4 | `/api/internal/models/artifacts` | `live:/openapi.json` |
| scanner | fastapi | 5 | GET 3 / 写 2 | `/api/internal/scanner/capabilities` | `live:/openapi.json` |
| untagged | fastapi | 55 | GET 27 / 写 28 | `/api/assets/{component_id}` | `live:/openapi.json` |
| 二进制制品分析 | fastapi | 2 | GET 1 / 写 1 | `/api/binary/info/{binary_id}` | `live:/openapi.json` |
| 企业Dashboard | fastapi | 2 | GET 2 / 写 0 | `/api/enterprise/dashboard` | `live:/openapi.json` |
| 加密算法合规 | fastapi | 4 | GET 1 / 写 3 | `/api/crypto/rules` | `live:/openapi.json` |
| 固件分析 | fastapi | 2 | GET 1 / 写 1 | `/api/projects/{project_id}/firmware/status/{firmware_id}` | `live:/openapi.json` |
| 情报预警 | fastapi | 3 | GET 1 / 写 2 | `/api/intel/state` | `live:/openapi.json` |
| 漏洞影响分析 | fastapi | 2 | GET 2 / 写 0 | `/api/vulnerabilities/{vulnerability_id}/impact` | `live:/openapi.json` |
| 私有仓库扫描 | fastapi | 7 | GET 3 / 写 4 | `/api/registries/configs/{config_id}` | `live:/openapi.json` |
| 许可证 | fastapi | 1 | GET 1 / 写 0 | `/api/license/spdx-ids` | `live:/openapi.json` |
| 运行时追踪 | fastapi | 1 | GET 0 / 写 1 | `/api/runtime-deps` | `live:/openapi.json` |
