# 聊天文件通道（上传制品类扫描）端到端验证报告

日期：2026-12-16
实现：`00e20405`（后端）+ `763b318f`（前端）+ `fd6b4949`（spec），lead 部署后实测
背景：用户要求在 AI 助手聊天框中添加文件通道，使「上传制品类扫描」可在对话中发起

---

## 一、完整链路（本报告逐环节实测）

```
用户点 📎（CopilotDrawer + CopilotPage）
  → 选文件（200MB 客户端预检，可移除 chip）
  → send 走 POST /api/ai/copilot/chat/upload（multipart: file + meta JSON；SSE 事件流与 /chat/stream 同构）
  → 服务端 storeScanArtifact() 存入既有 uploads/<scan_id>/<name> 键约定（与扫描中心同源，零新路径）
  → {fileName,size,objectKey} 进编排上下文 + done-attachment 回执
  → LLM（scan 助手）读到「用户上传了制品…」→ 提案写动作 scan.create.upload
  → 确认卡（摘要：制品名/项目/并发配额提示）
  → 用户确认 → ScanService.createObjectTask（= 扫描中心「已直传对象登记」同一服务路径）
  → 回显 scanTaskId + 审计 source=copilot
  → 扫描跑完 → findings 落库 → 风险中心可处置
```

## 二、实测记录（全部真实调用）

| 环节 | 结果 |
|---|---|
| 1. 构造制品（含 lodash 4.17.15 的 package.json 打包 zip）+ 带附件聊天 | HTTP 200，事件序列 `phase → tool_call → phase → answer_delta → done → done-attachment` |
| 2. AI 提案 | `scan.create.upload`：将基于上传制品「chat-demo.zip」为项目「OpenSCA 平台自身（自评）」发起扫描（含并发 429 提示）；preview 冻结 `{projectId:50, objectKey:uploads/scan_715db8d9…/chat-demo.zip, sourceObjectName}` |
| 3. 确认执行 | `confirm → {"executed":true, "results":[{ok:true, scanTaskId:129, status:QUEUED}]}` |
| 4. 扫描完成 | 任务 129：QUEUED→RUNNING→**COMPLETED**（~24s） |
| 5. 发现落库 | 1 条（provenance medium OPEN，进风险中心可处置） |

## 三、契约要点

- **动作**：`scan.create.upload`｜权限 `scan:create`｜仅 scan 角色｜required `projectId+objectKey`（模型逐字使用附件回执键）｜确认走 `createObjectTask`；429/403 原样透出；提案 TTL 10min
- **存储**：复用 ScanService 的 uploads/ 键约定（`storeScanArtifact` 为 multipart/presign/chat-attachment 三条上传通道的唯一键生成处）
- **限制**：单文件 200MB（双端同值）；1 文件/消息；上传扫描并发 3（既有 A-06）
- **诚实声明**：未确认的附件对象会保留（与扫描中心「直传未登记」同一状态，仓库未配 MinIO ILM）——占存储不影响功能，未建 reaper

## 四、门禁

| 项 | 结果 |
|---|---|
| 后端 | **993 run / 0 failures / 4 skipped**（971 → +22：upload 端点 10、动作 10、意图 2） |
| 前端 | **74 文件 / 583 测试 / 0 失败**（+3 文件 +15 测试），typecheck/eslint/build 全绿 |
| 部署 | spring-api healthy（V 迁移无新增）；web dist 宿主挂载即时生效 |
| 容器 | 全部 healthy |
| 仓库 | 远端=本地=`fd6b4949` |

## 五、使用方式（最终形态）

在 AI 助手（scan 角色最佳）对话中：点 📎 选制品 → 输入「评估这个制品，项目用 50」→ AI 生成提案卡 → 点确认 → 扫描自动创建并跑完 → 结果进风险中心。全程无需离开对话框。
