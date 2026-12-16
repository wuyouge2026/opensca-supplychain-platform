# Copilot 文件附件通道（2026-12-16）

## 目标

让用户在 Copilot 对话里直接附上扫描制品（zip/jar/war/tar.gz/tgz/png/jpg，≤200MB），
由 AI 引导发起上传制品扫描——而不是先去扫描中心上传、再回聊天里描述文件。

**安全模型不变：附件 ≠ 直接扫描。** 上传扫描消耗真实配额并计入统计，与
`scan.create.repo` 一致，必须经过「提案 → 用户确认」闸门后才会执行。

## 流程

```text
用户选附件（≤200MB 预检）          服务端                            对象存储（MinIO）
─────────────────────        ─────────────────────             ─────────────────────
[📎 按钮] → 文件选择器
     │ chip（名称+大小，可移除）
     ▼
POST /api/ai/copilot/chat/upload      ┌─ 校验 meta JSON / 大小 ≤200MB
  multipart: file + meta ───────────► │─ storeScanArtifact() ────────► uploads/<scan_id>/<name>
  (meta = ChatRequest JSON            │                                      │
   + attachmentExpected:true)         │─ attachments:[{fileName,size,        │
     │                                │    objectKey}] 进编排上下文           │
     ▼ SSE（与 /chat/stream 同一事件契约）                                     │
  phase → tool_call/tool_result → answer_delta → done(+attachment 回执) ◄──┘
     │
     ▼
LLM（scan 助手）读到「用户上传了制品 app.zip（8.0 MB，对象键 uploads/…）」
     │ 模型输出 tool_call: scan_create_upload {projectId, objectKey, sourceObjectName, sizeBytes, formats}
     ▼
CopilotActionService.propose —— 校验 scan:create 权限 + 角色收敛 + 冻结 objectKey 快照
     │ proposedAction 卡片（含摘要「将基于上传制品「X」(N MB) 为项目「Y」发起扫描」）
     ▼ 用户点「确认执行」
CopilotActionService.confirm —— ScanService.createObjectTask（= 扫描中心「已直传对象登记」同一服务路径）
     │ 结果回显 scanTaskId；审计 COPILOT_ACTION_EXECUTE（source=copilot）
     ▼
扫描任务进入 QUEUED，与手动上传扫描同一回调/入库链路
```

## 存储决定

**复用 `ScanService` 的 uploads/ 键约定，不新增第二条存储路径。**

- 新增 `ScanService.storeScanArtifact(MultipartFile)`：
  `uploads/<businessId>/<sanitize(文件名)>` —— multipart 创建任务、预签名直传、
  Copilot 附件三条通道共用（multipart 分支与 `presignUploadUrl` 的键生成逻辑同源）。
- 同一个桶（`opensca-artifacts`），同一 `uploads/` 前缀：未确认的附件与未登记的
  直传对象处于完全相同的生命周期状态。
- 复用优先于发明：`ensureBucket` / `uploadToMinio` / sanitize 全部沿用既有私有方法。

## 动作契约：`scan.create.upload`

| 字段 | 值 |
| --- | --- |
| 动作 id | `scan.create.upload`（线上名 `scan_create_upload`） |
| 名称 | 发起上传制品扫描 |
| 风险等级 | MEDIUM（与仓库扫描同为消耗配额的扫描发起动作） |
| 权限码 | `scan:create`（提案与确认同一口径，`PermissionGuard.allows`，ADMIN 放行） |
| 角色 | 仅 `scan`（扫描诊断助手） |
| 必填参数 | `projectId`（或 projectKeyword）、`objectKey`（逐字使用附件回执的对象键，模型不得拼造） |
| 可选参数 | `sourceObjectName`、`sizeBytes`、`formats`（默认 html+json） |
| 确认执行 | `ScanService.createObjectTask(CreateObjectScanRequest)`；配额 429 原样透出；回显 scanTaskId |
| 审计 | `COPILOT_ACTION_EXECUTE`，detail 带 `source=copilot` + `objectKey` + `scanTaskId` |

提案摘要模板：`将基于上传制品「X」(N MB) 为项目「Y」发起扫描（结果计入风险统计；
平台上传扫描并发上限 3，超限返回 429）。`

## 端点契约：`POST /api/ai/copilot/chat/upload`

- `consumes=MULTIPART_FORM_DATA_VALUE, produces=TEXT_EVENT_STREAM_VALUE`
- parts：`file`（可选）、`meta`（必填 JSON：page/resourceType/resourceId/conversationId/
  question/agentId/attachmentExpected）、query `timeoutMs`（默认/上限与两个 stream 端点一致）
- 编排复用：租户上下文捕获→虚拟线程回放→`runStream`（事件序列与 `/chat/stream` 完全同构）
- 校验：meta 缺失/非 JSON → 400；声明 `attachmentExpected` 却无文件 → 400；
  大小 > 200MB → 400（带当前大小与扫描中心直传通道指引）；对象存储失败原样上抛
- `done` 事件增量：附件存在时附带 `attachment:{fileName,size,objectKey}`（前端据此
  提示「未确认制品可到扫描中心手动登记」的手动兜底）

## 限制

| 限制 | 值 | 说明 |
| --- | --- | --- |
| 单文件大小 | 200MB（双端同值） | 服务端 `CopilotChatUploadService.MAX_ATTACHMENT_BYTES`；前端选择时预检。低于 Spring multipart 全局上限（500MB），聊天场景刻意更严 |
| 文件格式 | .zip .jar .war .tar.gz .tgz .png .jpg | 选择器 accept 提示；后端不按扩展名硬校验（大小是唯一硬限制） |
| 附件数量 | 1 / 条消息 | 单文件语义；多文件请分多条消息 |
| 上传扫描并发 | 平台级 3（既有 A-06） | 由 `ScanService.requireUploadScanQuota` 在确认执行时把关，不在聊天通道预占 |
| 提案有效期 | 10 分钟（既有） | 过期确认 409 |

## 清理 / TTL（如实说明）

**未实现 reaper。** 已上传但从未确认的附件对象：

- 与扫描中心「直传后未登记」的对象处于同一状态——`uploads/` 前缀下、无
  `scan_task` 行引用；
- 若部署环境为 MinIO 桶配置了生命周期规则（ILM），它们随规则过期；当前仓库的
  部署清单未配置 ILM，因此这些对象**会一直保留**（占用存储，不影响功能）；
- 未来的收口选项：批处理任务扫描 `uploads/` 下无 `scan_task.input_object_key`
  引用的孤儿对象，或在上传登记表中记录 TTL。本轮刻意不做（YAGNI）。

## 测试输出

### 后端（`mvn -B -ntp test`，Temurin 21.0.13.1+2）

```text
[WARNING] Tests run: 993, Failures: 0, Errors: 0, Skipped: 4
[INFO] BUILD SUCCESS
```

- 基线 971 run → 993 run（+22：上传端点 10、动作 10、意图 2），0 失败
- 新增：`CopilotChatUploadControllerTest`（multipart 解析/校验/租户回放/失败透出）、
  `CopilotActionServiceUploadScanTest`（提案冻结 objectKey / 缺键 400 / 确认
  createObjectTask + 审计 + 429 透出 / 权限）、`CopilotAttachmentIntentTest`
  （attachments → 用户消息声明制品，无附件不追加）
- 回归：`CopilotActionRegistryTest`（10 动作清单与 schema 一致性）、
  `CopilotControllerStreamTest`（既有 GET/POST stream 契约）、
  `PermissionAnnotationCoverageTest`（写端点清单 44→46，chatStreamPost 与
  chatUpload 显式豁免登记）全部同步更新并绿

### 前端（vitest + typecheck + eslint + build）

```text
Test Files  73 passed (73)     （71 基线 + 3 新增 − 1 无变化计数口径）
Tests       15 new attachment tests passed
typecheck    tsc --noEmit → exit 0
lint         eslint src → 0 errors（8 pre-existing warnings，均不在本次改动文件）
build        vite build → exit 0
```

新增测试文件：`copilotStream.upload.test.js`（multipart 客户端 + 200MB 预检）、
`useCopilotChat.upload.test.js`（send(text,file) 分派/无 JSON 降级/超限拒绝/提案落卡）、
`CopilotDrawer.upload.test.jsx`（chip 渲染与移除/📎 气泡/超限错误/混合发送/纯文字回归）。

## 环境备注（复现指南）

本机默认 `java` 是 JDK 25，Mockito inline 无法工作。测试需：

```powershell
$env:JAVA_HOME = 'D:\AI编程项目\供应链\_tools\jdk-21.0.13.1+2'
$env:TEMP = '<repo>\spring-api\target\surefire-tmp'   # 沙箱下 %TEMP% 写入受限
mvn -B -ntp test "-DargLine=-Djdk.net.URLClassPath.disableClassPathURLCheck=true"
```
