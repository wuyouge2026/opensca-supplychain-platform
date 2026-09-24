# AI Copilot 对话历史持久化 —— 设计方案

| 项目 | 值 |
| --- | --- |
| 目标 | 为 AI Copilot（对话式安全助手）提供**可留存、可回看、可删除、可关闭**的对话历史 |
| 来源 | `.project/security/opensca-security-code-audit-2026-09-15.md` §11.29 F 遗留第 2 条："对话**不做持久化**（关闭即清）——如需历史记录，应单独设计（涉及敏感数据留存与合规）" |
| 前置约束 | ① 不改变现有分工：**权限与上下文裁剪在 Java 侧**，Python 仅作 LLM 网关；② 前端**不得**把对话文本写入 localStorage；③ 不得绕过租户隔离；④ 关闭历史时行为必须与今天完全一致 |
| 状态 | **已实施**（2026-09-17）。落地记录与验证证据见 `.project/security/opensca-security-code-audit-2026-09-15.md` §11.30（含与本文档的 5 处偏差） |

---

## 1. 问题与目标

现状（§11.29）是：前端 `CopilotDrawer` 的对话**只存在内存**，关闭浮层即清空；审计 `COPILOT_CHAT` 只记字符数，**不记内容**。这带来两个真实缺口：

| 缺口 | 影响 |
| --- | --- |
| 不可回看 | 用户排查完一个风险发现后切页，之前 Copilot 的解释与操作引导全部丢失，需要重新提问；同一资源被反复解释，浪费大模型额度 |
| 不可追溯（受控） | 出现"AI 给了错误引导"的争议时，平台无法举证当时问的是什么、答的是什么；但反过来，**无差别留存对话全文又会把供应链敏感上下文写进库**，与当前"审计不留内容"的既定口径冲突 |

**目标**：在"能不存就不存、要存就必须可控"的前提下，让用户拥有自己的对话历史；并且**默认关闭也可用**（0 留存 = 关闭即清，退回今天的行为）。

**非目标**（明确排除，避免范围蔓延）：
- 不做管理员/审计员查看他人对话（如需，属**另行立项**的合规审计需求，需法务与产品共同定边界）；
- 不做跨用户共享会话、不做团队协作会话；
- 不做对话内容的全文检索、导出、训练回流；
- 不做"AI 生成修复工单/报告草稿"（§11.29 F-3 已单列，本方案不涉及）。

---

## 2. 设计原则（不变量）

1. **仅本人可见**：所有读写同时限定 `tenant_id` + `user_id`；"不存在"与"不是你的"统一 `404`，不泄露资源存在性。
2. **数据最小化**：只存**消息文本 + 会话元数据**（页面、资源类型/id、时间）。**不存上下文快照**——上下文是一次性从服务层按 id 现取的，存快照等于给敏感数据制造多副本。
3. **可撤回**：用户可删单条会话、可"清空我的全部"；会话删除即级联删消息。
4. **可关闭**：留存天数 `0` = 不落库，等价于今天的"关闭即清"。
5. **审计不记内容**：写/删行为进审计（动作、数量、会话 id），**对话正文永不进审计**。
6. **fail-closed**：未登录/未绑定租户即拒绝（复用 `TenantScope.requireTenantId()`），不做任何降级放行。

---

## 3. 现状核对（先查证，再设计）

> 本节为**事实核对**，所有结论均来自当前工作区代码，不取自信任假设。

### 3.1 已经存在的实现

| 文件 | 内容 | Git 状态 |
| --- | --- | --- |
| `opensca/spring-api/src/main/java/com/opensca/api/ai/CopilotConversationService.java` | 完整持久化服务：`createConversation` / `appendMessage` / `listConversations` / `getConversation` / `deleteConversation` / `clearConversations` / `purgeExpired` | **未跟踪（untracked）** |
| `opensca/spring-api/src/main/resources/db/migration/V5__copilot_conversations.sql` | 建表 `copilot_conversation` + `copilot_message`（外键 `ON DELETE CASCADE`） | **未跟踪** |
| `opensca/spring-api/src/main/resources/db/rollback/V5__copilot_conversations.rollback.sql` | 回滚脚本（先删子表再删父表） | **未跟踪** |

该 Service 的类注释自称"设计口径（审计报告 §11.30）"，但——

### 3.2 与"已完成"的差距（本方案必须先收口的部分）

| # | 缺口 | 证据 | 严重度 |
| --- | --- | --- | --- |
| **G1** | **服务未被任何调用方引用**（事实上的死代码） | 全仓检索 `CopilotConversationService` 仅命中其自身定义；`CopilotService` 构造器注入的是 `ScannerBusinessClient/FindingService/ProjectService/ScanService/AuditService/AiConfigService/JsonSupport`，**不含**它 | 高（功能不存在） |
| **G2** | **没有任何会话读写端点** | `CopilotController` 只有 `GET /status`、`POST /chat`（`@RequestMapping("/api/ai/copilot")`）；无 `/conversations` 系列 | 高 |
| **G3** | **前端无历史 UI、无会话 API** | `web/src/api/client.js` 仅有 `getCopilotStatus`/`copilotChat`；`CopilotDrawer.jsx` 注释仍写"对话仅保存在内存（关闭页面即清）" | 高 |
| **G4** | **零测试** | `spring-api/src/test/java/com/opensca/api/ai/` 下只有 `CopilotServiceTest.java`，无会话相关用例；`target/surefire-reports` 亦无对应报告 | 高 |
| **G5** | **配置未接入，且读取方式偏离项目约定** | 留存天数由 `System.getenv("OPENSCA_COPILOT_RETENTION_DAYS")` **直读**并固化在构造器（`final`）。而本项目 Java 侧统一约定是 `application.yml` + `${ENV:default}`（如 `opensca.web.allowed-origins`、`opensca.auth.token-hours`）。该键在 `application.yml`、`.env.example`、`docker-compose.yml` **均不存在** → 容器内**永远取默认 30 天，无法配置** | 中高 |
| **G6** | **V5 未进入构建产物** | `spring-api/target/classes/db/migration/` 只有 V1–V4 → 该迁移**从未被编译/启动验证过**，Flyway 是否会成功执行未经证实 | 中 |
| **G7** | **文档悬空引用** | 审计报告正文止于 §11.29（共 1580 行），**不存在 §11.30**；代码注释指向一个不存在的章节 | 中 |
| **G8** | **会话消息无上限** | `appendMessage` 只做 `message_count + 1`，**无会话级配额**；`getConversation` 读侧 `LIMIT 200` 只截读取，不拦写入 → 单会话可无限增长 | 中 |
| **G9** | **过期只做"顺带清理"** | `purgeExpired` 仅在 `listConversations` 内被调用，**且只清理当前用户**。长期不登录的用户的过期对话会**永久滞留**（索引 `idx_copilot_conv_expires` 已建但无任何全局清理方调用）→ 与"留存到期即删"的合规承诺不符 | 中 |
| **G10** | **冗余/未使用方法** | `listMessagesForClient`（包装 `getConversation`）无调用方；`username` 列与 `user_id` 信息重复（见 §4.2 决策） | 低 |
| **G11** | **客户端可伪造历史** | `CopilotService.chat(...)` 把前端传入的 `history`（仅白名单 `user`/`assistant`，最多 8 条）直接拼进模型消息。启用服务端历史后若仍沿用该路径，**客户端可注入伪 assistant 内容**污染上下文 | 中（安全） |

**结论**：本方案不是"从零设计"，而是"**定义口径 + 收口半成品**"。§10 的实施步骤按 G1→G11 逐项闭环。

---

## 4. 设计口径（决策）

### 4.1 可见范围与归属

- 归属根：`tenant_id` + `user_id`（**双重限定，缺一不可**）。
- 越权与不存在**不可区分**：统一 `NotFoundException` → HTTP `404`。
- 管理员**默认不可见**他人对话；若未来要开放，必须走独立设计（法务 + 产品），且应带"被查看方告知/审批"机制，不得在本方案内顺手放开。

### 4.2 数据最小化（明确"不存什么"）

| 不存 | 理由 |
| --- | --- |
| 上下文快照（finding/project/scan 的字段值） | 服务端每次都按 id 现取；存快照会造成敏感数据多副本，且快照会过期失真 |
| 模型原始请求/响应体、token 用量、prompt | 属 LLM 网关内部细节，与"回看对话"无关 |
| 审计中的对话正文 | 沿用 §11.29 口径：审计只记字符数与元数据 |
| 前端 localStorage 副本 | 避免 XSS 可读的长期文本留存 |

会话元数据只保留：`page`、`resource_type`、`resource_id`、`title`（首个问题前 60 字）、时间戳、`message_count`、`expires_at`。

> **待决策 D-1**：`username` 列是否保留。保留便于人工排查；不保留更符合最小化（`user_id` 已足够 Join 出用户名）。**建议保留**，因为用户被删除后仍能回答"这条历史属于谁"。

### 4.3 留存与到期

- 每个会话在创建时写入 `expires_at = now() + retentionDays`。
- 读写路径都过滤 `expires_at IS NULL OR expires_at > now()`。
- 留存天数 **0 = 关闭历史**（`historyEnabled()==false` → `createConversation` 返回 `null`，前端退化为纯内存会话）。
- **补强（对应 G9）**：除"写入时顺带清理本人"外，必须增加**全局兜底清理**，否则到期不删：

  | 方案 | 说明 | 取舍 |
  | --- | --- | --- |
  | A. `@Scheduled` 定时清理（推荐） | 每天一次 `DELETE ... WHERE expires_at <= now() LIMIT 5000`，分批执行 | 简单、无需外部依赖；单实例即可 |
  | B. 复用现有 Celery 定时任务 | 交给 Python 侧 | 引入跨服务耦合，不推荐 |

  采用 A：失败只记日志、不阻断业务；需在 `spring-api` 打开 `@EnableScheduling`。

> **待决策 D-2**：默认留存天数。代码写死 `DEFAULT_RETENTION_DAYS = 30`。建议保持 **30 天**，但必须让它**可配置**（见 §8），而不是编译期常量。

### 4.4 删除与清空

| 操作 | 语义 | 审计动作 |
| --- | --- | --- |
| 删除单个会话 | 删会话即级联删消息（外键 `ON DELETE CASCADE`）；越权/不存在 → 404 | `COPILOT_CONVERSATION_DELETE`（记会话 id，**不记内容**） |
| 清空我的全部 | 仅限本人+本租户；返回删除条数 | `COPILOT_CONVERSATIONS_CLEAR`（记 `deleted` 数量） |
| 到期自动清理 | 系统行为，不写用户审计 | 仅应用日志（条数） |

### 4.5 审计

沿用并扩展 §11.29 口径：

- `COPILOT_CHAT`：`page` / `resourceType` / `resourceId` / `questionChars` / `answerChars`（**不变**）。
- 新增 `COPILOT_CONVERSATION_DELETE`、`COPILOT_CONVERSATIONS_CLEAR`：只记主体、动作、对象、数量。
- **红线**：任何审计分支都不得写入 `content` 字段。

### 4.6 历史进入模型上下文的方式（对应 G11）

一旦有了服务端历史，**必须改为服务端为真相源**：

- 前端**不再**上传 `history`；请求体只带 `conversationId`（可选）+ `question`。
- Java 侧按 `conversationId`（校验归属）读取最近 `MAX_HISTORY_MESSAGES = 8` 条，且仅取 `role ∈ {user, assistant}`。
- 若 `conversationId` 为空或校验失败：**不报错**，按"新对话"处理（只带本轮问题），保证可用性。
- 过渡期兼容：`CopilotService.chat` 的 `history` 入参保留但**标记为 deprecated**，客户端传值被忽略；删除时同步移除 `ChatRequest.history` 字段与前端拼装逻辑。

> 这样做的直接收益：客户端无法再伪造 assistant 内容，提示注入面收窄到"用户自己的问题"这一条已知路径（该路径已由固定系统提示 + 只读数据区标注防护）。

---

## 5. 数据模型

现有 V5 结构可保留（与 §4 口径一致），仅补 G8 所需的约束说明。

```sql
-- 会话主表
CREATE TABLE copilot_conversation (
  id            BIGINT NOT NULL AUTO_INCREMENT,
  tenant_id     BIGINT NOT NULL,
  user_id       BIGINT NOT NULL,
  username      VARCHAR(80) NOT NULL,
  title         VARCHAR(120) NOT NULL,
  page          VARCHAR(200),
  resource_type VARCHAR(32),
  resource_id   VARCHAR(64),
  message_count INT NOT NULL DEFAULT 0,
  expires_at    TIMESTAMP NULL,
  created_at    TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at    TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_copilot_conv_owner (tenant_id, user_id, updated_at),
  KEY idx_copilot_conv_expires (expires_at)
);

-- 消息表（级联删除）
CREATE TABLE copilot_message (
  id              BIGINT NOT NULL AUTO_INCREMENT,
  conversation_id BIGINT NOT NULL,
  role            VARCHAR(16) NOT NULL,   -- user | assistant
  content         TEXT NOT NULL,
  created_at      TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_copilot_msg_conv (conversation_id, id),
  CONSTRAINT fk_copilot_msg_conv FOREIGN KEY (conversation_id)
    REFERENCES copilot_conversation (id) ON DELETE CASCADE
);
```

**索引设计说明**：
- `idx_copilot_conv_owner` 支撑"我的列表按更新时间倒序"；
- `idx_copilot_conv_expires` 支撑 §4.3 的全局到期清理（**当前无调用方，落地 A 方案后才真正生效**）。

**回滚（必须随迁移交付，遵循 AGENTS.md 的 DDL 红线）**：

```sql
-- V5 回滚：先删子表以满足外键约束
DROP TABLE IF EXISTS copilot_message;
DROP TABLE IF EXISTS copilot_conversation;
```

**补强项（G8）**：会话消息上限。建议 `MAX_MESSAGES_PER_CONVERSATION = 200`，在 `appendMessage` 内以条件更新实现（避免读改写竞态）：

```sql
UPDATE copilot_conversation
   SET message_count = message_count + 1
 WHERE id = ? AND message_count < 200
```

受影响行数为 0 时**跳过插入消息**并返回"会话已满，请新建对话"。

> **待决策 D-3**：是否需要在会话上加"标题改名""置顶""归档"。**建议不做**（YAGNI），标题由首个问题自动生成已够用。

---

## 6. 接口设计（REST，Java 单一前门）

全部挂在 `CopilotController`（`/api/ai/copilot`）下，用户鉴权仍由 `AuthInterceptor` 统一完成。

| # | 方法与路径 | 入参 | 出参 | 错误 |
| --- | --- | --- | --- | --- |
| 1 | `POST /conversations` | `{page, resourceType, resourceId, firstQuestion}` | `{id, title, expiresAt}`；历史关闭时 `{id: null, historyEnabled: false}` | 401 / 400（question 超 2000 字） |
| 2 | `GET /conversations?limit=30` | `limit ∈ [1,100]` | `{historyEnabled, retentionDays, items:[{id,title,page,resourceType,resourceId,messageCount,createdAt,updatedAt,expiresAt}]}` | 401 |
| 3 | `GET /conversations/{id}` | — | `{…会话元数据, messages:[{id,role,content,createdAt}]}` | 401 / **404** |
| 4 | `DELETE /conversations/{id}` | — | `204` | 401 / **404** |
| 5 | `DELETE /conversations` | — | `{deleted: n}` | 401 |
| 6 | `POST /chat`（改造） | `{page, resourceType, resourceId, conversationId?, question}` | `{answer, model, contextSummary, conversationId}`（新建或回填） | 401 / 404（资源越权）/ 429 / 503（LLM 未配置） |

**统一约定**：
- 所有 `/conversations/**` 端点在 `historyEnabled()==false` 时：写操作返回 `historyEnabled:false` 且不落库，读操作返回空列表 —— 前端据此隐藏历史入口；**不返回 4xx**（关闭功能不是错误）。
- `GET /status` 增加 `historyEnabled` 与 `retentionDays` 两个字段，供前端一次决定入口形态。
- `chat` 的限流（20 次/分钟/用户）**不含**历史读写，避免"翻历史把自己限流"。
- 与现有 `ScannerBusinessClient` 无关：历史读写**不经过 Python**（Python 仍只是 LLM 网关），链路不变。

**时序（带历史的一次问答）**：

```
前端                Spring(Java)                          Python(LLM 网关)
 │  POST /chat {conversationId, question}                   │
 ├───────────────────────────►│                            │
 │                            │ 1) 校验租户/用户 2) 取会话归属(越权→404)
 │                            │ 3) 读最近 8 条消息(服务端真相源)
 │                            │ 4) 按 id 现取资源上下文(租户过滤)
 │                            │ 5) 组装 system + 历史 + 本轮
 │                            ├───────────────────────────►│
 │                            │                            │ 调用大模型
 │                            │◄───────────────────────────┤
 │                            │ 6) 落库 user/assistant 两条消息
 │                            │ 7) 审计 COPILOT_CHAT(无内容)
 │◄───────────────────────────┤                            │
```

---

## 7. 前端交互设计

| 项 | 设计 |
| --- | --- |
| 入口 | 浮层头部新增"历史"图标（`aria-label="copilot-history"`），`historyEnabled===false` 时**不渲染** |
| 列表 | 抽屉内二级视图：标题（首问前 60 字）+ 相对时间 + 消息数；点击加载详情 |
| 详情 | 按 `createdAt` 升序渲染；加载后**替换**当前内存会话，并绑定 `conversationId` 供后续提问 |
| 新对话 | "新对话"按钮清空当前视图并解绑 `conversationId`，下一条提问触发 `POST /conversations` |
| 删除 | 单条右滑/图标删除（二次确认）；底部"清空我的全部"（二次确认，显示将删除条数） |
| 存储 | 仍**只存内存**（`useState`）。**不写 localStorage/sessionStorage**（保持 §11.29 口径、避免 XSS 可读文本） |
| 降级 | 历史接口报错时静默降级为"无历史"模式，**不阻断对话**；错误提示可读、不含技术堆栈 |
| 无障碍 | 复用既有 `aria-label` 命名风格（`copilot-open`/`copilot-clear`/`copilot-send`），新增 `copilot-history`、`copilot-conversation-item` |

需同步调整 `CopilotDrawer.jsx` 中"对话仅保存在内存（关闭页面即清）"的注释——它描述的行为将由本方案改变。

---

## 8. 配置与部署

**问题（G5）**：现有代码用 `System.getenv` 直读且固化在构造器，配置在部署链路中根本不存在。

**目标形态**（对齐项目既有约定）：

```yaml
# spring-api/src/main/resources/application.yml
opensca:
  copilot:
    # 对话历史留存天数；0 = 关闭历史（关闭即清，等价于旧行为）
    retention-days: ${OPENSCA_COPILOT_RETENTION_DAYS:30}
    # 单会话消息上限
    max-messages-per-conversation: ${OPENSCA_COPILOT_MAX_MESSAGES:200}
```

配套（缺一不可，否则"可配置"是假的）：
1. `CopilotConversationService` 改为构造器注入 `@Value("${opensca.copilot.retention-days:30}")`，删除 `System.getenv`；
2. `.env.example` 增补 `OPENSCA_COPILOT_RETENTION_DAYS=`（含注释说明 0 = 关闭）；
3. `docker-compose.yml` 的 `spring-api` 环境变量透传该键（参考 `OPENSCA_ALLOWED_ORIGINS` 的写法）；
4. `docs/offline-deployment-checklist.md` 的环境变量表增行。

> **值守则**：`retentionDays=0` 必须能被**验证**——即部署后 `GET /status` 返回 `historyEnabled:false`，且对话后 `copilot_conversation` 表零增长。

---

## 9. 隐私与合规

| 控制点 | 做法 |
| --- | --- |
| 最小化 | 只存对话文本与元数据；不存上下文快照、不存 prompt/响应体（§4.2） |
| 目的限定 | 历史**仅用于用户自身回看**；不用于训练、不用于跨用户分析（§1 非目标） |
| 存储位置 | 与业务数据同库（MySQL，主数据真相源），**不另存 MinIO/文件**，避免脱离备份与删除策略 |
| 到期删除 | `expires_at` + **全局定时清理**（§4.3）；承诺"到期必删"必须有调度器背书 |
| 用户删除权 | 单条删除 + 一键清空（§4.4），并写审计以证明"删过了" |
| 管理员可见性 | 默认不可见（§4.1）；如需开放另行立项 |
| 审计不留内容 | 硬约束（§4.5） |
| 前端残留 | 不写 localStorage（§7） |
| 传输 | 复用现有同源部署 + 令牌走 `Authorization` 头，历史接口无新增跨域需求 |

---

## 10. 实施步骤（按依赖顺序，每步可独立验证）

| 阶段 | 步骤 | 验收 |
| --- | --- | --- |
| P0 收口 | ① 确认 V5 能被 Flyway 正常执行（本地或容器起一次 `spring-api`，查 `flyway_schema_history` 有 V5）；② 把 V5 + 回滚脚本纳入版本控制 | 迁移成功且可回滚 |
| P1 配置 | ③ `application.yml` 增 `opensca.copilot.*`；④ Service 改为 `@Value` 注入，删除 `System.getenv`；⑤ `.env.example` / `docker-compose.yml` / 部署清单同步 | 改 `OPENSCA_COPILOT_RETENTION_DAYS=0` 后 `GET /status` 返回 `historyEnabled:false` |
| P2 后端接线 | ⑥ `CopilotConversationService` 注入 `CopilotService`（或新增 `CopilotConversationController`），打通 §6 的 6 个端点；⑦ `chat` 改为服务端历史真相源（§4.6），`ChatRequest.history` 标记废弃 | 5 个端点手工冒烟通过；越权返回 404 |
| P3 加固 | ⑧ `appendMessage` 加会话上限（G8）；⑨ `@Scheduled` 全局到期清理（G9）；⑩ 清理未使用方法 `listMessagesForClient`（G10） | 单会话超限被拒；过期会话在调度周期内消失 |
| P4 前端 | ⑪ `client.js` 增 4 个会话 API；⑫ `CopilotDrawer` 增历史视图 + `conversationId` 绑定；⑬ `GET /status` 消费 `historyEnabled` | 手动回看/删除/清空可用；关闭历史时入口隐藏 |
| P5 测试 | ⑭ 后端 `CopilotConversationServiceTest`（归属隔离/留存开关/级联删除/上限/到期清理）；⑮ 前端 `CopilotDrawer.test.jsx` 补历史用例；⑯ 全量回归（Java + 前端 + Python） | 见 §11 |
| P6 文档 | ⑰ 把本方案落为审计报告 §11.30（修复 G7 的悬空引用）；⑱ 更新 `CopilotDrawer.jsx` 关于"仅存内存"的注释 | 报告无悬空章节引用 |

---

## 11. 验收标准

**功能**
- [ ] 留存 >0：提问后能在历史列表看到会话，能加载出完整消息、能删除单条、能一键清空。
- [ ] 留存 =0：`GET /status` 返回 `historyEnabled:false`；对话功能正常；`copilot_conversation` / `copilot_message` **零增长**；前端无历史入口。
- [ ] `chat` 传入 `conversationId` 时，历史来自服务端；传入伪造 `history` 字段**不生效**。

**安全（必须逐条断言）**
- [ ] 租户 A 的用户访问租户 B 的会话 id → `404`（不返回 403 以免泄露存在性）。
- [ ] 同租户不同用户的会话 id → `404`。
- [ ] 未认证访问任一 `/conversations/**` → `401`。
- [ ] 审计表中**不存在**任何一条记录含对话正文（按 `action LIKE 'COPILOT%'` 全表检索，断言无 `content` 键）。
- [ ] 前端产物中检索 `localStorage` 相关写入，断言不含对话文本。

**数据**
- [ ] 删除会话后，`copilot_message` 中该 `conversation_id` 的记录数为 0（级联生效）。
- [ ] 到期会话在调度周期内被清理（构造 `expires_at = now() - 1s` 后验证）。
- [ ] 单会话达到上限后不再插入新消息（`message_count` 不再增长）。

**回归**
- [ ] Java 全量 `mvn test` 通过（含既有 Copilot 边界用例）。
- [ ] 前端测试全量通过（含既有 `copilot-open`/`copilot-send` 用例）。
- [ ] Python `pytest` 全量通过（本方案不改 Python，用于确认零回归）。
- [ ] 双租户隔离脚本 `scripts/tenant-isolation-check.ps1` 仍全绿。
- [ ] `scripts/ui-render-check.ps1` 的 Copilot 入口检查仍通过。

> 说明：以上每条都需要**新鲜执行**并附输出，不以"应该没问题"结案。

---

## 12. 风险与待确认决策

### 12.1 待确认（需产品/架构拍板，本方案不自行决定）

| # | 决策点 | 本方案建议 | 影响 |
| --- | --- | --- | --- |
| D-1 | 是否保留 `username` 列 | 保留 | 用户删除后仍可回答"这条历史属于谁" |
| D-2 | 默认留存天数 | 30 天，且必须可配置 | 直接决定合规面与库容量 |
| D-3 | 是否需要改名/置顶/归档 | 不做 | 避免范围蔓延 |
| D-4 | 是否需要管理员查看他人对话 | **不做**，另立项 | 涉及员工隐私与法务，不能顺手放开 |
| D-5 | 是否需要"导出我的对话" | 暂不做 | 导出即产生新的敏感数据外流面 |

### 12.2 风险

| 风险 | 说明 | 缓解 |
| --- | --- | --- |
| 合规口径变更 | 一旦留存即为"员工问答内容"落地，可能触发客户/监管对数据留存的新要求 | 默认值可配置、可一键置 0 关闭、到期必删有调度背书 |
| 调度器缺失导致到期不删 | 若 `@EnableScheduling` 未开或任务异常，承诺的"到期删除"不成立 | 清理任务失败写 `ERROR` 日志；验收项强制覆盖 |
| 半成品被误当已完成 | §3 的代码已在仓库（未跟踪），后来者可能以为功能已上线 | 本方案 + §11.30 明确标注"未接线"，P0/P2 前置 |
| `target/` 误提交 | `spring-api/target/` 当前为未跟踪状态，若被整目录提交会带入构建产物 | 提交前确认 `.gitignore` 覆盖 `target/`，仅提交源码与 SQL |
| 历史文本成为 XSS 载体 | 消息正文由模型生成，渲染时若用 `innerHTML` 可致 XSS | 沿用 React 文本节点渲染（默认转义），禁止 `dangerouslySetInnerHTML` |

---

## 13. 一句话结论

**要留存就必须可控**：本方案给出的形态是"**仅本人可见 + 只存消息文本 + 留存可配可关闭 + 到期必删 + 审计不留内容**"；同时必须正视 §3 的事实——持久化代码已有半成品但**未接线、未提交、无测试、配置未接入**，因此第一步不是新写代码，而是**收口并接线**。
---

## 14. 实施记录（2026-09-17）

本方案已按 §10 的 P0–P6 执行。**完整落地记录、验证证据与 5 处偏差见
`.project/security/opensca-security-code-audit-2026-09-15.md` §11.30**（该节同时修复了代码注释引用的
"§11.30" 悬空引用）。此处只列与本方案的对应关系。

| 设计文档条目 | 落地 |
| --- | --- |
| §4.1 仅本人可见 | `CopilotConversationService` 全部读写限定 `tenant_id` + `user_id`，越权/不存在统一 404 |
| §4.2 数据最小化 | 只存消息文本与会话元数据；`username` 列按 D-1 建议保留 |
| §4.3 留存与到期 | `expires_at` + **新增 `CopilotConversationPurgeJob` 全局兜底清理**（闭合 G9） |
| §4.4 删除与清空 | 级联删除 + 一键清空，均写审计且不含内容 |
| §4.5 审计 | 新增两个动作码，正文永不进审计 |
| §4.6 服务端历史真相源 | `ChatRequest.history` 已移除；前端只传 `conversationId`（闭合 G11） |
| §5 数据模型 | 保留 V5 结构；**新增会话消息上限**（闭合 G8） |
| §6 接口设计 | 实现 4 个会话端点 + `/status` 扩展；**未实现 `POST /conversations`**（见偏差 1） |
| §7 前端设计 | 历史列表/加载续聊/删除/清空；仍不写 localStorage |
| §8 配置与部署 | `application.yml` + `AppProperties` + `.env.example` + `docker-compose.yml` + 部署清单（闭合 G5） |
| §10 P3 | 顺带移除未使用方法 `listMessagesForClient`（闭合 G10） |
| §10 P6 | 本记录 + 报告 §11.30（闭合 G7）；`CopilotDrawer` 的"仅存内存"注释已改 |

**待决策项 D-1 ~ D-5**：本次按方案建议执行（D-1 保留 `username`、D-2 默认 30 天且已可配置、D-3/D-4/D-5 不做）。
其中 **D-4（管理员查看他人对话）仍未开放**，若产品需要，应另立设计。

**验证状态（2026-09-17 二次更新）**：

| 项 | 结果 |
| --- | --- |
| V5 迁移 | ✅ 真实 MySQL 8.4 上 Flyway `now at version v6`；`copilot_conversation` / `copilot_message` 已创建 |
| **写入链路** | ✅ `chat` 建会话并落库（`message_count=2`、标题=首问题 11 字、`expires_at` +30 天）；续聊只传 `conversationId` → `2→4` 条且时序正确；越权/不存在 id → 404；删除 → 204 并级联删消息 |
| **V5 回滚脚本** | ✅ 在临时库中原样执行成功（先删子表再删父表，未触发外键阻塞），二次执行幂等 |

**收尾（2026-09-17 三次更新）**：F-15 已修复（`fastapi_app` 补调 `setup_logging()`；`LOG_LEVEL` 环境变量现真正生效；新增子进程式回归守卫），并**已用日志直接佐证服务端历史注入**：第 1 轮 `消息 2 条`、第 2 轮仅传 `conversationId` 时 `消息 4 条`。详见审计报告 §11.31。

**未完成（不得视为已通过）**：
1. 提示词/回答质量未做人工抽查（不属本设计的验证范围）。