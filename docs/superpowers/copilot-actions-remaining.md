
# Copilot 写动作——残余事项清单

来源：第二阶段最终全分支评审 + 两个阶段的 ledger deferred minors。
已由最终评审 triage 为「可安全遗留」，本文档把它们排成可执行的批次。

## 批次 A：安全小补丁（低风险、小改动，建议先做）

| # | 事项 | 文件 | 改法 | 风险 |
|---|---|---|---|---|
| A1 | `/api/audit` 缺服务层 AdminGuard（第一阶段 C1 同根因，审计是同类绕过里最值得兜底的目标） | AuditController | `AdminGuard.requireAdmin()` | 无 |
| A2 | `confirm` 不对 `action_id` 做注册表校验——v2 加第二个动作时会被同一路径执行 | CopilotActionService.confirm | `find(actionId) != null` 否则 409 | 无 |
| A3 | 审计动作常量写在控制器/服务里而非集中在 `AuditService` | 多处 | 抽常量到 `AuditService` | 无 |
| A4 | `AuditController` 的 GET 没有 `@RequirePermission` 覆盖测试兜底（反射扫描只认写方法） | PermissionAnnotationCoverageTest | 把 `AuditController` 加进被监视清单（GET 也要求显式豁免或注解） | 无 |

## 批次 B：可观测性与一致性（中）

| # | 事项 | 改法 |
|---|---|---|
| B1 | `finding_review` 的 AI 来源只在 audit_log（审计可被关掉） | `comment` 加固定前缀 `[AI提案]` 或加 `source` 列 |
| B2 | 被拒动作载荷的 WARN/审计只区分两种原因，不落 args | 已落 agent+actionId；可补 preview 长度 |
| B3 | `IllegalStateException` 捕获过宽 | 引入专用异常（NoTenantException） |
| B4 | `pending()` 截断 20 且无 hasMore | 返回 `hasMore` 标志 |
| B5 | `proposalAnswer` 用模型关键词指代项目，且 javadoc 过期 | 用冻结的 projectName，javadoc 同步 |

## 批次 C：体验补全（大，按需排期）

| # | 事项 | 说明 |
|---|---|---|
| C1 | v2 动作：`finding.retest`、`remediation.createDraft`、`scan.start` | 需 per-action executor + registry 扩展 |
| C2 | 卡片倒计时（§5.6 提到过） | 现在是静态提示 + 点击时校验 |
| C3 | 确认后往会话历史写 assistant 记录（设计 #4 修正案） | 需处理历史关闭/消息上限两分支 |
| C4 | 全页面按钮权限收敛（当前只覆盖风险复核/复测/发起扫描/草稿） | 已有 `usePermissions`，逐页接 |
| C5 | 标准 RBAC 迁移（`sys_user_role` 为主的身份源） | 独立项目 |

## 已知环境缺陷（不在代码库内）

- E2：LLM 网关对 `/v1/chat/completions` 返回 404（`Qwen3.8-27B` 模型名或路径不匹配）——
  上线前必须配对，否则 Copilot 对话整体 502
- `getServletPath()` 依赖缺省 servlet 映射（改 DispatcherServlet 映射会让前缀规则静默失配）
- `CustomerController` 5 个写端点未纳入权限模型（v1 范围决定）
