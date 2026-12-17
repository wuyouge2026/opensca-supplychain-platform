# 平台管理四模块只读审计（2026-12-17）

范围：导航「平台管理」四个模块 —— AI 大模型配置 / 审计中心 / 系统设置 / 角色权限。
方法：grep/read 代码 + 只读 SQL（`docker exec opensca-mysql mysql ... SELECT`）+ 只读 GET 实测（admin 登录，127.0.0.1:9000）+ `docker logs opensca-spring-api`（近 2h 无 ERROR，仅 Flyway 8.4 支持未测 WARN）。
未修改任何文件 / 未重启容器 / 未改库。文中 ✅=已验证（代码或实测），⚠️=推断（未直接读到实现）。

## 总览

| 模块 | 页面 | 后端 | 结论 |
|---|---|---|---|
| AI 大模型配置 | web/src/pages/AiDetection.jsx (620行) + components/ModelManagement.jsx (542行) | AiConfigController(/api/system/ai-config*)、ModelAdminController(/api/system/models) | 功能面齐全，但通道 apiKey 掩码回写是一颗真实的数据丢失雷 |
| 审计中心 | web/src/pages/AuditCenter.jsx (211行) | AuditController(/api/audit，仅 ADMIN) | 最薄的一页：过滤器选项与真实动作名大面积错位，无分页、无 detail 列 |
| 系统设置 | web/src/pages/SystemSetting.jsx (1129行) | SystemSettingsController、UserAdminController、LibpackController、RuleHubController | 五个 section 全部对接了真实后端，无孤儿 UI/孤儿 key；自操作按钮禁用不彻底 |
| 角色权限 | web/src/pages/RolePermissions.jsx (260行) | PermissionController(/api/system/permissions) | 三个新权限码都在矩阵里可见可编辑；但 report:export 对人工端点无约束力，CUSTOMER 角色不可管理 |

---

## 一、AI 大模型配置

| 问题 | 证据 | 严重度 | 建议修复 |
|---|---|---|---|
| ✅ 通道 apiKey「*** = 保持原值」只是前端文档口径，后端从未实现：`normalizeChannels` 把提交的 apiKey 字符串原样落库，视图又恒掩码为 `***`。管理员在 JSON 编辑器里改任何通道并保存，都会把库里的通道密钥覆盖成 3 字符串 `***`；反向问题同样存在——未配密钥的通道也显示 `***`，因此「删掉 *** 以清空」永远不可能清空（空值一律回落全局密钥）。通道密钥丢失后 Copilot 走 resolveChannel 回落全局 key，同供应商部署看不出异常，换供应商通道则直接鉴权失败 | AiDetection.jsx:50-52,127（文案承诺）；AiConfigService.java:215（`channel.put("apiKey", textOf(item.get("apiKey")))`）、:259-269（channelView 恒 `***`）、:299-302（空回落全局）；AiDetection.test.jsx:111-135（测试只断言 `***` 被下发，恰好钉死了错误行为） | **P0** | normalizeChannels 读到 apiKey == '***' 时保留库中原通道密钥；channelView 区分「有密钥→***」「无密钥→空」；补 round-trip 测试（保存含 *** 的通道 → 断言存储值不是字面 ***） |
| ✅ 「获取模型列表」支持按通道拉取（后端 `POST /ai-config/models` 接受 channelId），UI 从不发送 channelId，也无法对单个通道做连接测试（test 端点无 channelId 分支）——管理员只能用全局 endpoint/key 验证通道配置 | AiConfigController.java:61-71；AiConfigTestService.java:185-197（listModels 有 channelId 分支）、:74-86（test 无）；AiDetection.jsx:261-282（payload 只有 llm_endpoint/timeout/api_key）；AiDetection.test.jsx:192（断言不发 channelId） | P1 | UI 在通道卡上加「按通道测试/拉取模型」入口，payload 带 channelId |
| ✅ JSON 编辑器 `useEffect` 在 `channels` 引用变化时无条件重放文本，覆盖正在编辑的内容（任何一次成功保存 / 父级 load 都会重置）；且 64KB 上限只有服务端报错，前端无长度预检 | AiDetection.jsx:57-60（`useEffect(() => setText(...), [channels])`）、:102-103（保存成功 setChannels 触发重放）；AiConfigService.java:167-170 | P2 | 编辑中跳过重放（dirty 标记），或改受控 diff；前端加 64KB 预检 |
| ✅ 通道文案「首个 enabled 通道是主通道」没有对应逻辑：后端只按显式 channelId 解析（resolveChannel），Copilot 工具栏默认 channelId 为空 = 全局配置，没有任何「取第一个启用通道」的代码 | AiDetection.jsx:127-128；AiConfigService.java:281-306；useCopilotChat.js:42（DEFAULT_TOOLBAR channelId:''）、:268-274（enabled 过滤）；CopilotService.java:1129-1147 | P2 | 改文案为「勾选 enabled 的通道才会出现在工具栏」，或真实现默认主通道语义 |
| ✅ deepseek 默认端点提示基本正确：前后端默认值一致（`https://api.deepseek.com/v1/chat/completions`），测试端点会做 base URL 归一化（/v1 → 补 /chat/completions）；⚠️ 扫描链路 python 侧 normalize_endpoint 按注释推断一致，未读实现 | AiDetection.jsx:37；AiConfigService.java:321-322；AiConfigTestService.java:321-330；ScanService.java:843-872（全局配置回填扫描任务，含 llm_anonymize_paths 透传） | P3（确认无误） | 无 |
| ✅ `llm_anonymize_paths` 开关语义显示正确：默认 true，默认端点是外部 LLM 时防路径外发；标签「发送前匿名化本地路径」与后端口径一致，显式设 false 的用户保持 false | AiDetection.jsx:522-531；AiConfigService.java:326-328；ScanService.java:870-872 | P3（确认无误） | 无 |
| ✅ 客户端死代码：`getOnnxDownloadUrl`（GET /system/models/artifacts/:v/onnx/download）后端无此路由（全仓 grep 无 onnx/download 处理器），所幸无页面引用；`getTrainingJob` 亦无页面使用（后端端点存在） | client.js:984-993、:959-962；ModelManagement.jsx:30-40（未 import） | P2 | 删除或补齐后端路由 |
| ✅ 测试覆盖（AiDetection.test.jsx 270 行）：掩码渲染、无密钥不下发、新密钥下发、通道预检（重复 id/坏 JSON）、模型列表成功/失败/忙碌态都有；缺口：没有「保存含 *** 的通道后密钥是否被覆盖」的测试（恰是 P0 盲区），无通道级测试连接 | AiDetection.test.jsx:26-270 | P1（补测） | 随 P0 修复补 round-trip 断言 |

## 二、审计中心

| 问题 | 证据 | 严重度 | 建议修复 |
|---|---|---|---|
| ✅ 操作类型下拉 5 个选项中 4 个与真实动作名错位：库里没有 LOGIN/SCAN/CANCEL_SCAN/REVIEW（真实是 AUTH_LOGIN_SUCCESS 69 条、SCAN_CREATED 10、CANCEL_SCAN 1、REVIEW_FINDING 42），只有 SCAN_CALLBACK 匹配。选错 = 空表 + 「暂无审计日志」，管理员会误判为无记录。DB 实测 1757 行 / 74 种动作 | AuditCenter.jsx:117-121；SQL 实测 `SELECT action,COUNT(*) FROM audit_log GROUP BY action`（2026-12-17）；AuditService.java:128-147（action 精确匹配） | **P1（数据正确性主问题）** | 下拉改为动作字典（常量或 DISTINCT action），至少替换为 AUTH_LOGIN_SUCCESS/SCAN_CREATED/CANCEL_SCAN/REVIEW_FINDING |
| ✅ detail_json 全程不可见：后端把 detail（谁改了 AI 配置的哪些字段、角色权限 added/removed、用户角色 before/after）随 AuditDto 下发，页面表格只有 6 列没有 detail，审计「可追责」的核心载荷看不到 | AuditDto.java:6-13；AuditCenter.jsx:65-69,158-165（headers/列定义无 detail）；AuditService.java:130-134（SELECT detail_json） | P1 | 表格加「详情」列（JSON 折叠/展开），导出 CSV 同步加 detail |
| ✅ 无分页 + 导出谎言：页面不传 limit（后端默认 100），永远只见最近 100 条；导出注释宣称「后端单次最多 500 条」，但页面从未请求 500——导出的只是「前 100 条」，且无任何翻页手段看到更早数据 | AuditCenter.jsx:38-42（params 无 limit）、:58-63（导出注释）；AuditController.java:32（defaultValue 100）、AuditService.java:144（cap 500） | P1 | 页面显式 limit=500 + 加载更多/分页控件；导出按钮文案与实际范围一致 |
| ✅ 空表行 `colSpan=7` 但表头只有 6 列 | AuditCenter.jsx:170 vs :158-165 | P2 | 改 6 |
| ✅ 归档表 audit_log_archive 对页面完全不可见（无端点无 UI）；实测 0 行，主表 1757 行（2026-09-16 起），归档靠仓库外脚本 `scripts/ops/archive-audit-log.py`，无保留期策略 | SQL 实测 archive_rows=0；scripts/ops/archive-audit-log.py:35-55；docs/ops/delivery-readiness.md:13 | P2 | 至少在页面/文档标注保留策略与归档入口 |
| ✅ 租户：audit_log 无 tenant_id 列；/api/audit 双门 ADMIN（AuthInterceptor 前缀 + AdminGuard），跨租户泄露被管理员门挡住，但多租户部署里管理员看到的是全租户混合事件流 | SQL 表清单；AuthInterceptor.java:44；AuditController.java:33；AuditService.java:130-133 | P2 | 长期：审计表加 tenant_id（沿用 2026-12-15 audit-production 建议表） |
| ✅ 手动刷新、无 realtime（无轮询/WS）——页面上无任何自动更新；actionColor 映射里的中文 key（'登录'/'扫描'等）永远命不中（动作是英文常量） | AuditCenter.jsx:50-52,73-83 | P3 | 可接受；色彩映射清理 |
| ✅ 测试覆盖：**AuditCenter 无任何测试**（web/src/test 与 src/pages 下 grep 零命中）——四个模块里唯一裸奔的页面 | grep AuditCenter → 无匹配 | P1（补测） | 补 filter 参数、导出范围、空态测试 |

## 三、系统设置（52KB 逐 section 清单）

页面渲染的 5 个 section 与后端键位映射（全部 ✅ 存活，无孤儿 UI）：

| Section | 后端 | 键/端点 |
|---|---|---|
| ① 用户管理摘要卡（前 5 名用户 + 角色 chips + 启用态 + createdAt） | GET /system/users | UserAdminService.list（tenant-scoped） |
| ② 系统配置卡：JWT 密钥（只展示 jwtSecretConfigured，禁改）、Token 有效期、启用审计日志、保存 | GET/PUT /system/settings | 白名单仅 token_hours、audit_log_enabled（SystemSettingsService.java:74-79）；jwtSecretConfigured 来自 env（:117-118） |
| ③ 规则库/特征库更新（3 tab：在线=静态表+按通道立即更新；离线=静态表；更新结果=RuleHub 实时状态+通道 chips） | POST /system/rulehub/update、GET /system/rulehub/status | RuleHubController.java:61-81,89+ |
| ④ 离线库包（libpack）生效状态（声明 vs 磁盘实测、软链诊断） | GET /system/libpack | LibpackController.java:24，AdminGuard 在 LibpackService:48 |
| ⑤ 用户管理弹窗：全量用户表（用户名/显示名/角色多 chips/绑定客户/状态/4 按钮）+ 新建（多角色+绑定客户可选）+ 角色编辑 + 绑定/解绑弹窗 | GET/POST/PUT /system/users、GET /customers | UserAdminController.java:36-78 |

孤儿 key：system_setting 表实测只有 `token_hours`、`audit_log_enabled` 两行（SQL），后端读取键 = UI 键，无孤儿后端键。

| 问题 | 证据 | 严重度 | 建议修复 |
|---|---|---|---|
| ✅ 自操作禁用不彻底：编辑角色按钮对自己的行禁用（P1 一致），但「停用/启用」按钮与绑定弹窗「保存绑定」对自己的行**未禁用**——点击必然 400（后端 P1 规则拒绝自改 enabled/customerId），产生无意义报错与审计噪音；解绑倒是禁了 | SystemSetting.jsx:916（编辑角色 disabled=isSelf）、:922（停用按钮无 disabled）、:1111（解绑 disabled 含 isSelf）、:1116-1124（保存绑定无 isSelf）；UserAdminService.java:299-304（后端拒绝） | P1 | 两个按钮补 `disabled={... || isSelf(u)}` |
| ✅ 租户口径一致（近期修复已闭环）：UI 不发任何 tenant 字段（client.js:1451-1479 payload 无 tenantId）；列表/按 id 读写 SQL 全部 `WHERE tenant_id=?`，跨租户 id 统一 404；客户下拉来自本租户 GET /customers，后端 requireOwnedCustomer 双重校验。UI 无残留跨租户期望 | UserAdminService.java:61-76,284-363,404-424,469-484；SystemSetting.jsx:90-98,142-152 | P3（确认无误） | 无 |
| ✅ 用户表列 vs UserAdminService.list 输出：后端返回 id/username/displayName/role/enabled/tenantId/customerId/createdAt/updatedAt/roles——UI 展示除 tenantId 外全部（tenantId 不展示合理，同租户恒定）；roles 多角色 chips ✅（rolesOfUser 兼容旧单值）；多角色整组提交 ✅；customer 绑定/解绑三态 ✅（customerId 与 clearCustomer 互斥由后端 400，前端按操作拆开） | UserAdminService.java:79-95；SystemSetting.jsx:42-51,864-931；测试 SystemSetting.test.jsx:138-163,273-376 全覆盖 | P3（确认无误） | 无 |
| ✅ 「最后一个管理员」防锁死、DISPLAY_NAME 长度、口令 8 位下限等错误消息都原样回显（测试钉死） | SystemSetting.test.jsx:177-205；UserAdminService.java:344-351 | P3 | 无 |
| ✅ 摘要卡只 slice(0,5)，用户多于 5 时卡片信息截断且无「共 N 人」提示（需点开弹窗看全量） | SystemSetting.jsx:435-436 | P2 | 加总数徽标 |
| ✅ 重置口令用 `window.prompt` 明文输入（不遮蔽、无确认步）；新建用户无「初始即停用」选项（enabled 无法传 false） | SystemSetting.jsx:395-409；createUser payload 无 enabled | P2 | 换密码弹窗（type=password）；创建表单加启用开关 |
| ✅ token_hours 输入清空后 `Number('')=0` 提交 → 400「1-720 之间」原样回显（fail-closed OK，仅体验粗糙） | SystemSetting.jsx:245-261；SystemSettingsService.java:160-167 | P3 | 前端 min/max 预检 |
| ✅ 测试覆盖（SystemSetting.test.jsx 377 行）：白名单键提交、用户创建/角色/绑定/解绑/自操作、libpack 三态、错误回显都很扎实；缺口：rulehub 轮询与 409 分支无测试；摘要卡 slice(0,5) 行为无测试 | SystemSetting.test.jsx:57-377 | P2（补测） | 补轮询与 409 用例 |

## 四、角色权限

✅ 矩阵覆盖核对（SQL `permission` 表 11 行 vs 代码注解）：

| 权限码 | permission 表 | role_permission | @RequirePermission | 矩阵可编辑 |
|---|---|---|---|---|
| finding:review / finding:retest | ✅ | ADMIN+USER | FindingController 4 处 | ✅ |
| remediation:draft | ✅ | ADMIN+USER | RemediationDraftController 3 处 + AiController 1 处 | ✅ |
| remediation:manage | ✅（V32） | ADMIN+USER | RemediationPlanController 3 处 | ✅ |
| checklist:manage | ✅（V33） | ADMIN+USER | ChecklistAssessmentController 15 处 | ✅ |
| report:export | ✅（V30） | ADMIN+USER | **无注解**（仅 CopilotActionRegistry.java:393 动作级） | ✅（但见下） |
| scan:create / scan:cancel | ✅ | ADMIN+USER | ScanController 5 处 | ✅ |
| project:edit / asset:edit | ✅ | ADMIN+USER | Project/AssetController 4 处 | ✅ |
| portal:view | ✅（V28） | 仅 CUSTOMER | PortalController 5 处 | ❌ 不在矩阵 |

| 问题 | 证据 | 严重度 | 建议修复 |
|---|---|---|---|
| ✅ 三个新权限码（remediation:manage、checklist:manage、report:export）在矩阵里可见、可编辑、覆盖式保存保真（含停用项不丢）——与迁移/授权 SQL 一致 | live GET /api/system/permissions（catalog 11 项，USER grants 10 项）；V32__remediation_plan.sql:73-79、V33:23-29、V30:21-27；RolePermissions.jsx:123-126 | P3（确认无误） | 无 |
| ✅ report:export 矩阵「有勾选无约束力」：人工报告端点（GET /reports/:id/download、POST /projects/{id}/reports、POST .../composite）全都没有 @RequirePermission("report:export")，只有 Copilot report.generate 动作受它约束。管理员在矩阵里取消 USER 的 report:export，人工下载/生成报告仍然放行——矩阵对该码的管控是假的 | ReportController.java:23-35（无注解）；ReportGenerationController.java:35、ReportCompositeController.java:37（无注解）；CopilotActionRegistry.java:393；docs/superpowers/specs/2026-12-15-audit-backend-flow.md:119（自述有意为之） | **P1** | 要么给三个报告端点补注解（推荐，语义对齐），要么在矩阵行 description 里写明「仅约束 Copilot 动作」 |
| ✅ CUSTOMER 角色不在矩阵：后端 save 只接受 ADMIN/USER（400 拒绝 CUSTOMER），UI 也只渲染两列——一致，但 grants.CUSTOMER（portal:view）与 CUSTOMER 角色的授权在 UI 完全不可见不可管理 | PermissionAdminService.java:39（ROLES={ADMIN,USER}）、:110-116；RolePermissions.jsx:39-40；live grants.CUSTOMER=["portal:view"] | P1 | 矩阵加只读 CUSTOMER 列（或后续开放编辑），至少展示 portal:view 归属 |
| ✅ 前端按钮 gating 与矩阵覆盖差：usePermissions().has 只 guard 了 7 个码（asset:edit、scan:create、project:edit、remediation:draft、remediation:manage、finding:review、finding:retest）；**checklist:manage 前端零使用**（grep 无命中）——无该权限的 USER 在评估中心看到全部可点按钮，点了 403；report:export 同样无前端 guard（EvidenceCenter 只在死代码 access.ts 里映射） | grep has\(... → 11 处（pages 7 处）；checklist:manage → 0；页内说明也自认只覆盖三类入口（RolePermissions.jsx:163-166） | P1 | AssessmentCenter/ChecklistFillTab 按 has('checklist:manage') 收敛按钮 |
| ✅ 页面门禁 fail-closed 正确：路由只要求登录（registry.jsx:146），非管理员直开 URL → 后端双门 403（AuthInterceptor:49 前缀 + PermissionController:66 方法内 AdminGuard）→ 页面 ErrorBanner；不过 403 与其他错误混在同一 banner，无「需要管理员」专项提示（对比 AiDetection 有专项） | RolePermissions.jsx:68-80,169 | P2 | 403 分支专项提示，与 AI 配置页对齐 |
| ✅ 死代码误导：web/src/access/access.ts（accessibleRoutes）与 access/roles.ts（admin/auditor/analyst/viewer）全仓无引用；Permission 枚举里 13 个码（finding:accept、project:view、project:delete、scan:view、finding:view、report:view、asset:view、sbom:view/upload、supplier:view、compliance:view、audit:view、user:manage、system:admin）在 permission 表里不存在——两套权限口径并存，容易让后人拿错 | access.ts:15-35、roles.ts:3-53、permissions.ts:1-25；grep accessibleRoutes/Roles[ → 仅自定义；SQL permission 表 11 行 | P2 | 删除或标注 legacy；枚举对齐 DB |
| ✅ module 分组标签只收录 5 个模块（finding/remediation/scan/project/asset），checklist/report/portal 分组标题直接显示英文短码（fallback 兜底不至空白） | RolePermissions.jsx:46-56 | P3 | 补 MODULE_LABELS 三项 |
| ✅ 测试覆盖（RolePermissions.test.jsx 168 行）：分组渲染、ADMIN 只读、覆盖式 payload（含停用项）、加载失败禁存——口径钉得很死；缺口：无「非管理员 403」用例、无 CUSTOMER 列缺失断言 | RolePermissions.test.jsx:44-168 | P2（补测） | 补 403 用例 |

## 五、测试覆盖总表

| 页面 | 测试文件 | 断言要点 | 主要缺口 |
|---|---|---|---|
| AiDetection.jsx | ✅ web/src/test/AiDetection.test.jsx（270 行） | 掩码渲染、密钥只写不下发、403 提示、通道预检、模型列表成功/失败/忙碌 | *** 回写覆盖（P0 盲区）、通道级测试连接 |
| AuditCenter.jsx | ❌ 无 | — | 全部（过滤器错位本可被最小测试抓住） |
| SystemSetting.jsx | ✅ web/src/test/SystemSetting.test.jsx（377 行） | 白名单键、用户 CRUD/绑定/自操作、libpack 三态、错误回显 | rulehub 轮询/409、摘要卡截断 |
| RolePermissions.jsx | ✅ web/src/test/RolePermissions.test.jsx（168 行） | 覆盖式保存、停用项保留、ADMIN 只读、加载失败禁存 | 403 专项提示、CUSTOMER 列 |

---

## 六、合并优先级修复清单

**P0（立即）**
1. 模型通道 apiKey 掩码回写覆盖：`AiConfigService.normalizeChannels` 把 `***` 当新密钥落库（AiConfigService.java:215 + channelView:266）。修法：apiKey=='***' → 保留原值；视图区分有/无密钥；补 round-trip 测试。这是唯一的真实数据丢失/安全回归点。

**P1（本周）**
2. 审计中心过滤器对齐真实动作名（AUTH_LOGIN_SUCCESS/SCAN_CREATED/CANCEL_SCAN/REVIEW_FINDING），表格+导出加 detail 列，limit 显式 500 并补分页/加载更多；顺带修 colSpan=7。（AuditCenter.jsx）
3. report:export 管控诚实化：给 GET /reports/{id}/download、POST /projects/{id}/reports、POST /composite 补 @RequirePermission("report:export")，或在矩阵 description 声明「仅 Copilot 动作」；矩阵补 CUSTOMER 只读列展示 portal:view。
4. 前端权限 guard 补齐 checklist:manage（AssessmentCenter 等页），与矩阵口径一致，消除「看得到点不得」。
5. 系统设置自操作按钮禁用对齐后端 P1 规则（停用/启用、绑定弹窗保存对自己的行 disabled）。
6. AI 通道 UI 补 channelId 拉取模型/测试连接入口（后端已支持）；修正「首个 enabled 通道是主通道」文案。
7. 新增 AuditCenter.test.jsx（过滤器参数、导出范围、空态）。

**P2（排期）**
8. 删除/接通死代码：client.js getOnnxDownloadUrl（后端无路由）、getTrainingJob；access/access.ts + access/roles.ts + Permission 枚举孤儿码清理。
9. 审计 archive 可见性：页面/文档标注 audit_log_archive 保留策略与 0 行现状；长期按 2026-12-15 audit-production 建议加 tenant_id 与导出端点。
10. 用户摘要卡加总数；重置口令换遮蔽弹窗；通道 JSON 编辑器 dirty 保护 + 64KB 预检；RolePermissions 403 专项提示。

**P3（可选）**
11. actionColor 中文 key 清理；MODULE_LABELS 补 checklist/report/portal；token_hours 前端预检；audit_log tenant_id（随 P2-9）。

## 验证方式备注

- SQL（只读）：permission 11 行、role_permission ADMIN/USER=10、CUSTOMER=1；audit_log 1757 行/74 动作（2026-09-16~12-17）；audit_log_archive=0；system_setting 2 行；sys_user 7 人全部 tenant 1 且 role 列与 sys_user_role 一致。
- GET 实测（admin token）：/api/auth/me（permissions 11 项=ADMIN 展开）、/api/system/permissions（catalog/grants）、/api/system/ai-config（model_channels=[]，llm_endpoint=内网网关 base URL，hasLlmApiKey=true）、/api/system/settings、/api/audit?limit=3（createdAt 为 UTC ISO，前端 toLocale 正确本地化）、无效 token 401。
- docker logs opensca-spring-api 近 2h：无 ERROR/Exception。

---

## P0 修复：通道密钥掩码回写（2026-12-17）

对应「六、合并优先级修复清单」P0-1（上文表格第 22 行）。修复提交于 master，后端 + 前端 + 测试三处同步落地。

### 根因

`AiConfigService.normalizeChannels`（原 `:215`）把提交 JSON 里的 `apiKey` 字符串原样落库：
前端按页面文案（`AiDetection.jsx` 「列表里显示的 *** 表示保持原值」）把掩码 `***` 原样回传，
后端却把它当作**新密钥**写入 `system_config`。于是管理员只要在通道 JSON 编辑器里改任何字段并保存，
该通道的真实密钥就被三个字符 `***` 覆盖——纯数据丢失。受害链路：
`CopilotService → AiConfigService.resolveChannel`（`AiConfigService.java:299-302`）取到字面 `***` 去做
`Bearer ***` 鉴权；同供应商回落全局密钥的部署看不出异常，换供应商的通道直接 401。
反向问题同源：`channelView` 恒掩码 `***`，「未配置」与「已配置」在视图里不可区分，
「删掉 *** 以清空」永远不可能清空。

旧测试 `AiDetection.test.jsx`「保存通道时把 model_channels 下发给 updateAiConfig」只断言掩码被
原样下发，恰好把这条错误行为钉死；后端 `AiConfig*Test` 对更新路径的 apiKey 落库值零断言，形成盲区。

### 修复

1. **写入侧**（`AiConfigService.java`）：`normalizeChannels(Object raw, List<Map<String,Object>> existing)`
   增加「已存通道按 id 建索引」步骤；提交的 apiKey 经 trim 后若 `equals("***")`：
   - 同 id 已存密钥非空 → 还原已存明文（密钥明文绝不回显，只进不出）；
   - 无已存密钥（新通道 / 原值为空）→ 按空处理（调用方回落全局密钥）。
   明文（含空串 = 显式清除）语义不变，照常替换。掩码常量收敛为 `AiConfigService.KEY_MASK`。
2. **读取侧**：`channelView` 由恒掩码改为状态位——有密钥 `apiKey:"***"` + `hasKey:true`，
   无密钥 `apiKey:""` + `hasKey:false`。真实密钥依旧不出后端。
3. **前端**（`AiDetection.jsx`，copy 级）：通道卡按 `hasKey` 渲染每通道
   「已配置密钥 / 未配置密钥」Chip；文案改为「*** 表示保持已存密钥，输入新明文即更换，
   写空即清除（回落全局密钥）」，并删去无对应实现的「首个 enabled 通道是主通道」说法。
   发送路径本就把编辑器解析结果原样下发（`handleSaveChannels`），未改动的通道自然回传 `***`，
   与后端新语义对齐，无需改协议。
4. **钉死错误行为的测试**：`AiDetection.test.jsx` 掩码视图用例补注说明（该用例此前只断言
   掩码下发，恰好钉死错误行为；修复后视图契约由本用例锁死，写入契约由后端 round-trip 锁死）。

### 已知取舍 / 残留

- 真实密钥恰好等于字面 `***` 无法表达（保存即被当作「保持原值」）——与视图掩码语义一致，可接受。
- 修复**上线前**已被写坏（库里已是字面 `***`）的通道无法自愈：掩码还原读到「已存密钥 `***`」
  会原样保留。这类通道需管理员重新录入一次真实密钥。`resolveChannel` 的遗留 `***` 值不在此修复
  范围内做运行时剥离（避免掩盖数据损坏；明文密钥恰好为 `***` 的概率可忽略）。

### 测试证据（TDD：先红后绿）

RED（`mvn -Dtest=AiConfigModelChannelsTest test`，修复前）：4 个新用例全部按预期失败——
`updateWithMaskedApiKeyKeepsStoredKeyForExistingChannel` expected `sk-real-secret` but was `***`；
`updateWithMaskedApiKeyForNewChannelStoresEmpty` expected `<>` but was `<***>`；
`channelViewExposesHasKeyStatusAndMasksPlaintext` hasKey expected `<true>` but was `<null>`；
`resolveChannelStillReturnsRealKeyAfterMaskedRoundTripEdit` 存储值 expected `sk-channel-live` but was `***`。

GREEN + 全量门禁（修复后）：

| 门禁 | 结果 |
|---|---|
| `mvn -B -ntp test`（全量） | **Tests run: 1072, Failures: 0, Errors: 0, Skipped: 4**（4 skip 为既有 Docker/Libpack 环境跳过），BUILD SUCCESS |
| 新增 round-trip 用例（`AiConfigModelChannelsTest`，共 20） | 20/20 通过：***保留原值 / 明文替换 / 无存量置空 / hasKey 视图位 / 掩码 round-trip 后 resolveChannel 仍返回真实密钥（mock putMap 真实合并落库，覆盖 Copilot 受害链路） |
| `npx vitest run src/test/AiDetection.test.jsx` | 14/14 通过（新增「通道按 hasKey 显示 已配置/未配置密钥」用例） |
| `npm run typecheck` | 通过 |
| `npm run build` | ✓ built in 31.52s（首次失败为 esbuild 临时目录 ACL，非代码问题；以任务指定 TMP 重跑通过） |

范围：仅 `AiConfigService.java`、`AiConfigModelChannelsTest.java`、`AiDetection.jsx`、`AiDetection.test.jsx` 及本文档；
未触碰其他模块，未重建 docker / 重启服务（部署由用户执行）。
