# 模型目录与自定义规则目录可选清单 + 自定义规则断链修复

- 日期：2026-12-17
- 范围：`spring-api/` + `web/`（**未触碰** `opensca_scanner/`——扫描器侧早已按 `req.custom_rules_path` 消费，断链在 Spring 侧）
- 基线：后端 `mvn -B -ntp test` 1072 run / 0 failures / 4 skipped；前端 78 文件 / 665 tests / 0 failures

## 1. 断链复盘（为什么 custom_rules_path 三个月没生效）

```
Scan.jsx customRulesDir
  ├─ JSON 直传通道：createObjectScan → POST /scans（JSON 体，custom_rules_path）
  │    └─ Spring CreateObjectScanRequest 没有 custom_rules_path 字段 → Jackson 绑定时静默丢弃
  ├─ multipart 回退通道：submitScan → POST /scans（multipart）
  │    └─ ScanController#create 没有 customRulesPath @RequestParam → 值根本不在绑定面里
  └─ 旧接口 payload（buildScanRequest）：snake_case custom_rules_path → 直连 Python 旧服务
       └─ （该通道是历史遗留的旧 API，与新链无关）

ScanService → ScannerClient.ScannerTaskRequest：record 没有 custom_rules_path 字段
  └─ multipart POST /scans（Spring → fastapi）请求体不含该字段

fastapi_app.py:801  custom_rules_path=req.custom_rules_path  → 永远收到 ""
```

三处断点全部在 Spring 侧。修复后链路：

```
Scan.jsx customRulesDir
  ├─ JSON：customRulesPath（camelCase）→ CreateObjectScanRequest.customRulesPath
  ├─ multipart：customRulesPath 参数 → CreateScanRequest.customRulesPath
  └─ 两者 → createAndDispatch(customRulesPath)（空白归一为空串）
       → dispatch_json.customRulesPath 落库（复测沿用同一目录）
       → ScannerTaskRequest.custom_rules_path（ai_model_path 之后）
       → fastapi_app.py req.custom_rules_path（扫描器侧零改动）
```

### 字段名映射（重要）

| 层 | 字段名 | 说明 |
|---|---|---|
| multipart `POST /scans`（浏览器 → Spring） | `customRulesPath` | `@RequestParam(required=false, defaultValue="")` |
| JSON `POST /scans`（浏览器 → Spring） | `customRulesPath` | `CreateObjectScanRequest` 新增字段；**该 record 族是 camelCase**（见 dastUrl/iastPath 等既有字段），此前前端误发 `custom_rules_path` 没有字段接 |
| Spring → 扫描器（`ScannerTaskRequest`） | `custom_rules_path` | snake_case，与 scanner 侧 pydantic schema 一致；Spring 转换层负责两种风格之间的翻译，前端不直接发 snake_case |
| `dispatch_json` 落库 | `customRulesPath` | 复测沿用；空值不写键（缺省键语义 = 未指定） |
| 旧接口 payload（`buildScanRequest`，直连 Python 旧服务） | `custom_rules_path` | 历史通道原样保留（该通道不受 Spring record 约束，行为不变） |

## 2. 后端变更

### 2.1 GET /api/system/ai-models（新增，ADMIN）

- 扫描模型根目录 `OPENSCA_AI_MODELS_ROOT`（缺省 `/models`，与 `OPENSCA_LIBPACK_ROOT` 同款 `System.getenv().getOrDefault` 读法）；
- 目录资格：含 `config.json`（HF/BERT 系本地模型目录的充分标记）；返回 `{root, items:[{name, path, hasConfig, sizeBytes}]}` 按 name 排序；
- 容错：根不存在/是文件/枚举失败 → `{root, items:[]}`，**绝不 500**；
- 安全：只读列举一层子目录，不读模型文件本体；`AdminGuard.requireAdmin()`（与 ai-config 端点同判权族）。

### 2.2 /api/system/custom-rule-dirs（新增，ADMIN）

- `GET`：列表 = 注册表 ∪ 自动发现。规则根 `OPENSCA_CUSTOM_RULES_ROOT`（缺省 `/app/data/custom-rules`）下含 ≥1 个 `.yaml/.yml/.json` 文件的子目录算 auto；返回 `{root, items:[{name, path, ruleFiles, source}]}`（source = registry | auto），注册表项也带实测 ruleFiles（目录被删后显示 0，给管理员失效信号）；同名路径注册表优先不重复展示；按 name 排序。
- `POST` body `{path}`：手动添加。校验：非空、不含 `..`、绝对路径（`Path.isAbsolute()`，服务在容器内按 POSIX 路径语义运行）、目录存在、含 ≥1 规则文件；持久化到扫描服务 `system_config` 键 `ai.scan.custom_rule_dirs`（JSON 数组，LinkedHashSet 去重保序，上限 50）；重复添加幂等 `added=false`。
- `DELETE` body `{path}`：只从持久化注册表移除；不在注册表 → `removed=false`（auto 目录无需移除）；同样过 `..`/绝对路径校验。
- 容错：配置存储读取失败 → 本次仅展示 auto（log.warn），列表不挂。
- 审计：本批三端点都是管理员配置读/登记类操作，动作走 `system_config` 域；v1 未新增审计动作码（读写不落业务数据），与 `LibpackService`（同类只读管理接口）口径一致。

### 2.3 断链修复（Spring 侧）

- `ScannerClient.ScannerTaskRequest` 新增 `custom_rules_path`（紧邻 `ai_model_path`，注释说明断链背景）；
- `ScanController.CreateScanRequest` / `CreateObjectScanRequest` 新增 `customRulesPath` 字段 + 两个兼容构造器（17 参/9 参、18 参旧形态全部保留，既有调用方零改动）；multipart `create` 新增 `@RequestParam(required=false, defaultValue="") String customRulesPath`；
- `ScanService.createAndDispatch` 新增参数（置于 scanScope 与 source 之间），入口处 `strip()` 归一：**空白/null → 空串透传（不是 null）**——scanner 侧按字符串字段消费，null 语义未定义；不注入任何"注册表默认值"魔法（spec 明确 keep explicit）；
- `persistDispatchConfig` 落库 `customRulesPath`（空值不写键，与 dastUrl 等 R-20 口径一致）；`createRetestTask` 还原 `dispatch.get("customRulesPath")`——复测沿用原任务规则目录（复测结论只在规则口径一致时成立）；
- Copilot `scan.create.upload`/repo 通道 v1 不接入（传空串）。

## 3. 前端变更

### 3.1 AiDetection.jsx（AI 模型路径）

- TextField → **freeSolo Autocomplete**：挂载时拉 `GET /api/system/ai-models`，`items[].path` 作候选；手动输入新路径能力保留（freeSolo = 手动添加，即需求原文）；
- 输入框内嵌「刷新模型目录」小按钮（`ai-models-refresh`），手动重拉；
- 一行提示「已发现 N 个模型目录；可手动输入新路径」（`ai-models-hint`）；拉取失败 → N=0，不阻塞保存流程；
- 保存流程零改动：值照常落 `ai_model_path`。

### 3.2 Scan.jsx（自定义规则目录）

- 高级配置 TextField → **freeSolo Autocomplete**（`custom-rules-autocomplete`）：选项 = GET `/api/system/custom-rule-dirs`，下拉项显示 `名称 (N 个规则文件)` + source 徽标；`getOptionLabel` 返回原始路径（选中/回填后输入框是可直接提交的容器路径）；freeSolo 手输保留；
- 提示行（`custom-rules-hint`）：「留空=仅使用内置规则与 RuleHub 分发的规则库；可下拉选择已登记/已发现的目录，或手动输入新路径」；
- **「管理规则目录」**（`manage-rule-dirs-open`，**仅 `usePermissions().isAdmin`** 渲染，fail-closed）：对话框列出合并清单（registry/auto 徽标；仅 registry 项有移除按钮）、添加输入框（POST `{path}`）与移除按钮（DELETE `{path}`）；操作成功后刷新清单；
- 提交链路：JSON 直传/选择已上传制品两处 `createObjectScan` 载荷加 `customRulesPath`（camelCase，undefined 时不发 = 不指定）；multipart 回退 `upload.append('customRulesPath', customRulesDir || '')`（参数名与后端 `@RequestParam` 逐字一致）。

### 3.3 client.js

新增 `listAiModelDirectories` / `listCustomRuleDirectories` / `addCustomRuleDirectory` / `removeCustomRuleDirectory`；`createObjectScan` 注释补字段名映射说明。

## 4. 安全说明

- 两个发现端点均 `AdminGuard.requireAdmin()`（非管理员 403，测试锁定）；
- 目录列举只读固定根的一层子目录；手动添加/移除共享 `safePath` 门：拒绝 `..`、要求绝对路径（容器路径语义），配合 ADMIN-only 判权不构成任意目录遍历通道；
- 注册表持久化经 `ScannerBusinessClient`（内部凭据通道，与 AI 配置/模型通道同一条），不直接开数据库写面；
- 前端管理入口 `isAdmin` fail-closed：`/auth/me` 失败或非 ADMIN 一律不渲染（点击 403 的按钮不存在）。

## 5. 测试与验证

### 5.1 后端（新增 34 个用例 + 2 个序列化回归）

- `AiModelDirectoryServiceTest`（6）：根缺失→空清单；根是文件；config.json 资格+体积；无 config.json 不入选（含根级散文件忽略）；多目录按 name 排序；非管理员拒绝。
- `CustomRuleDirectoryServiceTest`（16）：根缺失时注册表可见；规则文件计数（yaml+yml，空目录/散 json 排除）；合并去重注册表优先+排序；坏注册表数据降级；添加持久化（捕获 putMap payload）；重复幂等不写存储；`..` 拒绝；相对路径拒绝；目录不存在拒绝；无规则文件拒绝；满 50 拒绝；移除持久化；移除不在注册表项（不写存储）；移除 `..` 拒绝；配置存储故障降级；非管理员拒绝。
- `ScanServiceCustomRulesPathTest`（8）：JSON 入口透传；空白→空串（非 null）；缺省空串；multipart 入口（MockMultipartFile 走真实 createTask 前置）透传；multipart 空白→空串；复测沿用原任务目录（真实 JsonSupport 走 readMap/write）；dispatch_json 落库含 customRulesPath；空值不写键。
- `ScanControllerCustomRulesPathTest`（4）：multipart 参数绑定（含缺省空串）；JSON 字段绑定（含缺省空串）。
- `ScannerClientTest` 追加（2）：`"custom_rules_path":"/app/data/custom-rules/team"` 与 `"custom_rules_path":""` 都出现在发出的 JSON body（MockRestServiceServer 断言）。
- 既有测试适配：`ScanControllerEngineSelectionTest.createWith` 补新参数（值为空串）；`ScannerClientTest.sampleRequest` 补新字段（缺省空串）。

**全量**：`mvn -B -ntp test`（JAVA_HOME=jdk-21.0.13.1+2，TMP=spring-api/target/tmp）→ `Tests run: 1120, Failures: 0, Errors: 0, Skipped: 4`（BUILD SUCCESS；本轮新增 36 个用例，其余为基线与近期提交既有）。

### 5.2 前端（新增 12 个用例）

- `AiModelDirectoryPicker.test.jsx`（6）：挂载拉取+选项渲染（完整路径候选）；「已发现 N 个」提示；拉取失败不阻塞保存（0 个目录 + ai_model_path 照常下发）；freeSolo 手输路径原样进 ai_model_path；刷新按钮重拉；下拉选中落值。
- `ScanCustomRulesDirs.test.jsx`（6）：下拉候选（含规则文件数文案）+ 选中落值；留空提示；freeSolo 手输进 JSON 载荷 customRulesPath；multipart FormData 带 customRulesPath 参数；管理对话框（ADMIN 可开、source 徽标、添加 POST、移除 DELETE）；非管理员不渲染入口。
- 既有 `AiDetection.test.jsx` 适配：页面新增第二个 combobox 后，模型名称下拉的查询 scope 到 LLM 卡片（`within`），断言不变。

**全量**：`npx vitest run` → 80 文件 / 677 tests / 0 failures（本轮新增 12 个用例，其余为基线与近期提交既有）；`npm run typecheck`（exit 0）/ `npm run lint`（0 errors；7 条既有 warning，全部位于本次未触碰的文件）/ `npm run build`（exit 0；本机需 TMP=spring-api\target\tmp 绕开用户 Temp 的 esbuild 文件锁，与后端门禁同款约定）全部通过。

## 6. 边界与不做的事

- **不做默认值魔法**：`customRulesPath` 空白一律空串透传；注册表"恰好一条"也不自动注入（spec 明确 keep explicit）。
- 仓库扫描（CreateRepoScanRequest）与 Copilot 上传/仓库提案 v1 不接入自定义规则目录。
- 模型目录发现不做递归子目录（bind mount 的模型根一层即模型目录）；规则目录计数一层即可（规则文件平铺是现有约定）。
- Docker/容器侧未动（`OPENSCA_AI_MODELS_ROOT` / `OPENSCA_CUSTOM_RULES_ROOT` 需在部署侧按需注入；缺省值与容器内挂载约定一致，不注入也能工作）。
