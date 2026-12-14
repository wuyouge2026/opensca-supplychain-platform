# 扫描引擎可勾选（per-engine selection）— 前端实施报告

日期：2026-12-14
范围：`web/`（仅前端；未改后端 / scanner，未改 `web/src/constants/toolInventory.js`）
契约来源：`docs/superpowers/specs/2026-12-14-per-engine-selection-design.md`
（缺省 / null = 全跑；`[]` = 400；未知引擎名 = 400 并列合法值）

结论：新建扫描表单新增「扫描引擎」勾选区（8 项，默认全勾），勾选结果进入全部三个提交
通道；空选在前端被拦下并给出可读原因，不产生任何后端请求。既有 13 个检测开关行为未变。

---

## 一、改了什么

| 文件 | 改动 |
|---|---|
| `web/src/pages/Scan.jsx` | 新增 `scanEngines`（8 项，`Scan.jsx:44`）与 `ALL_ENGINE_KEYS`（`:55`）；新增「扫描引擎」卡片（`:380`）与勾选状态 `selectedEngines`（`:100`，初值 = 全 8 项）；切换处理器 `handleEngineToggle`（`:143`）；提交前空选拦截（`:155`）；三条提交通道各自带上勾选；重置按钮恢复全选 |
| `web/src/api/client.js` | `buildScanRequest()` 输出 `enabled_engines`（`:268`）；缺省为 `undefined`，JSON 序列化时字段消失 = 「全部引擎跑」，与老调用方一致 |
| `web/src/test/ScanEngines.test.jsx` | 新增 6 条用例（见第四节） |

### 8 个引擎（键名与 scanner 的 stage 注册表逐字一致）

```
trivy / semgrep / depreach / osvscanner / provenance / code_clone / dast / zizmor
```

文案与说明（`Scan.jsx:44-53`）：

| key | 界面文案 | 副说明 |
|---|---|---|
| `trivy` | Trivy（依赖/容器漏洞） | 核心引擎，原来必跑 |
| `semgrep` | Semgrep（代码规则） | 核心引擎，原来必跑 |
| `depreach` | 可达性分析（DepReach） | 核心引擎，原来必跑 |
| `osvscanner` | OSV 漏洞库 | 核心引擎，原来必跑 |
| `provenance` | 构建溯源（SLSA/in-toto） | 另需开启「来源证明检查」 |
| `code_clone` | 代码克隆检测（scancode/MinHash） | 另需开启「代码克隆检测」 |
| `dast` | DAST 动态扫描 | 需目标地址，常无结果 |
| `zizmor` | zizmor（GitHub Actions 审计） | 仅在含 workflow 文件时有结果 |

**未加入**：`guarddog`（无 Stage，未接入编排，仍由「恶意包检测」开关控制）、
`builtin-rules`、`sbom`、`auto-fix`（都不是扫描引擎）。测试里显式断言 picker 内
不出现 `guarddog` 与「恶意包检测」字样，防止后来者"顺手补齐"。

---

## 二、提交的载荷形状（逐通道）

Scan 页面有三条提交通道，字段名按**后端真正接受的名字**发（不是把 scanner 的
`enabled_engines` 直接拍在 Spring 上——Spring 会忽略不认识的参数/属性，那正是
"界面勾了但不生效"的静默失败；scanner 侧字段名由 Spring 转写，见
`ScannerClient.ScannerTaskRequest.enabled_engines`）。

### 1. 直传通道（选文件后走 `uploadFileDirect` → `createObjectScan`，JSON 体）

`ScanController.CreateObjectScanRequest` 的字段名是 **camelCase `enabledEngines`**（数组）：

```json
{
  "projectId": 12,
  "projectName": "demo",
  "inputObjectKey": "scans/2026/.../demo.zip",
  "sourceObjectName": "demo.zip",
  "formats": "html,json",
  "reportTemplate": "default",
  "enableAi": false,
  "enabledEngines": ["trivy", "semgrep", "depreach", "osvscanner", "provenance", "code_clone", "dast", "zizmor"],
  "flags": { "cnVuln": true, "malicious": true, "sourceRisk": true, "versionPolicy": true,
             "licenseCheck": true, "secretScan": false, "provenanceCheck": false,
             "codeClone": false, "containerCheck": false, "lifecycleCheck": false,
             "activityCheck": false, "cicdCheck": false, "misconfig": false }
}
```

### 2. multipart 通道（直传失败回退 `submitScan(FormData)`）

后端规范形态是**重复参数**（`ScanController` javadoc 明确选型，逗号拼接只是兼容）：

```
enabledEngines=trivy&enabledEngines=semgrep&...&enabledEngines=zizmor
```

### 3. 旧版 snake_case 通道（`buildScanRequest` → `submitScan`，未选文件 / 按项目路径扫）

沿用该载荷的 snake_case 命名，字段为 **`enabled_engines`**（与 scanner 公开请求模型同名）：

```json
{ "project_path": "/path/to/project", "enabled_engines": ["trivy", "...", "zizmor"], "...": "..." }
```

三个通道始终**显式**发送当前勾选（默认就是全 8 项）：显式发送才能证明"勾选真的生效"，
`enabled_engines` 语义上的"缺省 = 全跑"仍留给其它老调用方。

顺序固定为注册表顺序（不是点击顺序），便于与后端合法值串逐项比对。

---

## 三、两组开关如何区分

- **「扫描引擎」卡片在最上**（项目信息之下、检测规则之上）：它回答"跑不跑"，
  其余开关回答"跑多深"。卡片副标题写明「决定这次启动哪些引擎（跑不跑）。下方
  「检测维度」开关只调检测口径/深度，不控制引擎启停；两组不是重复项。」
  右上角有 `已选 N/8` 计数 chip。
- **原来叫「检测规则配置」的卡片改名为「检测规则配置（检测维度）」**，并加副标题
  「这些开关决定检测口径与深度，不决定引擎是否启动——引擎请在上方「扫描引擎」里勾选。」
- **高级配置里原「扩展检测引擎」改名为「扩展检测能力」**，并加说明「以下为附加检查项：
  仍需在上方「扫描引擎」中勾选对应引擎（provenance / code_clone / zizmor）才会执行。」
  ——这一改动只动标题与说明文字，7 个开关的 `field`/`key`/默认值/提交逻辑一字未改。

---

## 四、空选拦截

- 提交入口（`Scan.jsx:155`）：`selectedEngines.length === 0` 时**立即 return**，
  不 `setScanning(true)`、不探活、不提交，`setSubmitError(...)` 给出：

  > 至少选择一个扫描引擎：全部取消勾选时不会启动任何引擎，也就不会有任何检测结果。
  > 请在上方「扫描引擎」卡片里至少保留一个（默认全选）。

  走的是既有 `scan-submit-error` Alert（申请人可见、可关闭），不新增弹窗。
- 选到 0 时卡片内即时出现 warning Alert（`data-testid="scan-engines-empty"`），
  不必等点提交才知道。
- 重新勾回任意引擎时，该条报错自动清除（否则用户会以为还拦着）。
- 后端 400 仍会作为兜底：若将来前端漏判，错误文案会原样出现在同一个 Alert 里。

---

## 五、测试

新增 `web/src/test/ScanEngines.test.jsx`（6 条，先写后实现：实现前 6 条全红，
其中 5 条因 `scan-engine-picker` 不存在而失败、第 6 条因找不到检测开关而失败，
失败原因均确认为"功能缺失"而非笔误）：

1. 默认勾选全部 8 个引擎，显示 `已选 8/8`，8 个文案齐全，且不含 `guarddog`；
2. 取消 `trivy` 后提交，载荷 `enabled_engines` 恰为其余 7 项；
3. 直传（JSON）通道：取消 `dast` 后 `enabledEngines` 无 `dast`，且不再走 multipart；
4. 直传失败回退 multipart：`FormData.getAll('enabledEngines')` 恰为其余 7 项；
5. 全部取消：出现 warning Alert，提交后 `scan-submit-error` 含「至少选择一个扫描引擎」，
   且 `checkBackendStatus` / `submitScan` / `createObjectScan` / `uploadFileDirect`
   **零调用**；
6. 既有检测开关仍原样进载荷：关「恶意包检测」、开「密钥/凭据泄露」后
   `flags` 逐字段匹配，`enabledEngines` 仍为全 8 项。

全量 gate（`cd web`，`$env:TMP`/`$env:TEMP` = `web\.cache\tmp`）：

| 步骤 | 命令 | 结果 |
|---|---|---|
| 类型 | `npm run typecheck` | exit 0（`tsc --noEmit` 无输出） |
| 静态检查 | `npx eslint src` | exit 0，`✖ 10 problems (0 errors, 10 warnings)` —— 10 条均为既有文件的 `react-hooks/exhaustive-deps` 警告，`Scan.jsx` / `ScanEngines.test.jsx` / `client.js` 零告警 |
| 单测 | `npx vitest run` | **exit 0，`Test Files 55 passed (55)` / `Tests 446 passed (446)`**（改造前 440 → 新增 6），0 失败 |
| 构建 | `npm run build` | exit 0，`✓ built in 37.74s`；`dist/assets/ScanCenter-*.js` 内含 `enabledEngines` 与引擎文案（容器挂载 `web/dist`，此步是发布前提） |

---

## 六、顾虑 / 明确没做的事

1. **字段名有两套（这是后端的真实契约，不是笔误）**：Spring 的两个创建入口吃
   `enabledEngines`（multipart 重复参数 / JSON 数组），scanner 的请求模型吃
   `enabled_engines`。前端按入口发对应的名字；如果只对着 Spring 发
   `enabled_engines`，参数会被静默忽略、8 个引擎照旧全跑——正是契约要防的失败模式。
2. **旧版 snake_case 通道本身是坏的（改造前就坏，本次未修）**：不选文件、只填「项目路径」
   时，`buildScanRequest` 产出的是 FastAPI 时代的载荷，却 POST 到 Spring 的 `/api/scans`
   JSON 入口，而该入口要求 `inputObjectKey`（`@NotBlank`）→ 用户会看到
   "扫描提交失败：inputObjectKey 不能为空"。本次只在其中补了 `enabled_engines`
   （让该通道的语义完整），没有改它的路由/形状——那属于另一件事，改它要动
   提交策略与后端契约，超出本次范围。用文件走直传或 multipart 的通道不受影响。
3. **引擎勾选与检测开关是"与"关系**：`provenance` / `code_clone` / `zizmor` 既要勾引擎、
   又要开关打开才执行（后端 `should_run()` 两个维度都判）。界面上用副说明点明了，
   但没有做联动禁用——联动会让"我明明勾了却没跑"更难解释，宁可两处都显式。
4. **勾选只影响 8 个 Stage**：`secret` / `jelly` / `misconfig` / `iast` / `fuzzing`
   仍由既有开关控制（spec 明确范围）。用户在「扫描引擎」里找不到"密钥"是符合契约的。
5. **默认全选 vs 后端"缺省 = 全跑"**：语义等价但不等价于"不发字段"。前端始终显式发，
   因此后端收到的永远是 8 项内的子集；`enabled_engines` 缺省语义只对其它老调用方生效。
6. **`toolInventory.js` 的 `provenance` 被标成 `kind: platform`** 未动（任务要求不动该文件），
   「工具与引擎」页仍会把它显示为平台能力——与本次新增的可勾选性存在观感不一致，
   由既有单独任务处理。
