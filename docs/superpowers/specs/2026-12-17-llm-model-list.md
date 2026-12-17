# LLM 模型列表拉取（获取模型列表）

- 日期：2026-12-17
- 范围：`spring-api`（AiConfigTestService / AiConfigController）+ `web`（AiDetection 配置页）
- 不触碰：`opensca_scanner/`；不重建镜像、不重启容器

## 需求

AI 大模型配置页的「模型名称」此前只能盲填。新增「获取模型列表」按钮：
调用已配置网关的 OpenAI 兼容 `GET /v1/models`，把返回的模型 id 变成
模型名称输入框的下拉候选（freeSolo：可选可手输），失败给出可读中文错误。

## 后端

### 接口

`POST /api/system/ai-config/models`（`AiConfigController.listModels`）

- 授权：与 `/ai-config/test` 完全一致——控制器不做注解级校验，由
  `AiConfigTestService` 内 `AdminGuard.requireAdmin()` 强制管理员（同一前门架构）。
- Body（均可缺省，缺省回退已存配置）：`llm_endpoint`、`llm_api_key`（表单新密钥优先）、
  `llm_timeout_seconds`、`channelId`。
- `channelId` 给定时经 `AiConfigService.resolveChannel` 解析该通道的
  endpoint/apiKey（通道未配密钥回落全局已存密钥；通道不存在/停用回落全局端点）。

### URL 派生（`AiConfigTestService.deriveModelsBaseUrl`，静态纯函数）

输入先经既有 `normalizeEndpoint`（去尾斜杠；`/v1` 结尾补 `/chat/completions`），然后：

| 输入（归一化后） | models 基址 |
| --- | --- |
| `https://host/v1/chat/completions` | `https://host/v1/models`（截到 `/v1` 根 + `/models`） |
| `https://host/api/v1/chat/completions` | `https://host/api/v1/models`（子路径同样截到 `/v1`） |
| `https://host/v1` | `https://host/v1/models` |
| `https://host/v1/models` | 原样 |
| 无 `/v1`（如 `https://host/custom-gateway`） | 原样（部分网关把 `/models` 挂在根路径） |

实现细节：先处理 `/models` 结尾原样返回；`lastIndexOf("/v1")` 找根，
`/v1` 之后若还挂着**非** `/chat/completions` 的自定义路径则不猜、原样返回。

### 请求与解析

- `GET <models基址>`，`Authorization: Bearer <key>`（payload key > 通道 key > 已存全局 key），
  `Accept: application/json`，超时与 test() 同口径（`resolveTimeout`，上限 30s，默认 30s）。
- 解析 `{data:[{id:"…"}]}`：去空、去重、**字母序**、**上限 100 条**（`MAX_MODELS_LISTED`）。
- 成功：`{ok:true, models:[...], count, normalizedEndpoint}`。
- 200 但响应体不是该形状（含非 JSON）：`{ok:false, message:"模型列表响应格式无法解析…"}`。

### 失败模式（可读中文，`message` 字段）

| 场景 | message 要点 |
| --- | --- |
| 401/403 | 鉴权失败（HTTP xxx）：API Key 无效或未配置，请检查密钥是否有该网关权限 |
| 404 | 该网关不支持 /models 模型列表端点（HTTP 404），请手动填写模型名 |
| HttpTimeoutException | 网关超时：获取模型列表超过 Ns，请检查网络可达性后重试 |
| ConnectException | 连接失败：地址不可达（目标拒绝连接或网络不通），请检查接口地址 |
| 其他状态码 | 服务返回 HTTP xxx：上游响应体摘要（截断 160 字符） |
| 非 http(s) 端点 | 端点仅支持 http(s) 地址，当前值不合法（不发请求） |

### 安全

- 密钥只进 `Authorization` 头；不写日志、不进审计。
- 所有异常兜底消息过 `withoutKey()`：万一上游把密钥回显在错误体里，剥成 `***`。
- 审计 `AI_MODELS_LISTED`，detail 只有 `{endpoint(归一化 models URL), count}`。
- 信任模型与既有「测试连接」一致：管理员主动发起的出站请求，admin-only + 审计。

## 前端（web/src/pages/AiDetection.jsx）

- 工具栏新增「获取模型列表」按钮（`CloudDownloadOutlined`，data-testid
  `ai-config-list-models`）：用表单当前值（endpoint、已输入的新密钥、超时）
  调 `POST /system/ai-config/models`（client.js 新增 `listAiModels`）。v1 不传 channelId。
- 加载中：按钮文案「获取中…」并禁用（同时禁用重新加载/测试连接/保存）。
- 成功：模型名称 TextField 换成 MUI `Autocomplete freeSolo`（候选=返回列表，
  可下拉可选、可继续手输），提示区显示「获取成功（共 N 个模型）」。
- **不自动选中**第一项；手动输入的值不被覆盖，只有用户从列表选中才落入模型名称
  （`value`/`inputValue` 绑定同一 `form.llm_model`，onChange 仅在用户操作时触发）。
- 失败：提示区（`data-testid="ai-config-models-result"`）红色 Alert 展示后端
  `message`（404 → 「请手动填写模型名」指引），请求异常兜底「获取模型列表失败：<原因>」。

## 测试与输出

### 后端（`AiConfigModelsListTest`，19 例，纯 JUnit + Mockito，伪造 HttpClient）

- URL 派生 5 例（chat/completions、/v1、/v1/models 原样、无 /v1 原样、子路径 /api/v1）；
- 解析 4 例（字母序+去重+表单密钥优先、已存密钥兜底、>100 截断且有序、空 data）；
- 失败 6 例（401 可读且不泄露密钥、404 手动填写、超时、连接失败、非 JSON 不抛、
  非 http(s) 不发请求）；
- channelId 3 例（通道端点+通道密钥、通道密钥回落全局、通道不可用回落全局端点）；
- 审计 1 例（AI_MODELS_LISTED、endpoint/count、无密钥）。

```
mvn -B -ntp test
Tests run: 1067, Failures: 0, Errors: 0, Skipped: 4
BUILD SUCCESS（基线 1048 run / 0 failures / 4 skipped + 新增 19 例）
```

### 前端（AiDetection.test.jsx 新增 6 例 + 存量 7 例）

- 按钮以当前表单值调用 listAiModels（新密钥一并下发、不传 channelId）；
- 成功出现「共 N 个模型」提示 + 下拉含候选；
- 失败展示可读错误；选中落入模型名称字段；不自动选第一项；
- 「获取中…」加载态；请求异常兜底提示。

```
npx vitest run
Test Files  78 passed (78)
Tests      645 passed (645)  （基线 632 + 新增 13 组内例；0 failures）
```

> 环境：本机 Java 无法在 `C:\Users\...\AppData\Local\Temp` 创建临时文件（拒绝访问），
> 后端测试需把 TMP/TEMP 与 `-Djava.io.tmpdir` 指到仓库 `target/java-tmp` 才能跑；
> 这是沙箱环境限制，不是代码问题。

## 已知边界 / 后续

- 「获取成功」提示的候选列表仅驻内存（页面刷新/重载即清空）——候选本质是网关的
  实时视图，无需持久化；可保存全局配置后 `modelOptions` 仍在，直到下次加载覆盖。
- v1 不传 channelId：通道编辑器是 JSON 文本域，没有"激活通道"概念；
  后端已支持 `channelId` 参数，前端后续做通道选择器时接上即可。
- 网关返回超大列表（>100）会截断并保持字母序，前端不显示"已截断"角标（可后续加）。
