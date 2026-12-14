# 扫描引擎可勾选（per-engine selection）

状态：**方案已批准（范围：所有真产出 finding 的引擎），进入实施**
日期：2026-12-14

## 问题

扫描表单现有 13 个开关是**检测维度**（国内漏洞库 / 恶意包检测 / 来源风险 / 版本策略 /
许可证 / 密钥 / 来源证明 / 代码克隆 / 容器 / 生命周期 / 活跃度 / IaC / AI），
而引擎调度（`EngineStage.should_run()`）只看**环境是否具备**（如 `bool(engine.trivy_path)`），
没有「用户这次要不要跑」这一维。所以 5 个核心引擎每次必跑，用户选不了。

## 实测清单（引擎阶段真相，以 `core/engine_stages/` 为准）

| 用户认知的工具 | Stage name | 能否作为引擎勾选 |
|---|---|---|
| Trivy | `trivy` | ✅ |
| Semgrep | `semgrep` | ✅ |
| 可达性分析 | `depreach` | ✅ |
| OSV | `osvscanner` | ✅ |
| 构建溯源 | `provenance` | ✅（`toolInventory` 里误标为 platform，实为有 Stage 且产出 finding） |
| 代码克隆 | `code_clone` | ✅ |
| DAST | `dast` | ✅ |
| zizmor | `zizmor` | ✅（Stage 存在；产出取决于输入，标注为"可能无结果"） |
| 恶意包检测 | — | ❌ **guarddog 只在 `supported_engines` 声明、无 Stage，未接入编排**；现由 `enableMalicious` 控制产出过滤 |
| 内置规则 | — | ❌ 不是独立引擎（opensca 主引擎的一部分） |
| SBOM 管理 / 自动修复 | — | ❌ 平台能力，不参与单项目扫描 |

另有已存在但不在 12 个工具里的引擎：`secret`（密钥，已有开关）、`jelly`、`misconfig`（已有开关）、
`iast` / `fuzzing`（未在工具清单暴露）。

## 契约（Spring ↔ scanner）

**请求**（`ScannerClient` 的扫描 body）新增可选字段：

```json
"enabled_engines": ["trivy", "semgrep", "depreach", "osvscanner", "dast", "provenance", "code_clone", "zizmor"]
```

语义：
- **缺省 / `null`**：全部引擎按现有逻辑跑 —— **零行为变化**，向后兼容所有老调用方
- **空数组 `[]`**：**400 拒绝**（"一个引擎都不跑"不是有效扫描，静默跑全量才是欺骗）
- **未知引擎名**：**400 拒绝并列合法值**（不静默忽略——否则界面勾了没生效）

## 改造点

### scanner（Python）
1. `ScanEngine` 增加 `enabled_engines: set[str] | None` 与 `is_engine_enabled(name)`（`None` → True）
2. 请求模型（`schemas.py` 里扫描选项）增加 `enabled_engines: list[str] | None`，并做上面的校验
3. 8 个 Stage 的 `should_run()` 追加 `and self.engine.is_engine_enabled("<name>")`
   （`trivy` / `semgrep` / `depreach` / `osvscanner` / `dast` / `provenance` / `code_clone` / `zizmor`）
4. 不传该字段时，所有 `should_run` 行为与现在**逐字节一致**

### Spring
5. `ScanController` 的扫描参数新增 `enabledEngines`（重复参数或逗号分隔），并向下透传
6. `ScannerClient.ScanRequest` 增加 `enabled_engines` 字段
7. `ScanService` 透传；非法值给出可读 400

### 前端
8. `Scan.jsx` 新增「扫描引擎」勾选区（8 项，**默认全勾**，保持现有行为）
9. 提交时把勾选列表放进请求；空选时前端先拦下并提示（不要依赖后端 400 才发现）
10. 与既有的「检测维度」开关视觉上分区：**引擎 = 跑不跑**，「检测维度」= 跑的范围/口径

## 验收

- [ ] 不传 `enabled_engines`：既有扫描行为不变（既有测试全绿）
- [ ] 只传 `["trivy"]`：只跑 Trivy，其余引擎不启动（scanner 日志可证）
- [ ] 传 `[]` → 400；传 `["nope"]` → 400 且列出合法值
- [ ] 前端默认全勾；取消全部勾选时前端拦下并提示
- [ ] 前端提交的列表与后端收到的列表一致
