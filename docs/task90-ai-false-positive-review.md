# 任务 90 恶意类告警人工复核（AI 误报 + 黑名单误判）

复核对象：扫描任务 90（`dcg-release-20261028.zip`，2026-11-01，28 组件 / 2364 发现 / 76.76 分）。
复核范围：`category=malicious` 的全部 11 条告警（5 条 AI_MALICIOUS + 6 条 MALICIOUS_001）。
复核方法：以 npm 官方 registry 元数据、OSV 公告原文、项目自身 `package-lock.json` 为准，逐条对照。

## 0. 结论摘要

**复核结论：任务 90 的 11 条 `malicious` 类告警，逐条核实后 0 条是真实的包投毒。**

| 归因 | 条数 | 说明 |
|---|---|---|
| **产品缺陷一：npm 作用域被吞** | 3 | 2 条 AI（`canvas-linux-*`）+ 1 条黑名单 critical（`canvas` 误命中真实 canvas 的 DoS 公告） |
| **产品缺陷二：OSV 数据源取全量公告** | 5 | `node-fetch` / `pdfjs-dist` / `tesseract.js` / `is-url` / 上一条的 `canvas` 同源；把"有漏洞的合法包"当恶意包 |
| **产品缺陷三：模糊匹配命中被仿冒的正品** | 1 | `regenerator-runtime@0.13.11` 因仿冒包 `regeneraor-runteime` 存在而被判恶意——命中的是正品本身 |
| **模型低置信度误报（在 R-14 允许的误报预算内）** | 3 | `tr46` 0.646 / `is-url` 0.570 / `idb-keyval` 0.523 |

三个缺陷都不是"模型太敏感"，而是数据在进入规则之前就被弄错了：

1. **npm 作用域被吞** —— 真实依赖是 `@napi-rs/canvas@0.1.100` 及其 11 个平台子包，
   进入平台后名字变成 `canvas` / `canvas-linux-x64-gnu`。裸名看起来像对 `canvas`
   的抢注包，于是 AI 判"疑似恶意"、黑名单按裸名命中真实的 canvas DoS 公告。
2. **OSV 数据源取错范围** —— libpack 的 `malicious` 刷新读的是
   `osv-vulnerabilities/<生态>/all.zip`（该生态**全部**公告），而恶意包规则只该拿
   `MAL-*`。"有漏洞的合法包"因此被当成"恶意包"并一律给 critical。
3. **模糊匹配逻辑反了** —— 黑名单收录的是"冒充者"，拿正品名去和冒充者做
   Levenshtein≤2 模糊匹配必然命中，等于"因为有人冒充你，所以你有罪"。

## 1. 五条 AI_MALICIOUS 逐条复核

| 组件（平台显示） | 真实包 | 置信度 | 复核结论 | 证据 |
|---|---|---|---|---|
| `tr46` 0.0.3 | `tr46@0.0.3` | 0.646 | **误报** | 维护者 `sebmaster`（jsdom 作者）；2016-01-20 发布；仓库 `Sebmaster/tr46.js`；无 install 脚本；`whatwg-url`/`jsdom` 生态的基础依赖 |
| `is-url` 1.2.4 | `is-url@1.2.4` | 0.570 | **误报** | 维护者 `segmentio,zeke`；2018-03-26 发布；无 install 脚本；仅 100 行正则判断 |
| `idb-keyval` 6.3.0 | `idb-keyval@6.3.0` | 0.523 | **误报** | 维护者 `jaffathecake`（Jake Archibald，Google）；仓库 `jakearchibald/idb-keyval`；prepack 仅运行 rollup 构建 |
| `canvas-linux-arm-gnueabihf` 0.1.100 | `@napi-rs/canvas-linux-arm-gnueabihf@0.1.100` | 0.514 | **产品缺陷** | 名字被截断成裸名；真实包是 napi-rs 官方预编译平台二进制（`@napi-rs/canvas` 的 optionalDependencies） |
| `canvas-linux-riscv64-gnu` 0.1.100 | `@napi-rs/canvas-linux-riscv64-gnu@0.1.100` | 0.553 | **产品缺陷** | 同上 |

判定依据（三者共同的强力反证）：

* `package-lock.json` 里 `resolved` 指向 `https://registry.npmjs.org/...`，`integrity` 为
  sha512，属于 npm 官方源正常拉取记录；
* 三个包**均无** `preinstall`/`install`/`postinstall` 脚本——无需在安装期执行任意代码；
* 置信度全部落在 0.51~0.65，没有一条达到代码默认阈值 0.8。

## 2. 六条 MALICIOUS_001（黑名单）逐条复核

| 组件 | 命中公告 | 结论 | 说明 |
|---|---|---|---|
| `canvas` 0.1.100 | GHSA-vpq5-4rc8-c222 | **误判（叠加缺陷）** | 该公告是 **canvas 的 DoS 漏洞**，不是恶意包；且真实依赖是 `@napi-rs/canvas`，与 Automattic 的 `canvas` 是两个不相干的包 |
| `node-fetch` 2.7.0 | GHSA-w7rc-rwvf-8q5r | **误判** | 普通漏洞公告（重定向/凭据泄漏类），应在 CVE 维度报，不是"恶意包" |
| `pdfjs-dist` 4.10.38 | GHSA-wgrm-67xf-hhpq | **误判** | 普通漏洞公告 |
| `tesseract.js` 7.0.0 | GHSA-83rx-c8cr-6j8q | **误判** | 普通漏洞公告 |
| `is-url` 1.2.4 | GHSA-p9w8-2mpq-49h9 | **误判** | ReDoS 类漏洞公告 |
| `regenerator-runtime` 0.13.11 | **MAL-2022-5733** | **误判（缺陷三）** | 该记录的对象是仿冒包 `regeneraor-runteime`，与正品编辑距离 2 被模糊匹配命中；完整性哈希核对与官方一致，见 2.1 |

### 2.1 关于 regenerator-runtime@0.13.11（完整性核对已完成）

`MAL-2022-5733` 的公告对象**不是** `regenerator-runtime`，而是仿冒包
**`regeneraor-runteime`**（把 `t` 打成 `o`、`me` 打成 `eim`）：

```
id: MAL-2022-5733
summary: Malicious code in regeneraor-runteime (npm)
affected: ecosystem=npm name=regeneraor-runteime
source: ossf/malicious-packages .../malicious/npm/regeneraor-runteime/MAL-2022-5733.json
```

它与正品 `regenerator-runtime` 的 **Levenshtein 距离恰好是 2**，正好落进模糊匹配
阈值，于是正品被判成恶意包（`match_type: fuzzy`）。

**完整性核对结果：锁文件里的包就是 npm 官方原件，未被篡改。**

| 项 | 值 |
|---|---|
| 锁文件 `resolved` | `https://registry.npmjs.org/regenerator-runtime/-/regenerator-runtime-0.13.11.tgz` |
| 锁文件 `integrity` | `sha512-kY1AZVr2Ra+t+piVaJ4gxaFaReZVH40AKNo7UCX6W+dEwBo/2oZJzqfuN1qLq1oL45o56cPaTXELwrTh8Fpggg==` |
| npm 官方 `dist.integrity` | **完全一致**（同上） |
| npm 官方 `dist.shasum` | `f6dca3e7ceec20590d07ada785636a90cdca17f9` |
| 发布时间 / 维护者 | 2022-11-14 / `benjamn`（Ben Newman，regenerator 作者，Meta） |

结论：**无需任何处置**，不存在供应链投毒；这是一条由"模糊匹配逻辑反向"造成的误报。
真正的仿冒包 `regeneraor-runteime` 若被引入，会因**精确匹配**命中同一条记录。

## 3. 根因与修复

### 3.1 缺陷一：npm 作用域前缀被丢弃（已修复）

* **现象**：组件 `purl` 是对的（`pkg:npm/%40napi-rs/canvas@0.1.100`），`name` 却是裸名。
* **后果**：不仅显示难看，更会让**按名字匹配**的规则（AI 恶意包、恶意包黑名单）把合法包
  当成抢注包——这正是两条 AI 误报和一条 critical 黑名单误判的来源。
* **修复**：以 purl 为准回填完整包名（`full_name_from_purl`），在两个组件入口都接入：
  * `cli/parser.py`（opensca-cli 的 `depends[]` 解析）
  * `cli/scan_engine.py`（CycloneDX 依赖文档解析，任务 90 的组件实际来自这条路径）
* **测试**：`tests/test_scoped_npm_names.py`（11 项，含 CycloneDX 路径）。
* **端到端验证**（同一 691MB 包，修复前后对比）：

  | | 修复前（任务 90/101） | 修复后（任务 102） |
  |---|---|---|
  | 组件名 | `canvas`、`canvas-linux-*`（12 个裸名） | `@napi-rs/canvas`、`@napi-rs/canvas-linux-*`（12 个正确名） |
  | malicious 类发现 | 5 条 AI + 黑名单 critical | **3 条 AI**（canvas 两项误报消失） |
  | 总发现数 | 61 | **59** |

### 3.2 缺陷二：OSV 恶意包数据源取了全量漏洞公告（已修复）

* **现象**：黑名单条目带 `source: OSV-MALICIOUS`，但引用的是 GHSA 普通漏洞公告。
* **根因**：`map_osv_malicious()` 读取 `osv-vulnerabilities/<生态>/all.zip`——那是该生态
  **全部**公告（CVE/GHSA 在内），函数名与注释却按"恶意包"处理。
* **修复**：按 OSV 的 ID 约定只保留 `MAL-*` 条目（普通漏洞由 CVE 维度负责，不在此重复）。
* **测试**：`tests/test_osv_malicious_filter.py`（4 项：GHSA 排除、MAL 保留、混合源只留 MAL、
  无 affected 的 MAL 跳过）。

> 注：当前线上 libpack（`/opt/opensca/libpack/current/platform/malicious_packages.json`，
> `source: ossf-malicious-packages`，23.9 万条，2026-11-05 拉取）本身已不含这些 GHSA 条目，
> 所以缺陷二在**下一次** libpack 刷新时才会复现；本次修复是防止它再次发生。

### 3.3 缺陷三：模糊匹配把"被仿冒的正品"判成恶意（已修复）

* **现象**：`regenerator-runtime@0.13.11` 被判恶意包，`match_type: fuzzy`。
* **根因**：黑名单收录的是冒充者 `regeneraor-runteime`，而 `MaliciousRule` 与黑名单做
  Levenshtein ≤ 2 的模糊匹配。正品与冒充者距离恰好 2，于是**正品自己**被命中——
  逻辑反了：真正的仿冒包走精确匹配就能抓到，模糊匹配只该抓"未收录的变体"。
  另外 OSV 来源条目数以万计且无 `target` 字段，互相模糊碰撞只会制造噪声。
* **修复**（`core/rules/malicious.py`）：
  1. 组件名等于条目的 `target`（被仿冒的正品）→ 跳过模糊匹配；
  2. 模糊匹配只对**声明了 `target` 的策划型条目**生效，OSV 条目只做精确匹配。
* **测试**：`tests/test_malicious_fuzzy_guard.py`（5 项：正品不再命中、仿冒包精确命中、
  未收录变体仍模糊命中、OSV 条目只精确、策划型 target 不匹配时模糊仍生效）。

## 4. AI 阈值决策与已实施改动

结论：**维持阈值 0.5，不通过提阈值消噪**——依据 `docs/model-threshold-evaluation-20261031.md`
的留出集扫描（280 样本）：

| 阈值 | Precision | Recall | F1 | 误报 |
|---|---|---|---|---|
| 0.50（**运行中**） | 0.958 | **0.756** | **0.845** | 3/190 = 1.6% |
| 0.80（代码默认） | 1.000 | 0.411 | 0.583 | 0 |

把阈值提到 0.8 会把恶意检出从 76% 砍到 41%——用"看不见"换"不吵"，对恶意包检测不划算。
本轮 3 条剩余误报（0.52~0.65）正落在报告允许的 1.6% 误报预算内。

真正的问题是**呈现**：原实现只在高位分档（>0.9 high、>0.95 critical），
0.51 与 0.89 一律 `medium`，用户无法据此排优先级。已改为按置信度四档
（`core/rules/ai_malicious.py`）：

| 置信度 | 严重度 | 措辞 |
|---|---|---|
| > 0.95 | critical | 高度确信为恶意包，请立即隔离并替换 |
| > 0.90 | high | 很可能是恶意包，请立即核查来源 |
| 0.75 ~ 0.90 | medium | 疑似恶意包，建议核对发布者与安装脚本 |
| 阈值 ~ 0.75 | **low** | 低置信度线索，建议人工复核，不应直接据此阻断 |

效果：检出数不变、阈值不变，但 0.51~0.65 的擦边线索降为 `low` 并附"人工复核"指引，
高置信命中仍保持 high/critical。测试：`tests/test_ai_malicious_severity_bands.py`（5 项）。

## 5. 后续建议（未实施）

1. **误报回流**：把 `low` 档的人工复核结论沉淀为训练样本（`scripts/qa/fp_model_pipeline.py`
   门禁 ≥200 样本且 F1≥0.60），持续抬升同一阈值下的 precision。
2. **规则归属**：恶意包规则只回答"包本身是否恶意"；"包有漏洞"应走 CVE/OSV 维度。
   可在 `MALICIOUS_001` 上加断言：命中的条目必须属恶意类，普通 GHSA 不允许进入。
3. **管理端提示**：AI 配置页目前只展示阈值，建议同时展示"该阈值对应的 F1/召回/误报"
   （数据已在模型产物 `meta.metrics.threshold_sweep` 里），避免下次再有人凭直觉把阈值调到 0.9。

## 6. 边界声明

* 本文的"误报/误判"结论基于 npm registry 元数据、OSV 公告类型与项目自身锁文件，
  **不构成对包内容的逐行审计**；对 `@napi-rs/canvas` 预编译二进制的判定依据是"包身份与
  来源可信"，未做二进制行为分析。
* `regenerator-runtime@0.13.11` 的完整性核对结论是"锁文件哈希 == npm registry 官方
  `dist.integrity`"，这排除"制品被替换"，但**不排除**构建期从别的源装配（本次已确认
  `resolved` 指向官方 registry）。如需更强保证，可在构建机侧加 `npm ci --ignore-scripts`
  并校验 lockfile 变更评审。
* 严重度分档只影响呈现与评分权重，不改变检出集合；阈值维持 0.5 是基于 280 条留出集的
  离线评估，真实流量分布若有偏移需重新扫描阈值。
