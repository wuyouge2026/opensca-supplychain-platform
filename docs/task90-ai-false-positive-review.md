# 任务 90 恶意类告警人工复核（AI 误报 + 黑名单误判）

复核对象：扫描任务 90（`dcg-release-20261028.zip`，2026-11-01，28 组件 / 2364 发现 / 76.76 分）。
复核范围：`category=malicious` 的全部 11 条告警（5 条 AI_MALICIOUS + 6 条 MALICIOUS_001）。
复核方法：以 npm 官方 registry 元数据、OSV 公告原文、项目自身 `package-lock.json` 为准，逐条对照。

## 0. 结论摘要

| 结论 | 条数 | 说明 |
|---|---|---|
| **产品缺陷导致（已修复）** | 7 | 5 条 AI 误报中 2 条、6 条黑名单误判中 5 条，根因是两个独立缺陷 |
| **模型低置信度误报（建议调阈值）** | 3 | tr46 / is-url / idb-keyval，均为知名合法包，置信度 0.52~0.65 |
| 真实风险 | 1 | `regenerator-runtime@0.13.11` 命中 OSV `MAL-2022-5733`（需按下方说明处置） |

两个缺陷都**不是"模型太敏感"**这么简单，而是数据在进入规则之前就被弄错了：

1. **npm 作用域被吞** —— 真实依赖是 `@napi-rs/canvas@0.1.100` 及其 11 个平台子包，
   进入平台后名字变成 `canvas` / `canvas-linux-x64-gnu`。裸名看起来像对 `canvas`
   的抢注包，于是 AI 判"疑似恶意"、黑名单按裸名命中真实的 canvas DoS 公告。
2. **OSV 数据源取错范围** —— libpack 的 `malicious` 刷新读的是
   `osv-vulnerabilities/<生态>/all.zip`（该生态**全部**公告），而恶意包规则只该拿
   `MAL-*`。"有漏洞的合法包"因此被当成"恶意包"并一律给 critical。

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
| `regenerator-runtime` 0.13.11 | **MAL-2022-5733** | **真实恶意包记录** | `MAL-*` 才是恶意包公告。需按 2.1 处置 |

### 2.1 关于 regenerator-runtime@0.13.11

`MAL-2022-5733` 属 OSV 恶意包（`MAL-`）条目。`regenerator-runtime` 0.13.11 本身是
Meta 的合法发行版（`facebook/regenerator`），历史上被上报的通常是同名的抢注/仿冒发布。
**处置建议**（不在本次代码改动范围，需供应链侧确认）：

1. 核对锁文件 `integrity` 与 npm 上 `regenerator-runtime@0.13.11` 的官方哈希是否一致；
2. 若不一致，按供应链事件处置（冻结构建、排查构建机）；
3. 若一致，说明命中的是"同名抢注历史记录"，应在规则侧按 `integrity`/发布者维度消歧，
   避免对官方包持续误报。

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

## 4. 剩余建议（需产品决策，本次未改）

1. **AI 阈值**：线上 `ai_threshold = 0.5`，而代码默认 0.8、`docs/model-threshold-evaluation-20261031.md`
   的建议是 0.8 运行。当前 0.5 会把 0.51~0.65 的"擦边"包全部报成 medium——本轮 3 条剩余误报
   全部落在这个区间。建议：
   * 阈值提到 0.75~0.8，直接消除这批噪声；或
   * 保留 0.5 检出，但把 0.5~0.8 区间的严重度降为 `info`（"观察项"），让 medium 只留给高置信命中。
2. **规则归属**：恶意包规则只回答"包本身是否恶意"；"包有漏洞"必须走 CVE/OSV 维度。
   建议在 `MALICIOUS_001` 上加断言/测试：命中的条目必须 `type` 属恶意类（`malicious_package` /
   `osv-malicious`），普通 GHSA 不允许进入。
3. **模糊匹配收紧**：`MaliciousRule` 对名字做 Levenshtein ≤ 2 的模糊匹配，配合 23.9 万条黑名单，
   存在"合法包与恶意包名只差 1~2 个字符"被误伤的风险。近线（距离 2）建议降级为 info 并保留
   人工确认入口。

## 5. 边界声明

* 本文的"误报/误判"结论基于 npm registry 元数据、OSV 公告类型与项目自身锁文件，
  **不构成对包内容的逐行审计**；对 `@napi-rs/canvas` 预编译二进制的判定依据是"包身份与
  来源可信"，未做二进制行为分析。
* `regenerator-runtime` 的处置建议需要持有构建机/制品库权限的同事执行完整性核对，
  本次未执行（平台内无该制品的历史哈希基线）。
