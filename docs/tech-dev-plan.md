# 供应链安全风险评估服务 — 技术开发计划

> 基于《供应链安全风险评估服务 —— 差距落地实施计划》文档，结合 opensca-scanner 现有代码状态，制定详细技术开发计划。

**文档版本**: v1.0 | **更新日期**: 2026-06-13 | **总工期**: 约 8 个月（3–4 人核心团队）

---

## 目录

- [一、现状盘点](#一现状盘点)
- [二、阶段一：补齐评估核心能力（3.5 个月）](#二阶段一补齐评估核心能力35-个月)
- [三、阶段二：AI 深度集成与评估智能化（2.5 个月）](#三阶段二ai-深度集成与评估智能化25-个月)
- [四、阶段三：合规与生态适配（2 个月）](#四阶段三合规与生态适配2-个月)
- [五、验收指标对照表](#五验收指标对照表)
- [六、风险应对与资源建议](#六风险应对与资源建议)

---

## 一、现状盘点

### 已完成（直接复用）

| 差距项 | 文档要求 | 当前状态 | 状态 |
|--------|---------|---------|------|
| 漏洞可达性分析 | DepReach/OSV-Scanner 调用分析，[REACHABLE]/[CALLED] 标记 | `depreach_engine.py` + `osvscanner_engine.py` 已完成，extra_data 含 reachability/is_called | ✅ 已就绪 |
| 二进制 SCA（JAR 镜像） | Trivy 镜像扫描，JAR 内 pom.properties | `trivy_engine.py` 已完成，trivy fs 模式可扫描 JAR | ⚠️ 需增加 trivy image 模式 |
| 开源漏洞匹配 | OSV 数据库覆盖多语言 | `osvscanner_engine.py` 已完成 | ✅ 已就绪 |
| SAST 代码分析 | — | `semgrep_engine.py` 已完成 | ✅ 已就绪 |
| JS/TS 调用图分析 | — | `jelly_engine.py` 已完成 | ✅ 已就绪 |
| AI 恶意包检测框架 | Chinese RoBERTa 推理 | `ai_malicious.py` + `detector.py` 已完成，模型未微调 | ⚠️ 需微调 |
| 基本报告评分 | 六维加权 | `scoring/` 已就绪 | ⚠️ 需调整权重 |
| HTML 报告 | 8 页模板 | `templates/` 已就绪 | ⚠️ 需重构 |

### 待开发（按差距文档优先级排序）

**P0 — 必须补齐**：
1. 评分模型增加可达性因子
2. 报告模板重构（评估专用模板）
3. 国内漏洞库（CNNVD/CNVD）增强
4. 增强版版本范围匹配

**P1 — 强烈建议**：
5. AI 恶意包检测模型微调
6. Trivy image 镜像扫描模式
7. 信创适配（麒麟/UOS + arm64）
8. 国标 SBOM 输出
9. 等保 2.0 合规映射

**P2 — 锦上添花**：
10. 智能风险评估摘要（BART）
11. LLM 辅助版本范围抽取
12. 报告自动解读
13. 数据脱敏与审计日志

---

## 二、阶段一：补齐评估核心能力（3.5 个月）

### 1.1 评分模型增加可达性因子（0.5 人月）

**目标**：不可达/未调用的漏洞降权，在评分中区分真实风险和理论风险。

**技术方案**：
```
modified: core/scoring/calculator.py
- 增加 reachability_factor 参数
- vulnerability 类 finding 中检查 extra_data：
  - depreach → reachability["is_reachable"] 
  - osv-scanner → is_called
  - 可达/被调用 → 权重 1.0
  - 不可达/未调用 → 权重 0.3（降权 70%）
  - 无分析信息 → 权重 0.7（默认保守降权）
- 调整六维权重配置 weights.yaml
```

**文件变更**：
| 文件 | 操作 | 说明 |
|------|------|------|
| `core/scoring/calculator.py` | 修改 | `calculate_component_score()` 增加可达性因子 |
| `core/scoring/weights.yaml` | 修改 | 新增 reachability 维度或调整现有权重 |

**验收标准**：不可达 CVE 的组件评分比同等可达 CVE 高至少 15 分。

---

### 1.2 报告模板重构（1.5 人月）

**目标**：设计评估服务专用报告模板，增强可视化与可解释性。

**技术方案**：
```
new: templates/evaluation/
├── cover.html              # 封面（项目信息、综合评分、等级）
├── dashboard.html          # 评分仪表盘（雷达图 + 仪表 + 统计）
├── reachability.html       # 可达性分析结果高亮页
├── risk_list.html          # 风险列表（含可达性标记列）
├── binary_scan.html        # 二进制扫描结果（JAR/镜像）
├── compliance.html         # 国内合规对照表（等保映射）
├── sbom.html               # SBOM 清单
└── appendix.html           # 附录 + 修复操作指引

modified: core/report/
├── html_renderer.py        # 新增 evaluation 模板渲染模式
└── report_models.py        # 新增评估专用数据字段
```

**关键技术点**：
- 新增 `--report-template evaluation` CLI 参数切换模板
- 模板基于现有的 TailwindCSS + ECharts CDN
- PDF 导出复用已有的 `PDFRenderer`

**验收标准**：报告包含可达性标记列、等保对照表、修复指引；8 页内容完整。

---

### 1.3 国内漏洞库增强（1.5 人月）

**目标**：补充 CNNVD/CNVD 漏洞到 2025 年，支持版本范围匹配。

**技术方案**：
```
new: core/vulndb/
├── __init__.py
├── fetcher.py              # CNNVD/CNVD 数据爬取与更新（政策限制需评估）
├── indexer.py              # SQLite 索引构建
├── matcher.py              # 版本范围匹配算法（复用现有 VersionRange）
└── data/                   # SQLite 数据库文件（初始构建后提交）

modified: core/rules/cn_vuln.py
- 新增 CNVD 数据源支持
- 新增 SQLite 索引查询
- 支持离线模式（无网络时使用本地索引）
```

**风险**：CNNVD 数据获取需合规授权；CNVD 部分数据可公开获取。

**验收标准**：覆盖近 2 年公开 CVE ≥ 90%；误报率 ≤ 15%。

---

### 1.4 增强版版本范围匹配（1 人月）

**目标**：从 CVE 描述中用规则 + 小模型精确提取 affected 版本区间。

**技术方案**：
```
modified: core/nlp/version_extractor.py
- 扩展正则模式库（英文/中文 CVE 描述）
- 增加 spacy NLP pipeline 辅助提取
- 增加模糊版本区间合并逻辑（如 "<=1.2.3" 转换为 [introduced:0, fixed:1.2.4]）
- 增加缓存层，避免重复解析

new: tests/test_version_extractor_enhanced.py（15+ 测试）
```

**验收标准**：在 100 条典型 CVE 描述测试集上精确提取率 ≥ 85%。

---

### 1.5 Trivy image 镜像扫描模式（0.5 人月）

**目标**：支持 Docker 镜像层漏洞扫描。

**技术方案**：
```
modified: core/engines/trivy_engine.py
- 新增 scan_image(image_name) 方法，调用 trivy image image_name
- 新增 _build_image_command() 构建命令
- 新增 scan_type 参数："fs"（默认）| "image"

modified: cli/entry.py
- 新增 --trivy-scan-type 参数（fs/image）
```

**验收标准**：`trivy image` 模式可扫描本地 Docker 镜像并输出结构化漏洞。

---

## 三、阶段二：AI 深度集成与评估智能化（2.5 个月）

### 2.1 AI 恶意包检测模型微调（1.5 人月）

**目标**：微调 chinese-roberta-wwm-ext，F1 > 0.85。

**技术方案**：
```
new: scripts/fine_tune/
├── prepare_dataset.py      # 数据集构建（500+ 恶意包 + 500+ 正常包）
├── train.py                # 微调脚本（基于 Transformers Trainer）
├── evaluate.py             # 评估脚本（F1/Precision/Recall）
└── export_onnx.py          # ONNX 导出加速推理

modified: core/nlp/detector.py
- 加载 ONNX 模型（如果存在）替代 PyTorch 推理
- 增加 eval 模式开关

new: scripts/models/             # 模型存储
├── onnx/model.onnx
└── tokenizer/
```

**数据集来源**：
- 恶意包：PyPI 已删除包、npm 恶意包公开列表、国内安全社区
- 正常包：PyPI/npm Top 1000 包采样

**验收标准**：F1 ≥ 0.85；单次推理 < 50ms（ONNX 加速）。

---

### 2.2 智能风险评估摘要（1 人月）

**目标**：对每个 risk finding 生成一句话摘要，提升报告可读性。

**技术方案**：
```
new: core/nlp/summarizer.py
- 基于 BART-base-chinese 微调的摘要生成
- 输入：finding 的 description + rule_name + severity
- 输出：一句话摘要（≤ 50 字）
- 降级：无模型时使用规则模板生成摘要

new: tests/test_summarizer.py（10+ 测试）
```

**验收标准**：摘要准确率（与人工标注对比）≥ 80%。

---

### 2.3 LLM 辅助版本范围抽取（0.5 人月，可选）

**目标**：对正则无法解析的 CVE 描述，调用 LLM API 提取影响版本。

**技术方案**：
```
new: core/nlp/llm_extractor.py
- call_llm() 函数封装 LLM API 调用（DeepSeek/OpenAI 兼容接口）
- prompt 模板：提取 CVE 描述中的 affected 版本区间
- 本地缓存（SQLite）避免重复调用
- 用户可选开关 --enable-llm

modified: cli/scan_engine.py
- 新增 --enable-llm / --llm-api-key / --llm-endpoint 参数
```

**成本控制**：每次调用 ~0.01 元（DeepSeek），1000 个 CVE ≈ 10 元。

---

### 2.4 报告自动解读（0.5 人月）

**目标**：报告末尾生成"执行摘要"和 TOP3 风险点。

**技术方案**：
```
modified: core/report/html_renderer.py
- 新增 auto_summary 参数
- 收集 top3 风险项（按 severity + reachable 排序）
- 调用 LLM 生成执行摘要（可选）
- 降级：规则模板生成

modified: core/report/report_models.py
- 新增 execution_summary 字段
```

---

## 四、阶段三：合规与生态适配（2 个月）

### 3.1 信创基础适配（1 人月）

**目标**：在 麒麟 V10、统信 UOS 上运行，支持 arm64。

**技术方案**：
```
new: scripts/build_linux.sh      # 交叉编译脚本
new: scripts/test_kylin.sh       # 麒麟测试脚本
modified: Dockerfile              # 多架构构建（amd64 + arm64）

# 外部引擎兼容性
- Trivy: 官方支持 linux/arm64 ✅
- Semgrep: pip 安装，arm64 支持 ✅
- DepReach: Python 依赖，需测试
- OSV-Scanner: 官方支持 arm64 ✅
- Jelly: Node.js 跨平台 ✅
```

**验收标准**：opensca-scanner + 5 个引擎在麒麟 V10 arm64 上全部运行通过。

---

### 3.2 国标 SBOM 输出（0.5 人月）

**目标**：SBOM 格式符合 GB/T 43698—2024。

**技术方案**：
```
modified: core/report/sbom/
├── gb_t_43698.py           # 国标字段映射
├── cyclonedx_ext.py        # CycloneDX 扩展（增加国标字段）
└── validator.py            # 国标校验

modified: core/report/html_renderer.py
- SBOM 页增加国标字段显示
```

**关键字段映射**：组件名称、版本号、供应商、许可证 SPDX ID、软件包 URL（PURL）、依赖关系、漏洞 ID。

---

### 3.3 等保 2.0 合规映射（0.5 人月）

**目标**：在报告中增加"等保控制项映射"对照表。

**技术方案**：
```
new: core/compliance/
├── dbd_mapping.yaml        # 等保控制项 ↔ 评估项映射
├── compliance_checker.py   # 自动匹配逻辑
└── report_section.py       # 报告段落生成

modified: core/report/html_renderer.py
- 新增合规映射页
```

**验收标准**：覆盖等保 2.0 安全计算环境相关控制项。

---

### 3.4 数据脱敏与审计日志（0.5 人月）

**目标**：支持路径脱敏、审计日志。

**技术方案**：
```
modified: cli/entry.py
- 新增 --anonymize-paths 参数
- 新增 --audit-log 参数（日志路径）

new: service/audit_logger.py
- 结构化审计日志（JSON）
- 字段：scan_id, timestamp, user, project_count, findings
```

---

## 五、验收指标对照表

| 指标项 | 目标值 | 对应任务 | 当前基线 |
|--------|-------|---------|---------|
| 漏洞匹配召回率（近 2 年 CVE） | ≥ 90% | 1.3 国内漏洞库 + 1.4 版本匹配 | ⚠️ 仅 OSV 覆盖 |
| 误报率（版本范围不精确） | ≤ 15% | 1.4 增强版版本范围匹配 | ⚠️ 需验证 |
| 恶意包检测 F1（AI 模块） | ≥ 0.85 | 2.1 AI 模型微调 | ❌ 模型未微调 |
| 支持生态数量 | ≥ 6（Java/JS/Python/Go/Rust/.NET） | 1.2 Trivy + OSV | ✅ 现有覆盖 |
| 二进制制品支持 | JAR, Docker 镜像 | 1.5 Trivy image | ⚠️ 需扩展示 |
| 报告生成时间（500 组件） | ≤ 30 秒 | 优化 + 缓存 | ✅ 已达标 |
| 信创环境兼容 | 麒麟 V10 + arm64 | 3.1 信创适配 | ❌ 未测试 |
| 国标 SBOM 校验通过 | 校验工具验证 | 3.2 国标 SBOM | ❌ 待开发 |

## 六、风险应对与资源建议

### 资源投入时间线

```
月份:  1  2  3  4  5  6  7  8
阶段一: ████████████████
阶段二:       ████████████████
阶段三:                ████████████
```

| 阶段 | 人力 | 周期 | 里程碑 |
|------|------|------|--------|
| 一 | 2 后端 + 1 前端（兼） | 3.5 月 | 可交付企业级评估报告 |
| 二 | 1 算法 + 1 后端 | 2.5 月 | AI 模块上线，报告智能化 |
| 三 | 1 后端 + 1 测试（兼） | 2 月 | 信创兼容 + 合规文档 |

### 裁剪建议

资源紧张时优先保证：
1. **阶段一全部** — 评估核心能力是基础
2. **阶段三全部** — 合规是硬门槛，缺了进不了政企市场
3. **阶段二可选** — 先做 2.1 AI 恶意包检测，2.2/2.3/2.4 可延后

### 风险矩阵

| 风险 | 概率 | 影响 | 应对 |
|------|------|------|------|
| 外部引擎（DepReach/Trivy）版本兼容 | 中 | 高 | 锁定版本 + 自动化回归 |
| AI 模型误报致报告不可信 | 中 | 高 | 高阈值(0.9) + "AI 推测"标注 |
| 信创环境未预见的 Bug | 中 | 中 | 提前申请测试机 + 厂商支持 |
| CNNVD 数据获取合规问题 | 低 | 高 | 仅使用公开数据 + 用户自有数据 |
| LLM API 成本失控 | 低 | 中 | 默关闭 + 用户授权 + 缓存 |

### 与现有项目的集成路径

所有新增功能均作为**可选增强**集成到现有扫描管线中：

```
现有管线入口（无变化）:
  cli/entry.py → cli/scan_engine.py

新增开关:
  --enable-llm          (2.3 LLM 版本抽取)
  --anonymize-paths     (3.4 路径脱敏)
  --audit-log           (3.4 审计日志)
  --report-template     (1.2 报告模板切换: default|evaluation)
  --trivy-scan-type     (1.5 扫描模式: fs|image)
  --enable-summary      (2.4 自动摘要)

无开关自动增强:
  1.1 可达性因子（已就绪，自动生效）
  1.3 国内漏洞库（自动加载 sqlite 索引）
  1.4 增强版版本匹配（自动降级到规则）
  2.1 AI 模型微调（加载 ONNX 自动生效）
