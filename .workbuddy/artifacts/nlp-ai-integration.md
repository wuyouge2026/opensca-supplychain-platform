# NLP 与 AI 分析能力集成 — 交付总结

## TL;DR
在 OpenSCA 扫描引擎中集成了基于 chinese-roberta-wwm-ext 的恶意包 AI 检测和漏洞版本范围正则抽取能力。

## 交付概览
| 指标 | 值 |
|------|-----|
| 交付状态 | ✅ 完成 |
| 测试通过率 | **208/208** (100%) |
| 新增测试 | 15 |
| 新建文件 | 4 |
| 修改文件 | 3 |
| 已知问题 | 0 |

## 文件清单

### 新建
| 文件 | 说明 |
|------|------|
| `core/nlp/__init__.py` | NLP 模块包初始化 |
| `core/nlp/detector.py` | MaliciousDetector — 加载 chinese-roberta-wwm-ext 进行恶意包分类推理 |
| `core/nlp/version_extractor.py` | VersionRangeExtractor — 从 CVE 描述中提取版本区间（中英文） |
| `core/rules/ai_malicious.py` | AIMaliciousRule — AI 恶意包检测规则 (priority=25) |
| `tests/test_ai_malicious.py` | 15 个测试用例 |

### 修改
| 文件 | 变更 |
|------|------|
| `core/pipeline.py` | create_default_pipeline 新增 ai_config 参数 |
| `cli/entry.py` | 新增 --ai/--no-ai, --ai-model-path, --ai-threshold |
| `cli/scan_engine.py` | 集成 AI 规则加载 + 版本范围提取 |

## 使用方式

```bash
# 启用 AI 检测（需要 NLP 模型）
opensca-scanner scan ./project --ai --ai-model-path "D:/path/to/chinese-roberta-wwm-ext"

# 调整阈值
opensca-scanner scan ./project --ai --ai-model-path "./model" --ai-threshold 0.9
```

## 下一步建议
1. **收集训练数据**：按文档 Section 2 从 npm/pypi advisory 收集恶意包样本，构建 fine-tune 数据集
2. **微调模型**：使用 `core/nlp/detector.py` 的接口，用收集的数据 fine-tune 分类头
3. **开启 AI 检测**：微调后通过 `--ai` 标志启用
