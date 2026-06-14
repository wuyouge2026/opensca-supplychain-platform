# 可达性分析限制说明

> 文档版本: v1.0 | 2026-06-14

---

## 概述

可达性分析（Reachability Analysis）用于判断漏洞是否在代码的实际执行路径中被调用。
不同于仅基于依赖版本的静态扫描，可达性分析能有效降低误报率。

当前 DepReach 引擎对各语言的支持程度不同，本文档说明其限制。

---

## 语言支持矩阵

| 语言 | 可达性分析 | DepReach 支持 | 说明 |
|------|-----------|---------------|------|
| **Java** | ✅ 良好 | 完整 | Maven/Gradle 项目有完整的调用图分析 |
| **JavaScript** | 🟡 部分 | 部分支持 | npm/yarn 项目支持，动态 import 场景受限 |
| **TypeScript** | 🟡 部分 | 部分支持 | 需编译为 JS 后进行可达性分析 |
| **Python** | 🟡 部分 | 部分支持 | 依赖类型注解和静态分析能力 |
| **Go** | ❌ 不支持 | 无 | DepReach 未实现 Go 调用图分析 |
| **Rust** | ❌ 不支持 | 无 | DepReach 未实现 Rust 调用图分析 |
| **C/C++** | ❌ 不支持 | 无 | DepReach 未实现 C/C++ 调用图分析 |
| **C#** | ❌ 不支持 | 无 | DepReach 未实现 C# 调用图分析 |
| **Ruby** | ❌ 不支持 | 无 | DepReach 未实现 Ruby 调用图分析 |
| **PHP** | ❌ 不支持 | 无 | DepReach 未实现 PHP 调用图分析 |

---

## 影响与缓解

### 对不可达语言的处理

对于不支持可达性分析的语言：

1. **报告中标注 Disclaimer** — 在漏洞条目中明确标注"未进行可达性分析"
2. **严重性基于 CVSS** — 漏洞级别仍基于 CVSS 评分，不受影响
3. **手动验证建议** — 建议安全工程师人工审查高危漏洞的调用路径

### Java 调用图预处理

对于 Java 项目，引擎会尝试自动执行以下预处理：

1. 检测 Maven/Gradle 构建工具
2. 扫描已编译的 `.class` 文件
3. 如安装了 Maven CLI，可尝试自动编译（`mvn compile -DskipTests`）
4. 生成的调用图传递给 DepReach 以提高分析精度

### LLM 辅助分析（实验性）

对于 critical/high 级别的漏洞，可启用 LLM 辅助分析：

```bash
# CLI 启用
opensca-scanner scan ./project --enable-llm --llm-api-key sk-xxx

# API 启用
POST /api/scan
{
  "project_path": "./project",
  "enable_llm": true,
  "llm_api_key": "sk-xxx"
}
```

LLM 会根据漏洞描述和调用路径上下文，判断漏洞是否可被利用。
注意：LLM 分析结果仅供参考，不应作为唯一决策依据。

---

## 报告示例

在报告中，可达性分析结果呈现为：

```
[CVE-2024-XXXX] log4j-core@2.14.1
  严重性: CRITICAL  |  CVSS: 10.0
  可达性: ✅ 可达 (DepReach)
  调用路径: org.example.App.main() → log4j.Logger.error()

[CVE-2024-XXXX] go-package@1.0.0
  严重性: HIGH  |  CVSS: 7.5
  可达性: ⚠️ 未分析 (Go 语言暂不支持可达性分析)
```

---

## 未来计划

- 集成 CodeQL 路径查询用于 Java 可达性（需额外部署）
- 扩展 DepReach 对更多语言的支持
- 基于运行时追踪的动态可达性分析
