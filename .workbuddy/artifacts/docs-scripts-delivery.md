# 文档体系 + 构建脚本 — 交付总结

## TL;DR
完成了全部项目文档（README + 用户手册）和构建脚本。

## 交付概览
| 指标 | 值 |
|------|-----|
| 交付状态 | ✅ 完成 |
| 新建/重写文档 | 2 份 |
| 新建脚本 | 3 个 |

## 文件清单

### 文档
| 文件 | 说明 |
|------|------|
| `README.md` | 重写：项目概述、快速开始、核心功能、项目结构 |
| `docs/user_manual.md` | **新建**：完整用户手册（11 章） |

**用户手册涵盖：**
1. 简介 — 产品定位与核心能力
2. 安装与配置 — 环境要求、安装步骤、验证
3. CLI 命令 — scan / serve / scan-multi / version
4. 风险检测规则 — 6 条内置规则的详细说明
5. 自定义规则 — YAML/JSON 格式、匹配类型、模板变量
6. AI 恶意包检测 — 模型加载、微调、阈值配置
7. 报告与评分 — 六维评分模型、风险等级、HTML/JSON/PDF 格式
8. REST API — /health, POST /scan, GET /scan/{id}, GET /scan
9. 批量扫描 — 文件格式、执行、汇总报告
10. 配置文件 — config.yaml 与规则数据文件
11. 常见问题 — 8 个 FAQ

### 脚本
| 文件 | 说明 |
|------|------|
| `scripts/install.sh` | 一键安装（支持 --dev/--pdf/--ai） |
| `scripts/build.sh` | 构建打包（--wheel/--sdist） |
| `scripts/test.sh` | 测试运行（--cov/--verbose） |
