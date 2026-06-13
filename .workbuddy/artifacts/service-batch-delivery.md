# FastAPI 服务化 + 批量扫描 — 交付总结

## TL;DR
在 OpenSCA 引擎中增加了 REST API 服务和批量扫描能力，支持远程调用和批量处理。

## 交付概览
| 指标 | 值 |
|------|-----|
| 交付状态 | ✅ 完成 |
| 测试通过率 | **217/217** (100%) |
| 新增测试 | 9 |
| 新建文件 | 5 |
| 修改文件 | 2 |
| 已知问题 | 0 |

## 文件清单

### 新建
| 文件 | 说明 |
|------|------|
| `service/__init__.py` | service 包初始化 |
| `service/schemas.py` | API Schema（4 个 Pydantic 模型） |
| `service/fastapi_app.py` | FastAPI 应用（4 个端点） |
| `service/batch_scanner.py` | 批量扫描器（加载 + 扫描 + 汇总） |
| `tests/test_batch_scanner.py` | 5 个批量扫描测试 |

### 修改
| 文件 | 变更 |
|------|------|
| `cli/entry.py` | 新增 `serve` 和 `scan-multi` 命令 |
| `tests/test_service.py` | 4 个 API 测试 |

## API 使用

```bash
# 启动服务
opensca-scanner serve --host 0.0.0.0 --port 8000

# 提交扫描
curl -X POST http://localhost:8000/scan \
  -H "Content-Type: application/json" \
  -d '{"project_path": "./myproject", "formats": ["json"]}'

# 查询结果
curl http://localhost:8000/scan/{scan_id}

# 批量扫描
opensca-scanner scan-multi projects.txt -o ./batch_output
```

## API 文档
启动服务后访问 `http://localhost:8000/docs` 查看 Swagger UI。

## 项目总进度

| 项目 | 状态 |
|------|------|
| P0: PDF 导出 | ✅ |
| P0: SBOM 清单页 | ✅ |
| P0: 许可证分析页 | ✅ |
| P1: JSON stdout 管道 | ✅ |
| P2: 自定义规则 | ✅ |
| P2: NLP + AI 分析 | ✅ |
| **P2: FastAPI 服务化** | **✅ 刚完成** |
| **P2: 批量扫描** | **✅ 刚完成** |
| P2: 文档体系 | ❌ |
| P2: 构建脚本 | ❌ |
