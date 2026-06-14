# 供应链安全风险评估软件 — 开发计划清单

> 基于《技术开发方案（补齐差距版）》文档解析生成

---

## 一、P0 代码问题修复（5.5 人天）

| 序号 | 修复项 | 优先级 | 估时 |
|------|--------|--------|------|
| 1 | 问题清单中的 P0 安全/功能缺陷 | P0 | 5.5人天 |

## 二、P1 代码问题修复（17 人天）

| 序号 | 修复项 | 优先级 | 估时 |
|------|--------|--------|------|
| 1 | 问题清单中的 P1 功能/可靠性缺陷 | P1 | 17人天 |

---

## 三、P0 新功能开发

### 3.1 AI 误报识别与降噪（2-3 周）

**后端**
- [ ] 收集已复核风险数据（findings + review_records）
- [ ] 特征工程：TF-IDF / CVE ID / CVSS / 引擎来源
- [ ] 训练 LogisticRegression / XGBoost 模型
- [ ] POST /findings/{id}/ai-suggestion 接口

**前端**
- [ ] "AI 建议：疑似误报" 标签展示

### 3.2 二进制固件分析（3-4 周）

**后端**
- [ ] 集成 binwalk 固件解包
- [ ] 解包后 Trivy 系统包扫描
- [ ] ELF 二进制字符串指纹匹配
- [ ] POST /projects/{id}/firmware 上传接口
- [ ] MinIO 存储集成
- [ ] 异步任务链：解包 → 扫描 → 合并

**前端**
- [ ] 固件上传页面
- [ ] 固件扫描结果展示

---

## 四、P1 新功能开发

### 4.1 漏洞影响范围追溯（2-3 周）

- [ ] 建立 vulnerability_impact 物化视图
- [ ] GET /vulnerabilities/{id}/impact 接口
- [ ] 前端"影响范围"标签页 + 导出

### 4.2 代码仓库自动触发扫描（2 周）

- [ ] POST /webhooks/gitlab 端点（签名验证）
- [ ] POST /webhooks/github 端点
- [ ] payload 解析（仓库URL/分支/commit ID）
- [ ] 自动 clone + 扫描 + 结果关联项目
- [ ] Webhook 配置管理页面

### 4.3 私有仓库扫描接入（2 周）

- [ ] Nexus REST API 集成（获取组件）
- [ ] Artifactory AQL 查询集成
- [ ] 增量扫描机制（记录时间戳）
- [ ] 前端镜像仓库管理页面

### 4.4 加密算法合规检测（1-2 周）

- [ ] 扩展 Semgrep 规则集（加密算法检测）
- [ ] Java/Python/Go/JS 规则编写
- [ ] encryption_risk 风险类型注册
- [ ] 前端合规报告展示

---

## 五、P2 后续迭代

### 5.1 AI 自动修复建议（3-4 周）

- [ ] 集成 DeepSeek / Qwen API
- [ ] Prompt 模板构建
- [ ] "AI 修复建议" 按钮（前端）
- [ ] 按需调用（节省成本）

### 5.2 多源情报实时预警（3 周）

- [ ] 定时任务（每6h）拉取 NVD/CNNVD/GitHub Advisory
- [ ] 版本范围匹配存量组件
- [ ] 自动创建风险发现（"待确认"）
- [ ] 钉钉/飞书/邮件推送

---

## 六、架构演进与基础设施

### 6.1 核心组件替换
- [ ] **Celery** 替代进程内队列（分布式任务）
- [ ] **PostgreSQL** 替代 JSON 文件存储
- [ ] **MinIO** 制品存储
- [ ] **Redis** 任务队列 + 缓存
- [ ] **Elasticsearch** 日志检索

### 6.2 容器化
- [ ] Dockerfile：后端 / 前端 / Celery worker / Celery beat
- [ ] docker-compose.yml：PostgreSQL + Redis + MinIO + Nginx
- [ ] Helm Chart 高可用部署

### 6.3 CI/CD
- [ ] GitHub Actions：pytest + ruff + mypy + npm test + build
- [ ] 镜像构建与推送
- [ ] 集成测试（Webhook 模拟、扫描流程）

### 6.4 监控
- [ ] Prometheus + Grafana（API QPS / 队列 / Worker 状态）
- [ ] ELK / Loki 日志聚合

---

## 七、交付物清单

| # | 交付物 | 说明 |
|---|--------|------|
| 1 | 修复后源码仓库 | 含 P0/P1 全部修复 |
| 2 | 模块代码 + 单元测试 | AI / 固件 / 仓库 / Webhook 等 |
| 3 | API 文档 | OpenAPI / Swagger 更新 |
| 4 | 部署文档 | Docker Compose / Helm Chart |
| 5 | 前端构建产物 | 可直接用于生产 |
| 6 | 用户手册 | AI 误报 / 固件上传 / Webhook 配置 |
| 7 | 演示视频 | 关键功能展示 |

---

## 八、时间估计

| 阶段 | 工期 | 说明 |
|------|------|------|
| P0 修复 | 3 天 | 5.5人天 |
| P1 修复 | 9 天 | 17人天 |
| P0 功能 | 5-7 周 | AI识别 + 固件分析 |
| P1 功能 | 7-10 周 | 4项功能并行开发 |
| P2 迭代 | +6 周 | AI修复 + 情报预警 |
| 架构部署 | 2-3 周 | 并行进行 |
| **总计** | **~12 周** | **约 120 人天（不含 P2）** |
