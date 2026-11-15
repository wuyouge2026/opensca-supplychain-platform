# CHANGELOG

## 1.2.0（2026-11-05）

大库通道（trivy-db）全链路接入 + 真实上游同步实战修复：

### 服务端
- **上传流式化**：`POST /channels/{ch}/upload` 分块写临时文件（GB 级包不再整体载入内存）；
- **增量无益护栏**：变更内容超过目标内容总量一半时拒绝生成增量包（如 trivy-db 这类
  单一大文件库，版本间差异即整个文件），引导客户端回退全量；增量包 manifest
  增加 `target_total_size`；
- **malicious 源修复**：OSV GCS 的 `MALICIOUS/all.zip` 实际不存在（404），改用权威上游
  **ossf/malicious-packages** 仓库 tarball（可配 `malicious_tarball_url` 镜像）；
- **osv 通道产物结构修正**：`{生态}/all.zip`（与 osv-scanner 离线库约定一致）；
- **merge 同步语义**：`publish_from_dir(preserve_previous=True)`——同步只更新受管文件，
  保留上一版本中手动上传的平台自有规则（如 cn_vuln_db.json），不再被同步冲掉；
- **eol 源快速失败**：逐产品请求单次尝试，限流时缓存降级 + merge 兜底，不再拖慢整条链路；
- **启动清理遗留 running 任务**：进程重启后自动将中断的同步任务标记失败（防防重入永久阻塞）；
- **同秒同内容版本冲突幂等保护**。

### 客户端
- **下载流式化**：`download_to_file` 分块写盘 + 边下边算 sha256，大包不占内存；
- **文件型通道**（license-snapshot 等）：逐文件覆盖到 libpack 根，不做整目录替换；
- **增量决策增强**：up-to-date/增量均校验本地内容目录真实存在（state 与磁盘不一致时
  自动回退全量，防止无法恢复）；应用后清理临时包。

### 通道实况（本次接入后）
platform / osv（6 生态）/ semgrep-rules / license-snapshot / **trivy-db（1.7GB）** 均已
完成真实同步与平台分发；`scripts/stream_upload.py` 提供大文件流式上传工具。

## 1.1.1（2026-11-05）

客户端修复 + 平台接入配套：

- **rulehub_client**：全量更新时「服务端尚无版本的通道」不再计为失败
  （action=no-version / CLI 显示 SKIP）；新装环境仅部分通道有版本属常态。
- 供应链安全评估平台完成原生对接（opensca_scanner Celery 任务 +
  spring-api 状态转发），详见 README §3.5；部署包内容随之更新。

## 1.1.0（2026-11-05）

同步任务可靠性与大源优化、认证增强，形成独立部署包。

### 服务端
- **同步任务可靠性**：同通道同步防重入（重复触发返回 409）；僵死任务超时懒清理
  （`RULEHUB_JOB_STALE_SECONDS`，查询时判定并标记失败）；任务历史 API `GET /api/v1/jobs`。
- **可选 Celery 执行器**：配置 `RULEHUB_BROKER_URL` 后同步任务投递 Celery worker
  （`python -m rulehub worker`，与 API 共享数据卷），未配置保持零依赖线程模式。
- **大源同步优化**：ETag/Last-Modified 条件请求缓存（重复同步 304 复用，
  网络抖动降级使用缓存）；OSV/MALICIOUS/tarball 流式下载；下载体积护栏
  `RULEHUB_MAX_DOWNLOAD_MB`（超限中止并清理半成品，防磁盘写满）；EPSS Top N 可配
  （`upstream.epss_top`）；osv 通道默认 `ecosystems: []` 防误拉 GB 级生态。
- **认证增强**：同名多 Token 并存支持不中断轮换；`GET /api/v1/auth/whoami`；
  弱 Token（<16 字符）启动告警。
- **新增 `PATCH /api/v1/channels/{name}`**：在线更新通道 upstream/描述。

### 客户端
- CLI 参数支持子命令前后任意位置；损坏更新包防御（tar/JSON 异常包装为 UpdateError）。

### 部署
- 新增独立部署包构建（`scripts/build_deploy_package.py`）、
  Windows/Linux 安装脚本、部署前自检（preflight）、systemd 服务单元、
  nginx HTTPS 反代示例（TLS + 分频限流）。

## 1.0.0（2026-11-05）

首个版本：通道化管理（platform / trivy-db / osv / semgrep-rules / license-snapshot /
models / 自定义）、上游同步器（平台情报源 / OSV / GitHub tarball / URL 清单）、
版本化发布（内容哈希幂等、全量/增量更新包、保留策略）、REST API + 管理页、
rulehub_client 组件侧更新代理（增量优先、sha256 全链路校验、原子应用）。
