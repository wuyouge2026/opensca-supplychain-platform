# RuleHub 部署手册

本手册覆盖部署包的安装、验收与日常运维。架构与 API 细节见 [README.md](README.md)。

## 1. 包内容

```
rulehub-deploy-<版本>/
├── rulehub/            # 服务端（FastAPI）
├── rulehub_client/     # 组件侧更新代理（零第三方依赖）
├── tests/              # 部署后自检测试（可选，需 pytest+httpx）
├── scripts/            # 安装/自检/Token/打包脚本
├── deploy/
│   ├── nginx-rulehub.conf        # HTTPS 反代示例
│   └── systemd/                  # Linux 服务单元（服务端 + 更新代理）
├── Dockerfile
├── docker-compose.rulehub.yml    # Docker 部署编排
├── requirements.txt
├── .env.example                  # 环境配置模板
├── INSTALL.md / README.md / CHANGELOG.md / VERSION
└── SHA256SUMS.txt                # 包内文件校验清单
```

## 2. 部署前自检

```bash
# Linux / macOS
python3 scripts/preflight_check.py --port 8300 --data-dir ./data
# Windows PowerShell
python scripts\preflight_check.py -Port 8300 -DataDir .\data
```

全部 [OK] 输出 `PREFLIGHT OK`；[FAIL] 项按提示修复。

## 3. 方式一：Docker Compose（推荐）

```bash
# 1. 生成 Token 并写入 .env
ADMIN_TOKEN=$(python3 scripts/make_token.py)
READER_TOKEN=$(python3 scripts/make_token.py)
cat > .env <<EOF
RULEHUB_ADMIN_TOKEN=$ADMIN_TOKEN
RULEHUB_READER_TOKEN=$READER_TOKEN
EOF

# 2. 启动
docker compose -f docker-compose.rulehub.yml up -d --build

# 3. 验收
curl http://127.0.0.1:8300/api/v1/health
curl -H "Authorization: Bearer $READER_TOKEN" \
     http://127.0.0.1:8300/api/v1/auth/whoami   # -> {"name":"scanner","role":"reader"}

# 多实例（同步任务走独立 worker）
docker compose -f docker-compose.rulehub.yml --profile worker up -d
```

## 4. 方式二：裸机 Python

### Windows

```powershell
.\scripts\install.ps1 -Port 8300 -DataDir .\data
# 脚本完成 Token 生成、.env 写入、venv 依赖安装与自检，按输出启动：
cd <解包目录>; .\.venv\Scripts\python.exe -m rulehub serve --port 8300
```

### Linux

```bash
./scripts/install.sh --port 8300 --data-dir /var/lib/rulehub
# 前台启动：
cd <解包目录> && ./.venv/bin/python -m rulehub serve --port 8300
# 生产托管（systemd）：
sudo cp .env /etc/rulehub/rulehub.env && sudo chmod 600 /etc/rulehub/rulehub.env
sudo cp deploy/systemd/rulehub.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now rulehub
```

## 5. 组件节点接入（各检测组件机器）

组件节点只需 `rulehub_client/` 目录（零第三方依赖，Python ≥ 3.10）：

```bash
# 单次更新
python3 -m rulehub_client update --hub http://<rulehub>:8300 --token <reader-token> \
    --root /opt/opensca/libpack/current
# 常驻代理（每小时检查）
python3 -m rulehub_client daemon --hub http://<rulehub>:8300 --token <reader-token> \
    --root /opt/opensca/libpack/current --interval 3600
# 查看本地已应用版本
python3 -m rulehub_client status  --hub http://<rulehub>:8300 --token <reader-token> --root ...
```

Linux 节点可托管为 systemd 服务：`deploy/systemd/rulehub-agent.service`（改 HUB/Token 后 enable --now）。
`--root` 必须与组件的 `OPENSCA_LIBPACK_ROOT` 指向同一路径，更新即时生效。

## 6. 上线验收清单

- [ ] `GET /api/v1/health` 返回 ok
- [ ] 管理页 `GET /admin` 可打开，admin Token 登录可见默认通道
- [ ] reader Token `whoami` 返回 reader 角色
- [ ] 上传一个测试包（管理页"上传包"）并发布版本成功
- [ ] 组件节点 `rulehub_client update` 全量应用成功，`status` 显示已应用版本
- [ ] 二次发布后组件节点增量更新成功（日志 kind=incremental）
- [ ] 同通道重复触发 sync 返回 409（防重入生效）
- [ ] （生产）HTTPS 反代生效：浏览器访问 https:// 域名，证书有效

## 7. 故障排查

| 现象 | 排查 |
|------|------|
| 服务起不来，报端口占用 | `preflight_check.py` 第 3 项；换 `RULEHUB_PORT` |
| 组件 401 | Token 错误/被轮换移除；用 `/api/v1/auth/whoami` 验证 |
| 同步任务一直 running | 查 `GET /jobs/{id}`；超过 `RULEHUB_JOB_STALE_SECONDS` 会自动判僵死 |
| 同步 failed: 下载失败 | 出口网络/代理问题；重试（条件缓存命中后秒级）；确认 `RULEHUB_MAX_DOWNLOAD_MB` 是否误限 |
| 增量下载 409 | 基准版本已被保留策略清理；客户端自动回退全量，无需处理 |
| 磁盘增长 | 每通道保留 `RULEHUB_KEEP_VERSIONS` 个版本；trivy-db 等大通道建议 3 |
