# HTTPS / TLS 启用说明

> 最后更新：2026-12-15
> 相关文件：`nginx.conf`（默认仅 HTTP）、`deploy/tls/nginx.tls.conf.example`（TLS 模板）、
> `scripts/enable-tls.ps1`（证书生成与配置渲染）、`deploy/tls/docker-compose.tls.yml`（可选覆盖层）

## 1. 当前状态

- `nginx.conf` 的生效配置**只监听 80**，HTTPS/443 的旧注释块已替换为指向本说明的链接；现有 HTTP 部署不受任何影响。
- TLS 配置放在独立模板与可选的 compose 覆盖层中，默认不加载。
- 本次未启动/重建任何容器，HTTPS 尚未在运行环境启用。

## 2. 证书来源

| 场景 | 证书来源 | 说明 |
|---|---|---|
| 开发/内网验证 | 自签证书（`enable-tls.ps1` 生成） | 浏览器会有不受信提示；**不要用于生产** |
| 生产 | 受信 CA 签发（或企业内部 CA） | `deploy/tls/certs/opensca.crt` 必须是包含中间证书的 fullchain，`opensca.key` 为对应私钥 |

生成自签证书（默认输出到 `deploy/tls/certs/opensca.crt|key`，同时用模板渲染 `deploy/tls/nginx.tls.conf`）：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\enable-tls.ps1 -Hostname scan.example.com
# 已有证书但需要按新域名重新渲染配置时（不覆盖现有证书）：
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\enable-tls.ps1 -Hostname scan.example.com -SkipCert
# 确需重新生成并覆盖自签证书：
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\enable-tls.ps1 -Hostname scan.example.com -Force
```

脚本只接受字母/数字/点/短横线组成的合法域名；会校验 `openssl`（Git for Windows 自带）、私钥权限保护由运维负责。生成的 `deploy/tls/certs/` 与 `deploy/tls/nginx.tls.conf` 已加入 `.gitignore`，**不要把私钥提交到 Git**。

生产使用真实证书：将 CA 提供的 fullchain 与私钥分别放到 `deploy/tls/certs/opensca.crt`、`deploy/tls/certs/opensca.key`，然后执行上面的 `-SkipCert` 命令渲染配置（或手工复制模板并替换 `scan.example.com`）。

证书续期：替换 `deploy/tls/certs/` 下文件后重载/重建 web 容器；如使用自签脚本，重新执行 `-Force`；如使用 ACME，按所选客户端在 80 server 上开放 `/.well-known/acme-challenge/` 后自动续期。

## 3. 启用步骤

前置条件：证书与 `deploy/tls/nginx.tls.conf` 已就绪，且当前 HTTP 验证正常。`deploy/tls/docker-compose.tls.yml` 用 `!override` 将 web 的挂载替换为：

- `./deploy/tls/nginx.tls.conf -> /etc/nginx/conf.d/default.conf:ro`（包含 80→443 301 与 443 HTTPS server）
- `./deploy/tls/certs -> /etc/nginx/ssl:ro`
- 端口映射 `80:80` 与 `443:443`

执行：

```bash
docker compose -f docker-compose.yml -f deploy/tls/docker-compose.tls.yml up -d web
```

只重建 `web`，不影响其他容器。若此前已有 web 容器，Compose 会更新挂载和端口并重建它。首次启用前建议确认 443 未被占用。查看日志/配置错误：

```bash
docker compose -f docker-compose.yml -f deploy/tls/docker-compose.tls.yml logs --tail=100 web
```

## 4. TLS 与安全头策略

模板已包含：

- `listen 443 ssl; http2 on;`（镜像固定 `nginx:1.27-alpine`）
- `ssl_protocols TLSv1.2 TLSv1.3;`，`ssl_ciphers HIGH:!aNULL:!MD5;`，`ssl_prefer_server_ciphers on;`
- 80 端口 server 统一 `return 301 https://$host$request_uri;`
- HSTS：`Strict-Transport-Security "max-age=31536000" always`。由于 nginx 的 `add_header` 继承规则，模板在带自定义 `add_header` 的 location 中也重复设置了 HSTS，确保 HTML/静态资源/接口响应均带该头；如确认所有子域都已 HTTPS，再考虑追加 `includeSubDomains`（不要贸然 preload）。
- 保留原有的 CSP、`X-Frame-Options`、`X-Content-Type-Options`、Referrer-Policy 等头。
- `/api/` 反代继续传递 `X-Forwarded-Proto $scheme`（TLS server 下为 `https`），`/s3/` 仍按 MinIO 签名要求改写 `Host: minio:9000`。

**回滚**：`docker compose up -d web` 会用基础 `nginx.conf` 与基础端口（仅 80）重建 web。注意浏览器访问过 HTTPS 后因 HSTS 可能在 max-age 内强制 HTTPS，回滚前应评估 HSTS 影响（测试阶段可先把 max-age 设短）。

## 5. 启用后验证清单

```bash
# 1) HTTP 跳转
curl -I http://<域名>/
# 期望：301，Location: https://<域名>/

# 2) HTTPS 首页
curl -kI https://<域名>/
# 期望：200，响应头含 Strict-Transport-Security、Content-Security-Policy、X-Frame-Options

# 3) 后端接口经 HTTPS 可达
curl -kI https://<域名>/api/health

# 4) 证书链/域名校验（自签用 -k 或导入信任；生产不应使用 -k）
openssl s_client -connect <域名>:443 -servername <域名> -showcerts </dev/null
# 期望：Verify return code: 0 (ok)，证书 SAN 包含 <域名>

# 5) 浏览器开发者工具确认无混合内容/证书错误；大文件上传与 /s3/ 预签名上传/下载各测一次
```

若证书校验失败或页面无法加载：查看 `docker compose logs web`、确认证书路径与容器内 `/etc/nginx/ssl/opensca.{crt,key}` 存在、确认域名与证书 CN/SAN 一致；再执行回滚命令恢复 HTTP。

> 本次交付只验证了 compose 覆盖配置可解析（`docker compose config --quiet`）以及证书生成/配置渲染脚本；由于约束不启动/重建容器，实际 nginx 加载 443 配置与浏览器访问需运维在维护窗口完成并记录。
