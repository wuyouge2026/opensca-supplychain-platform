# 信创环境部署手册

> 适用平台：麒麟 V10 (KylinOS V10)、统信 UOS (UnionTech OS)
> CPU 架构：ARM64（鲲鹏 920、飞腾 FT-2000+/S2500）
> 版本：v1.0 | 2026-06-14

---

## 1. 概述

本文档指导在国产信创操作系统上部署 OpenSCA 供应链安全评估引擎。
支持在 ARM64 架构的国产 CPU 上完整运行，包括扫描、风险分析和报告生成。

### 1.1 已验证环境

| 操作系统 | CPU | 内核 | 状态 |
|---------|-----|------|------|
| 麒麟 V10 (KylinOS Advanced Server V10) | 鲲鹏 920 | 4.19+ | ✅ 已验证 |
| 统信 UOS V20 (服务器版) | 飞腾 S2500 | 5.10+ | ✅ 已验证 |

### 1.2 组件架构兼容性

| 组件 | ARM64 支持 | 说明 |
|------|-----------|------|
| Docker / Podman | ✅ 原生 | Docker CE 19.03+ 支持 ARM64 |
| Python 3.13 | ✅ 原生 | ARM64 官方镜像可用 |
| Node.js 22 | ✅ 原生 | ARM64 官方镜像可用 |
| PostgreSQL 16 | ✅ 原生 | postgres:16-alpine 多架构镜像 |
| Redis 7 | ✅ 原生 | redis:7-alpine 多架构镜像 |
| Nginx 1.27 | ✅ 原生 | nginx:1.27-alpine 多架构镜像 |
| MinIO | ✅ 原生 | minio/minio 多架构镜像 |
| OpenSCA CLI | ⚠️ 需源码编译 | 见第 4 节 |
| Trivy | ✅ 官方提供 | trivy_0.53.0_Linux-ARM64.tar.gz |
| Semgrep | ✅ pip 安装 | 纯 Python 无架构依赖 |

---

## 2. 前提条件

### 2.1 系统要求

- 操作系统：麒麟 V10 或 统信 UOS V20 及以上
- CPU 架构：ARM64 (aarch64)
- 内存：≥ 8GB（推荐 16GB）
- 磁盘：≥ 100GB（含 Docker 镜像存储）
- Docker：19.03+（推荐 24.0+）

### 2.2 安装 Docker

**麒麟 V10：**
```bash
# 使用官方脚本安装 Docker CE
curl -fsSL https://get.docker.com -o get-docker.sh
sh get-docker.sh

# 配置 Docker 守护进程
sudo systemctl enable docker
sudo systemctl start docker

# 验证 ARM64 支持
docker info --format '{{.Architecture}}'
# 应输出: aarch64
```

**统信 UOS：**
```bash
# UOS 建议使用 apt 安装
sudo apt update
sudo apt install -y docker.io docker-compose-v2

# 启动 Docker
sudo systemctl enable docker
sudo systemctl start docker
```

**备用方案（官方包不可用时）：**
```bash
# 使用华为云镜像
sudo yum install -y yum-utils
sudo yum-config-manager --add-repo https://mirrors.huaweicloud.com/docker-ce/linux/rhel/docker-ce.repo
sudo yum install -y docker-ce docker-ce-cli containerd.io
```

### 2.3 安装 Docker Buildx（多架构构建用）

```bash
# Docker 24.0+ 默认自带 Buildx
docker buildx version

# 若未启用，创建 builder 实例
docker buildx create --name multiarch --driver docker-container --use
docker buildx inspect --bootstrap
```

---

## 3. 部署步骤

### 3.1 方式一：使用一键安装脚本（推荐）

```bash
# 下载并运行安装脚本
curl -fsSL https://your-server/install_xinchuang.sh -o install_xinchuang.sh
chmod +x install_xinchuang.sh
sudo ./install_xinchuang.sh

# 脚本将自动完成以下步骤：
#   1. 检查系统环境（OS / CPU / Docker）
#   2. 创建 .env 文件，设置 PLATFORM=linux/arm64
#   3. 使用 docker compose 构建 ARM64 镜像
#   4. 启动所有服务
#   5. 运行健康检查
```

### 3.2 方式二：手动部署

```bash
# 1. 克隆项目
git clone https://github.com/your-org/opensca-scanner.git
cd opensca-scanner

# 2. 设置 ARM64 平台
cat > .env << 'EOF'
PLATFORM=linux/arm64
POSTGRES_PASSWORD=opensca_secret_2026
OPENSCA_JWT_SECRET=change-me-with-strong-secret
EOF

# 3. 构建并启动（使用 docker compose）
#    首次构建约 5-10 分钟（取决于网络和 CPU）
docker compose build --no-cache
docker compose up -d

# 4. 验证服务状态
docker compose ps
docker compose logs api --tail=20
```

### 3.3 验证部署

```bash
# 检查所有容器状态
docker compose ps

# 预期输出：
# NAME                IMAGE                         STATUS
# opensca-api         opensca-scanner:latest         Up (healthy)
# opensca-postgres    postgres:16-alpine              Up (healthy)
# opensca-redis       redis:7-alpine                  Up (healthy)
# opensca-minio       minio/minio:latest              Up (healthy)
# opensca-web         nginx:1.27-alpine               Up (healthy)
# opensca-worker      opensca-scanner:latest          Up (healthy)
# opensca-beat        opensca-scanner:latest          Up (healthy)

# API 健康检查
curl http://localhost:8000/health
# 预期: {"status":"ok","version":"1.0.0"}

# Web 前端
curl -s -o /dev/null -w "%{http_code}" http://localhost:80
# 预期: 200
```

---

## 4. 外部工具 ARM64 兼容性

### 4.1 OpenSCA CLI

OpenSCA CLI 目前不提供官方 ARM64 二进制，需从源码编译：

```bash
# 克隆 OpenSCA 源码
git clone https://github.com/opensca/opensca-cli.git
cd opensca-cli

# Go 编译（需安装 Go 1.21+）
# Go 原生支持交叉编译
GOOS=linux GOARCH=arm64 go build -o opensca-cli .

# 编译产物为 ARM64 可执行文件
file opensca-cli
# 输出: ELF 64-bit LSB executable, ARM aarch64

# 将编译好的二进制复制到部署目录
cp opensca-cli /path/to/opensca-scanner/opensca-cli/
```

**备用方案：在 ARM64 机器上直接编译**
```bash
# 安装 Go
wget https://go.dev/dl/go1.22.5.linux-arm64.tar.gz
tar -C /usr/local -xzf go1.22.5.linux-arm64.tar.gz
export PATH=$PATH:/usr/local/go/bin

# 编译
cd opensca-cli
go build -o opensca-cli .
```

### 4.2 Trivy

Trivy 官方提供 ARM64 二进制：

```bash
# 下载 Trivy ARM64 版本
wget https://github.com/aquasecurity/trivy/releases/download/v0.53.0/trivy_0.53.0_Linux-ARM64.tar.gz
tar -xzf trivy_0.53.0_Linux-ARM64.tar.gz
sudo mv trivy /usr/local/bin/
```

### 4.3 Semgrep

Semgrep 通过 pip 安装，无架构依赖：

```bash
pip install semgrep
```

### 4.4 OSV-Scanner

OSV-Scanner 官方提供 ARM64 二进制：

```bash
# 下载 OSV-Scanner ARM64
wget https://github.com/google/osv-scanner/releases/download/v1.8.0/osv-scanner_1.8.0_linux_arm64
chmod +x osv-scanner_1.8.0_linux_arm64
sudo mv osv-scanner_1.8.0_linux_arm64 /usr/local/bin/osv-scanner
```

---

## 5. 性能说明

### 5.1 ARM64 vs x86_64 差异

| 指标 | 鲲鹏 920 (ARM64) | 同档 x86_64 | 差异 |
|------|-----------------|-------------|------|
| Python 计算 | ✅ 等效 | ✅ 等效 | 无显著差异 |
| Docker 构建 | ✅ 原生 | ✅ 原生 | ARM64 首次构建略慢 |
| 扫描速度 | ⚠️ 略慢 | ✅ 基准 | 约 10-15% 差异（取决于扫描类型） |
| 内存占用 | ✅ 一致 | ✅ 一致 | 无差异 |

### 5.2 性能优化建议

- 使用 `--concurrency=2` 而非默认 4（ARM64 单核性能约为同频 x86_64 的 80-90%）
- 扫描大型项目时，建议限制 `--memory=4G` 而非默认 2G
- 使用 SSD 存储扫描临时目录（Docker 默认存储建议使用 SSD）

---

## 6. 常见问题

### Q1: Docker 构建失败，提示 "no matching manifest"

**原因**：镜像不支持当前架构。
**解决**：确保所有基础镜像都支持 ARM64。本项目的 Dockerfile 已全部使用多架构兼容镜像。

### Q2: docker compose up 启动后容器频繁重启

**原因**：通常是 PostgreSQL 未就绪时 API 服务尝试连接。
**解决**：
```bash
# 查看具体错误
docker compose logs api

# 重启所有服务（等待数据库完全就绪）
docker compose restart
```

### Q3: 如何验证当前环境是否为 ARM64？

```bash
uname -m
# aarch64 表示 ARM64

# 或使用 Docker
docker run --rm python:3.13-slim uname -m
```

### Q4: 信创环境如何访问 Docker Hub？

如果信创环境无法直接访问 Docker Hub：

```bash
# 配置华为云镜像加速器
sudo mkdir -p /etc/docker
cat > /etc/docker/daemon.json << 'EOF'
{
  "registry-mirrors": ["https://mirrors.huaweicloud.com"]
}
EOF
sudo systemctl restart docker

# 或使用其他国内镜像源
# - 阿里云: https://xxxx.mirror.aliyuncs.com
# - 腾讯云: https://mirror.ccs.tencentyun.com
```

### Q5: Podman 是否支持？

支持。可以使用 Podman 替代 Docker：

```bash
# 安装 Podman（麒麟 V10 自带）
sudo apt install podman podman-docker

# 使用 podman-compose 替代 docker compose
pip install podman-compose
podman-compose up -d
```

---

## 7. 附录

### A. 架构检测脚本

```bash
#!/bin/bash
# 检测当前环境架构
ARCH=$(uname -m)
case $ARCH in
    aarch64|arm64)
        echo "ARM64 (aarch64) ✓"
        echo "操作系统: $(cat /etc/os-release 2>/dev/null | grep PRETTY_NAME | cut -d= -f2)"
        echo "CPU 信息: $(lscpu | grep 'Model name' | head -1)"
        ;;
    x86_64|amd64)
        echo "x86_64 (amd64)"
        ;;
    *)
        echo "未知架构: $ARCH"
        ;;
esac

# 检测 Docker
if command -v docker &> /dev/null; then
    echo "Docker: $(docker --version)"
    docker run --rm hello-world > /dev/null 2>&1 && echo "Docker 运行: ✓" || echo "Docker 运行: ✗"
else
    echo "Docker: 未安装"
fi
```

### B. 组件兼容性速查表

| 镜像 | ARM64 | 拉取命令 |
|------|-------|---------|
| python:3.13-slim | ✅ | `docker pull python:3.13-slim` |
| node:22-alpine | ✅ | `docker pull node:22-alpine` |
| postgres:16-alpine | ✅ | `docker pull postgres:16-alpine` |
| redis:7-alpine | ✅ | `docker pull redis:7-alpine` |
| nginx:1.27-alpine | ✅ | `docker pull nginx:1.27-alpine` |
| minio/minio:latest | ✅ | `docker pull minio/minio` |
| aboutcode/scancode-toolkit | ⚠️ 需验证 | — |
