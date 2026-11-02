# A-10 部署版本化与回滚 Runbook

> 对应整改清单 A-10（P1，工程可靠性）。生效日期：2026-11-01。

## 1. 版本规则

| 产物 | tag | 来源 |
|---|---|---|
| spring-api 镜像 | `opensca/spring-api:<VERSION>-<git_sha8>` | opensca/VERSION + git 短哈希 |
| scanner 镜像（api/worker/beat） | `opensca-scanner:<VERSION>-<git_sha8>` | 同上 |
| 构建标识 | 镜像内 `/app/BUILD_INFO` + OCI label | Dockerfile ARG GIT_SHA/BUILD_TIME |

本地临时起服务不设 tag 时回落 `local`/`latest`，与旧行为等价。

## 2. 部署

```powershell
# 开发形态（保留源码 bind-mount，改代码重启生效）
cd D:\AI编程项目\供应链
.\deploy-containers.ps1

# 生产/交付形态（镜像内代码，去源码挂载——prod parity）
.\deploy-containers.ps1 -ProdShape

# 只部署不构建（镜像已在别处构建/导入）
.\deploy-containers.ps1 -SkipBuild
```

每次部署把当前 tag 写入 `D:\AI编程项目\供应链\.deploy-state.json`
（`current` ← 本次，`previous` ← 上次），这是回滚的依据。

## 3. 版本确认

```powershell
docker exec opensca-spring-api cat /app/BUILD_INFO
docker inspect opensca-spring-api --format '{{ index .Config.Labels "org.opencontainers.image.revision" }}'
docker exec opensca-worker cat /app/VERSION
```

## 4. 回滚

```powershell
.\deploy-containers.ps1 -Rollback
```

执行动作：读 `.deploy-state.json` 的 `previous`，用旧 tag 重新 `up -d`
spring-api/api/worker/beat（web 是静态文件挂载，无需回滚）。

**手工回滚**（state 文件丢失时）：从 registry/本地镜像列表找上一个
`<VERSION>-<sha>` tag，设置 `SPRING_API_TAG`/`SCANNER_TAG` 环境变量后
`docker compose up -d spring-api api worker beat`。

## 5. 数据兼容注意

- Spring 含 Flyway 迁移（V18/V19 起），**回滚旧镜像不会自动撤销数据库结构**。
  V18（finding.rule_id 列）对旧镜像向后兼容（多一列不影响旧代码）；
  V19（sys_user.must_change_password）同理。若必须彻底回退数据库，
  手工执行 `spring-api/src/main/resources/db/rollback/V10|V11 *.rollback.sql`，
  执行前先备份（`mysqldump`）。
- 规则：**先回滚应用，观察后再决定是否回滚 DDL**；列多出来不报错，删错了才报错。

## 6. 已知限制

- 镜像仓库为本地 Docker（无远端 push）；跨机交付用 `docker save/load` 携带 tag。
- 基础镜像（maven/temurin）拉取受出口限速影响，首次构建建议在网络空闲窗口执行。
