# 本机 ESG 环境跑测试 Runbook（2026-12-20）

> 背景：本机终端防护（ESG）对 JVM 的临时目录与 Docker 命名管道有拦截规则，
> 不加处理时后端 `mvn test` 与前端 `npm run build` 会随机炸出 AccessDenied。
> 本文固化当前可用的完整跑法与债务清单；CI / Docker 可达环境不受影响。
> 起因与判例记录见 `web/.cache/tmp` 之外的两条 ledger Ruling
> （2026-12-20 P1 批次：「本机 mvn test 需 -P='!local-esg-tmpdir' …」；R1 集成测试：docker 管道被拦）。

## 1. 后端 `mvn test`（本机必带 profile 反激活）

```powershell
$env:JAVA_HOME = "D:\AI编程项目\供应链\_tools\jdk-21.0.13.1+2"
$env:TMP  = "D:\AI编程项目\供应链\opensca\spring-api\target\tmp"
$env:TEMP = "D:\AI编程项目\供应链\opensca\spring-api\target\tmp"
mvn -f spring-api/pom.xml "-P=!local-esg-tmpdir" test "-Dtest=<类名>" -DfailIfNoTests=false
```

- **`"-P=!local-esg-tmpdir"` 必须带（profile 反激活）**：`local-esg-tmpdir` profile 在
  `C:\mvn-tmp` 目录存在时自动激活（file-exists activation），而 ESG 现已拦截 JVM 对
  `C:\mvn-tmp` 的 createTempFile——该 profile 的 `-Djava.io.tmpdir=C:\mvn-tmp` 反成毒药
  （fork JVM 一启动就 AccessDenied）。反激活后走 Maven 默认 surefire 配置，配合上面的
  `TMP/TEMP` 重定向本机可全跑。
- `TMP/TEMP` 必须指向仓库内已存在目录（`spring-api\target\tmp`）：用户 TEMP 的 8.3 短名
  创建同样被 ESG 拦为 AccessDenied（2026-12-19 判例）。
- CI / 他机（无 `C:\mvn-tmp` 目录）profile 不激活，照常 `mvn test` 即可，无需任何参数。

## 2. pom `local-esg-tmpdir` profile 的排除类与恢复路径

profile（`spring-api/pom.xml`）激活时排除两个被 ESG 特征规则误伤的测试类：

| 测试类 | 症状（2026-12-19） |
|---|---|
| `CopilotSkillToolsTest` | 9/9 AccessDenied @TempDir（对「SkillTools 字样的 AI 工具执行」特征误伤） |
| `ScanServiceArtifactHashTest` | MockMaker 初始化失败 + fork Java heap space，单类重试仍复现 |

两类在 CI / 他机均可跑，本机排除纯属环境规避。

**恢复路径（ESG 白名单配好后）**：删除 `C:\mvn-tmp` 目录 → profile 的 file-exists 激活
条件不再满足，自动回到默认 surefire 配置（无硬编码 tmpdir、不排除任何类），全量测试
自动恢复；无需改 pom。也可等价地在本机跑 `-P=!local-esg-tmpdir`（当前本文档的推荐跑法）。

**Testcontainers 集成测试在本机必然 skip**（`StageGateRejectionIntegrationTest`、
`ScanCallbackIngestIntegrationTest`）：ESG 拦 JVM 对 docker 命名管道的读写，
Testcontainers 探测不到 Docker 环境即跳过——真库验证需 CI / Docker 可达环境，
本机 skip 是预期行为不是回归。

**JNA 参数（供 ESG 白名单后使用，当前未入库）**：
`-Djna.tmpdir=C:\mvn-tmp -Djna.boot.library.path=C:\mvn-tmp\jna-boot`
（jna-boot 下 DLL 已预提取）——R1 集成测试时的 workaround，白名单后若 JNA 解包
仍被拦可启用。

## 3. 前端 `npm test` / `npm run build`（TMP 重定向）

```powershell
$env:TMP  = "D:\AI编程项目\供应链\opensca\web\node_modules\.esbuild-tmp"
$env:TEMP = "D:\AI编程项目\供应链\opensca\web\node_modules\.esbuild-tmp"
npm test          # 基线 96 文件 / 790 用例，只增不减
npm run build     # 行为改动后必跑；vite/esbuild 落临时文件被 ESG 拦用户 TEMP
```

`web\node_modules\.esbuild-tmp` 目录需预先存在（esbuild 不会自建）。

## 4. 已自愈的债务（无需处理，留档）

- **inline MockMaker 入库后自愈**：`CustomerReportServiceTest` / `CustomerScopeTest`
  曾因 subclass MockMaker 需要额外类文件落盘被 ESG 拦（2026-12-19 判例）；
  `mockito-inline` MockMaker 配置入库后两测试类恢复正常，不再需要任何手工规避。
- 早期判例中「全量套件 mockStatic 环境错误」项随 inline MockMaker 一并消失
  （CopilotActionService ConfirmTest 等 static-mock 用例本机可跑）。
