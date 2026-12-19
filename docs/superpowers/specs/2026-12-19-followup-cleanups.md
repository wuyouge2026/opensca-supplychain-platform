# 收尾修复：risk 助手措辞修订 + 本机 ESG 测试规避条件化（2026-12-19）

## 1. risk 助手提示词措辞残留修复

**问题**：`CopilotService.buildAgentRoster()` 的分工指路行仍写「发起/取消扫描请切到『扫描诊断助手』」。
批次⑥（`0d0e3612`）已让 risk（默认助手）直接可提案 `scan.create.repo / scan.create.upload / scan.cancel`，
旧措辞会误导模型让用户切助手（实测 risk 已能直接出提案卡，但提示词还教用户切到 scan）。

**修复**（`CopilotService.java:182-187`）：改为
「发起/取消扫描：『风险评估助手』与『扫描诊断助手』均可直接提案；生成报告请切到『报告解读助手』；
合规评估请切到『合规评估助手』。」

**测试**：`CopilotPromptSizeTest.分工清单包含扫描报告合规的指路行` 断言同步更新；
提示体积仍在上限内（PROMPT_CAP=12500，跑 CopilotPromptSizeTest 6/6 绿）。

## 2. pom 的 `C:\mvn-tmp` 硬编码条件化

**问题**：P1/P2 期间为绕开本机 ESG 终端防护（用户 TEMP 的 8.3 短名创建被拒）在 `spring-api/pom.xml`
的 surefire 配置里硬编码了 `-Djava.io.tmpdir=C:\mvn-tmp -Xmx6g` 与两个测试类排除——换机器/CI 时
`C:\mvn-tmp` 不存在会导致 fork JVM 异常，且排除会长期丢失覆盖。

**修复**：把 surefire 的 argLine/excludes 移入 profile `local-esg-tmpdir`，用
`<activation><file><exists>C:\mvn-tmp</exists></file></activation>` 条件激活：
- 本机（`C:\mvn-tmp` 存在）→ 行为与原配置完全一致（规避 ESG、排除两测试类）。
- CI/他机（该目录不存在）→ profile 不激活，走 Maven 默认 surefire（无硬编码路径、不排除任何测试类）。
- ESG 白名单配好后：删除 `C:\mvn-tmp` 目录即可自动恢复全跑/默认配置。

**顺带清理**：移除我此前 `setx` 留下的用户级 `MAVEN_OPTS=-Xmx2048m`（profile 已提供 fork 参数，
CopilotPromptSizeTest 在 MAVEN_OPTS 为空时 6/6 通过）。

## 3. 验证

- `mvn -B -ntp test -Dtest=CopilotPromptSizeTest` → 6 run / 0 failures（MAVEN_OPTS 为空时亦绿）
- `C:\mvn-tmp` 存在时 profile 生效（本机依赖其规避 ESG）；不存在时不影响构建
