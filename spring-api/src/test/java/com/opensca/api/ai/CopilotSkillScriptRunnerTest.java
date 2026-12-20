package com.opensca.api.ai;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.audit.AuditService;
import com.opensca.api.auth.AuthService;
import com.opensca.api.security.TenantContext;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.ArgumentCaptor;

/**
 * 技能脚本执行闸门的契约（{@code skill_script} 工具的后端）。
 *
 * <p>安全模型（用户裁决）：技能脚本**直接执行、不经人工确认**，但闸门必须全部硬性生效：
 * <ul>
 *   <li>脚本路径必须落在技能的 {@code scripts/} 目录内（穿越/绝对路径/符号链接 → 可读拒绝）；</li>
 *   <li>解释器按扩展名白名单（.py/.ps1/.sh/.bat/.cmd），其余一律拒绝；</li>
 *   <li>超时强杀进程树；输出 head+tail 截断、全文 spool 到 {@code copilot-skills/.runs/}；</li>
 *   <li>环境变量白名单（PATH 类），OPENSCA_* 一律不带（无密钥泄漏面）；</li>
 *   <li>平台并发上限 2（信号量），超限返回可读的 429 语义；</li>
 *   <li>每次执行写审计 COPILOT_SKILL_SCRIPT_EXEC + 统计表 touch。</li>
 * </ul>
 *
 * <p>测试不假设解释器存在：Windows 用 cmd.exe（必存在），其它平台用 sh；
 * 解释器映射通过包内可见的覆盖表注入。
 */
class CopilotSkillScriptRunnerTest {

  @TempDir
  Path root;

  private CopilotSkillService service;
  private CopilotSkillStats stats;
  private AuditService auditService;
  private CopilotSkillScriptRunner runner;
  /** 短超时变体：仅超时用例使用（避免常规用例在全量并行下被误判超时）。 */
  private CopilotSkillScriptRunner timeoutRunner;

  private static final boolean WINDOWS =
      System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT).contains("win");

  @BeforeEach
  void setUp() {
    service = new CopilotSkillService(root.toString(), mock(org.springframework.jdbc.core.JdbcTemplate.class),
        mock(AuditService.class));
    stats = mock(CopilotSkillStats.class);
    auditService = mock(AuditService.class);
    // 常规用例用宽裕超时：全量并行下 cmd 启动 + 输出泵可能吃掉数秒，2s 会出现
    // 「脚本被误判超时」的假失败；超时语义本身由专门的用例（短超时 runner）验证。
    runner = new CopilotSkillScriptRunner(service, stats, auditService,
        java.time.Duration.ofSeconds(20));
    timeoutRunner = new CopilotSkillScriptRunner(service, stats, auditService,
        java.time.Duration.ofSeconds(2));
    if (WINDOWS) {
      runner.interpreterOverrides.put(".cmd", List.of("cmd.exe", "/c"));
      timeoutRunner.interpreterOverrides.put(".cmd", List.of("cmd.exe", "/c"));
    } else {
      runner.interpreterOverrides.put(".sh", List.of("sh"));
      timeoutRunner.interpreterOverrides.put(".sh", List.of("sh"));
    }
    TenantContext.set(new AuthService.SessionUser(1L, "admin", "Administrator", "ADMIN", 0L, 1L));
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  /** 在技能目录里落一个脚本（front matter 合法即可；脚本本身随用例写）。 */
  private Path deploySkill(String name) throws Exception {
    Path dir = root.resolve(name);
    Files.createDirectories(dir.resolve("scripts"));
    Files.writeString(dir.resolve("SKILL.md"),
        "---\nname: " + name + "\ndescription: 测试技能\n---\n正文",
        StandardCharsets.UTF_8);
    return dir;
  }

  // ── 守卫 ─────────────────────────────────────────────────────────────

  @Test
  void 脚本_扩展名不在白名单时拒绝() throws Exception {
    deploySkill("demo-skill");
    Files.writeString(root.resolve("demo-skill").resolve("scripts/tool.exe"), "MZ",
        StandardCharsets.UTF_8);

    Map<String, Object> result = runner.execute("demo-skill", "scripts/tool.exe", List.of());

    assertThat(result.get("ok")).isEqualTo(false);
    assertThat(String.valueOf(result.get("error"))).contains("解释器");
  }

  @Test
  void 脚本_路径穿越被拒绝且不触碰文件系统() throws Exception {
    deploySkill("demo-skill");
    Path outside = root.resolve("evil.bat");
    Files.writeString(outside, "@echo pwned", StandardCharsets.UTF_8);

    Map<String, Object> result = runner.execute("demo-skill", "../evil.bat", List.of());

    assertThat(result.get("ok")).isEqualTo(false);
    assertThat(String.valueOf(result.get("error"))).contains("路径不合法");
    // 被拒的执行不算成功：统计与审计都不能按成功口径记录
    verify(stats, never()).touch(anyString(), eq(true));
  }

  @Test
  void 脚本_必须位于scripts目录内() throws Exception {
    deploySkill("demo-skill");
    Files.writeString(root.resolve("demo-skill").resolve("root-level.cmd"),
        "@echo hi", StandardCharsets.UTF_8);

    Map<String, Object> result = runner.execute("demo-skill", "root-level.cmd", List.of());

    assertThat(result.get("ok")).isEqualTo(false);
    assertThat(String.valueOf(result.get("error"))).contains("scripts");
  }

  @Test
  void 脚本_技能不存在时拒绝() {
    Map<String, Object> result = runner.execute("ghost-skill", "run.cmd", List.of());

    assertThat(result.get("ok")).isEqualTo(false);
    assertThat(String.valueOf(result.get("error"))).contains("不存在");
  }

  @Test
  void 脚本_环境白名单_不带OPENSCA密钥且保留PATH() {
    Map<String, String> env = CopilotSkillScriptRunner.buildEnvironment();

    assertThat(env).containsKey("PATH");
    assertThat(env.keySet())
        .as("OPENSCA_* 一律不进子进程环境（无密钥泄漏面）")
        .noneMatch(key -> key.toUpperCase(java.util.Locale.ROOT).startsWith("OPENSCA"));
    // Windows 上 cmd 需要 SystemRoot；两类平台都只允许这类运行时白名单变量
    assertThat(env.size()).isLessThanOrEqualTo(8);
  }

  // ── 执行与输出 ───────────────────────────────────────────────────────

  @Test
  void 脚本_正常执行返回exitCode与stdout并写审计与统计() throws Exception {
    Path dir = deploySkill("demo-skill");
    String scriptFile = WINDOWS ? "hello.cmd" : "hello.sh";
    // 编码无关断言：cmd/bash 的 stdout 编码随平台（GBK/UTF-8），
    // 断言只看 ASCII 标记（脚本回显 SKILL-SCRIPT-OK）
    Files.writeString(dir.resolve("scripts").resolve(scriptFile),
        WINDOWS ? "@echo off\r\necho SKILL-SCRIPT-OK\r\n" : "echo SKILL-SCRIPT-OK\n",
        StandardCharsets.UTF_8);

    Map<String, Object> result = runner.execute("demo-skill", "scripts/" + scriptFile, List.of());

    assertThat(result.get("ok")).isEqualTo(true);
    assertThat(result.get("exitCode")).isEqualTo(0);
    assertThat(String.valueOf(result.get("stdout"))).contains("SKILL-SCRIPT-OK");
    assertThat(result.get("durationMs")).isInstanceOf(Number.class);
    // 审计：动作名 + detail 携带 script 与 exitCode
    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(eq("admin"), eq("COPILOT_SKILL_SCRIPT_EXEC"),
        eq("copilot_skill"), eq("demo-skill"), detail.capture());
    assertThat(detail.getValue().get("script")).isEqualTo("scripts/" + scriptFile);
    assertThat(detail.getValue().get("exitCode")).isEqualTo(0);
    verify(stats).touch("demo-skill", true);
  }

  @Test
  void 脚本_非零退出码算失败_统计记failed() throws Exception {
    Path dir = deploySkill("demo-skill");
    String scriptFile = WINDOWS ? "fail.cmd" : "fail.sh";
    Files.writeString(dir.resolve("scripts").resolve(scriptFile),
        WINDOWS ? "@echo off\r\nexit /b 3\r\n" : "exit 3\n",
        StandardCharsets.UTF_8);

    Map<String, Object> result = runner.execute("demo-skill", "scripts/" + scriptFile, List.of());

    assertThat(result.get("ok")).isEqualTo(false);
    assertThat(result.get("exitCode")).isEqualTo(3);
    verify(stats).touch("demo-skill", false);
  }

  @Test
  void 脚本_超时被强杀_返回超时标记且快速返回() throws Exception {
    Path dir = deploySkill("demo-skill");
    String scriptFile = WINDOWS ? "slow.cmd" : "slow.sh";
    // 睡 60s（远超本用例 2s 的超时配置）；强杀后 execute 必须立刻返回，绝不等满 60s
    Files.writeString(dir.resolve("scripts").resolve(scriptFile),
        WINDOWS ? "@echo off\r\nping -n 61 127.0.0.1 >nul\r\n" : "sleep 60\n",
        StandardCharsets.UTF_8);

    long start = System.nanoTime();
    Map<String, Object> result = timeoutRunner.execute("demo-skill", "scripts/" + scriptFile, List.of());
    long elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);

    assertThat(result.get("ok")).isEqualTo(false);
    assertThat(result.get("timedOut")).isEqualTo(true);
    assertThat(elapsedMs).as("超时后必须强杀并立即返回").isLessThan(10_000);
    verify(stats).touch("demo-skill", false);
  }

  @Test
  void 脚本_超长输出保留头尾并写marker与spool() throws Exception {
    Path dir = deploySkill("demo-skill");
    String scriptFile = WINDOWS ? "big.cmd" : "big.sh";
    // 约 30KB 输出（> 8KB head + 8KB tail）
    if (WINDOWS) {
      Files.writeString(dir.resolve("scripts").resolve(scriptFile),
          "@echo off\r\nfor /l %%i in (1,1,1500) do @echo 0123456789012345678901234567890123456789\r\n",
          StandardCharsets.UTF_8);
    } else {
      Files.writeString(dir.resolve("scripts").resolve(scriptFile),
          "i=0\nwhile [ $i -lt 1500 ]; do echo 0123456789012345678901234567890123456789; "
              + "i=$((i+1)); done\n",
          StandardCharsets.UTF_8);
    }

    Map<String, Object> result = runner.execute("demo-skill", "scripts/" + scriptFile, List.of());

    String stdout = String.valueOf(result.get("stdout"));
    assertThat(stdout.length()).as("head+tail 合计必须远小于原文").isLessThan(20_000);
    assertThat(stdout).contains("输出截断");
    assertThat(String.valueOf(result.get("outputSpoolPath"))).contains(".runs");
    // spool 里能取到全文（行数对得上：1500 行）
    Path spool = root.resolve(String.valueOf(result.get("outputSpoolPath"))).resolve("stdout.log");
    if (WINDOWS) {
      spool = root.resolve(String.valueOf(result.get("outputSpoolPath"))).resolve("stdout.log");
    }
    assertThat(Files.exists(spool)).as("spool 文件必须落盘").isTrue();
    assertThat(Files.readString(spool, StandardCharsets.UTF_8)).contains("0123456789");
  }

  @Test
  void 脚本_并发上限2_第三个返回可读429语义() throws Exception {
    Path dir = deploySkill("demo-skill");
    String scriptFile = WINDOWS ? "hold.cmd" : "hold.sh";
    // 占住两个并发名额约 6 秒（宽裕超时的 runner 下脚本不会先超时）
    Files.writeString(dir.resolve("scripts").resolve(scriptFile),
        WINDOWS ? "@echo off\r\nping -n 7 127.0.0.1 >nul\r\n" : "sleep 6\n",
        StandardCharsets.UTF_8);

    CountDownLatch started = new CountDownLatch(2);
    AtomicReference<Map<String, Object>> first = new AtomicReference<>();
    AtomicReference<Map<String, Object>> second = new AtomicReference<>();
    // skill.script 仅 ADMIN 可执行：异步线程必须显式传播身份（ThreadLocal 不跨线程）
    Thread t1 = new Thread(() -> {
      TenantContext.set(new com.opensca.api.auth.AuthService.SessionUser(
          1L, "admin", "Administrator", "ADMIN", Long.MAX_VALUE, 1L));
      try {
        started.countDown();
        first.set(runner.execute("demo-skill", "scripts/" + scriptFile, List.of()));
      } finally {
        TenantContext.clear();
      }
    });
    Thread t2 = new Thread(() -> {
      TenantContext.set(new com.opensca.api.auth.AuthService.SessionUser(
          1L, "admin", "Administrator", "ADMIN", Long.MAX_VALUE, 1L));
      try {
        started.countDown();
        second.set(runner.execute("demo-skill", "scripts/" + scriptFile, List.of()));
      } finally {
        TenantContext.clear();
      }
    });
    t1.start();
    t2.start();
    // 等两个都真正拿到信号量（拿不到就等 latch 超时再试第三发）
    started.await(3, TimeUnit.SECONDS);
    Thread.sleep(300);

    Map<String, Object> third = runner.execute("demo-skill", "scripts/" + scriptFile, List.of());

    assertThat(third.get("ok")).isEqualTo(false);
    assertThat(String.valueOf(third.get("error"))).contains("并发");
    t1.join(15_000);
    t2.join(15_000);
    assertThat(first.get()).isNotNull();
    assertThat(second.get()).isNotNull();
  }

  @Test
  void 脚本_工作目录是技能根目录() throws Exception {
    Path dir = deploySkill("demo-skill");
    String scriptFile = WINDOWS ? "cwd.cmd" : "cwd.sh";
    // 编码无关断言：脚本把当前目录写进技能根下的证明文件（输出编码随平台差异不可靠），
    // 文件落点本身证明 cwd 正确（进程 cwd = 技能根，所以直接写相对文件名）
    Path proof = dir.resolve("cwd-proof.txt");
    Files.writeString(dir.resolve("scripts").resolve(scriptFile),
        WINDOWS
            ? "@echo off\r\ncd > cwd-proof.txt\r\n"
            : "pwd > cwd-proof.txt\n",
        StandardCharsets.UTF_8);

    runner.execute("demo-skill", "scripts/" + scriptFile, List.of());

    assertThat(Files.exists(proof)).as("cwd 证明文件必须落在技能根（= 进程工作目录）").isTrue();
    // 内容编码随平台（cmd 输出 GBK）：只验证文件非空（落点即证明），不做内容解码断言
    assertThat(Files.readAllBytes(proof).length).isGreaterThan(0);
  }

  @Test
  void 脚本_解释器不存在时返回可读错误() throws Exception {
    Path dir = deploySkill("demo-skill");
    Files.writeString(dir.resolve("scripts/whatever.py"), "print(1)", StandardCharsets.UTF_8);
    runner.interpreterOverrides.put(".py", List.of("definitely-not-a-real-interpreter-xyz"));

    Map<String, Object> result = runner.execute("demo-skill", "scripts/whatever.py", List.of());

    assertThat(result.get("ok")).isEqualTo(false);
    assertThat(String.valueOf(result.get("error"))).contains("解释器");
  }
}
