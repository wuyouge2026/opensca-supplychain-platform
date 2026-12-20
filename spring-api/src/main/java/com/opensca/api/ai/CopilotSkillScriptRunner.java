package com.opensca.api.ai;

import com.opensca.api.audit.AuditService;
import com.opensca.api.auth.AuthService;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.security.TenantContext;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * 技能脚本执行器（{@code skill_script} 工具的后端闸门）。
 *
 * <p><b>安全模型（用户裁决，2026-12-16）：</b>技能脚本**直接执行、不经人工确认**——
 * 与写动作的「提案→确认」不同（脚本是只读环境里的探查动作，等价于模型自己跑一条查询）。
 * 作为补偿，以下闸门全部硬性生效、不可配置绕过：
 * <ol>
 *   <li><b>路径闸门</b>：脚本必须位于该技能的 {@code scripts/} 目录内；{@code ..} /
 *       绝对路径 / 符号链接逃逸 → 可读拒绝（复用 {@link CopilotSkillService#resolveInside}
 *       的 canonical 校验）；</li>
 *   <li><b>解释器白名单</b>：按扩展名映射 {@code .py→python、.ps1→powershell、.sh→bash、
 *       .bat/.cmd→cmd}；其它扩展名拒绝。解释器**不经过 shell 拼接**——参数逐个传给
 *       {@link ProcessBuilder}，技能名/脚本名/参数里的引号与分号没有注入面；</li>
 *   <li><b>超时强杀</b>：默认 120s，到点 {@code destroyForcibly()} 杀整棵进程树；</li>
 *   <li><b>输出有界</b>：保留头 8KB + 尾 8KB，中间以 {@code [输出截断，共 N 字节]} 标记；
 *       全文 spool 到 {@code copilot-skills/.runs/<时间戳>/}（stdout.log / stderr.log），
 *       spool 路径写进工具结果供排障；</li>
 *   <li><b>环境最小化</b>：子进程环境只带 PATH、SystemRoot、SYSTEMROOT、ComSpec、
 *       TEMP、TMP、LANG、HOME——OPENSCA_*（含 LLM Key、MinIO 凭据、内部令牌）一律不带；
 *       工作目录 = 技能根目录；</li>
 *   <li><b>并发上限 2</b>：平台级信号量，第 3 个并发立即返回可读的 429 语义（不排队）；</li>
 *   <li><b>留痕</b>：每次执行写审计 {@code COPILOT_SKILL_SCRIPT_EXEC}
 *       （detail: skill/script/args/exitCode/durationMs/outputBytes，source=copilot），
 *       统计表按 exitCode 记 success/failed。</li>
 * </ol>
 *
 * <p>结果形态（LLM 看到的）：
 * {@code {ok, exitCode, stdout(≤8KB head), stderr(≤8KB tail), durationMs, outputSpoolPath?}}
 * 或 {@code {ok:false, error}}（闸门拒绝时 exitCode 缺省，因为进程根本没有启动）。
 */
@Component
public class CopilotSkillScriptRunner {

  private static final Logger log = LoggerFactory.getLogger(CopilotSkillScriptRunner.class);

  /** 平台级并发上限：技能脚本是探查性负载，2 个并发足以覆盖诊断场景。 */
  static final int MAX_CONCURRENT = 2;

  /** 默认超时：120s（生产口径）。测试经构造参数注入短超时验证强杀语义。 */
  static final Duration DEFAULT_TIMEOUT = Duration.ofSeconds(120);

  /** stdout / stderr 各自的保留字节数（head 8KB + tail 8KB）。 */
  static final int OUTPUT_HEAD_BYTES = 8 * 1024;
  static final int OUTPUT_TAIL_BYTES = 8 * 1024;

  /**
   * 扩展名 → 解释器命令（前缀）；白名单本身就是这把映射的键集。
   *
   * <p>python 用 {@code python}（Windows 装机即有；Linux 部署镜像同源），
   * 不做 PATH 之外的解释器探测。
   */
  private static final Map<String, List<String>> INTERPRETERS = Map.of(
      ".py", List.of("python"),
      ".ps1", List.of("powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File"),
      ".sh", List.of("bash"),
      ".bat", List.of("cmd", "/c"),
      ".cmd", List.of("cmd", "/c"));

  /** 子进程环境白名单：运行时必需 + PATH；其余（含全部 OPENSCA_*）一律不带。 */
  private static final List<String> ENV_KEEP = List.of(
      "PATH", "Path", "SystemRoot", "SYSTEMROOT", "ComSpec", "COMSPEC",
      "windir", "WINDIR", "TEMP", "TMP", "LANG", "HOME");

  /** 测试注入口：按扩展名覆盖解释器命令（生产路径不使用）。 */
  final Map<String, List<String>> interpreterOverrides = new LinkedHashMap<>();

  private final CopilotSkillService skills;
  private final CopilotSkillStats stats;
  private final AuditService auditService;
  private final Duration timeout;
  private final Semaphore permits = new Semaphore(MAX_CONCURRENT);

  /**
   * 生产构造器：三个依赖 + 默认超时。
   *
   * <p>为什么必须 {@code @Autowired}：本类有两个构造器（这个 + 包私有的测试构造器）。
   * 不标注时 Spring 6.1 在多构造器场景回落到无参实例化 → {@code NoSuchMethodException: <init>()}，
   * 容器起不来（ProjectRiskScoreService / CopilotConversationService 先后踩过同一坑）。
   * 单构造器类不需要标注。
   */
  @org.springframework.beans.factory.annotation.Autowired
  public CopilotSkillScriptRunner(CopilotSkillService skills, CopilotSkillStats stats,
      AuditService auditService) {
    this(skills, stats, auditService, DEFAULT_TIMEOUT);
  }

  CopilotSkillScriptRunner(CopilotSkillService skills, CopilotSkillStats stats,
      AuditService auditService, Duration timeout) {
    this.skills = skills;
    this.stats = stats;
    this.auditService = auditService;
    this.timeout = timeout;
  }

  /**
   * 执行一个技能脚本（全部闸门按序生效；任何拒绝都是可读的 {@code {ok:false, error}}）。
   *
   * @param skill 技能名
   * @param script 相对技能目录的脚本路径（必须落在 {@code scripts/} 内）
   * @param args 传给脚本的参数（逐个传给进程，不经 shell 拼接）
   * @return 见类注释的结果形态
   */
  public Map<String, Object> execute(String skill, String script, List<String> args) {
    long start = System.nanoTime();

    // 0. 权限闸门：skill.script 以服务账号执行任意已安装技能脚本，属于高权限能力；
    //    仅 ADMIN 可用（大小写不敏感，与 AdminGuard 同口径），非管理员即使模型生成调用也拒绝。
    AuthService.SessionUser actor = TenantContext.get();
    boolean isAdmin = actor != null && actor.roles() != null
        && actor.roles().stream().anyMatch(r -> "ADMIN".equalsIgnoreCase(r));
    if (!isAdmin) {
      return reject(skill, script, "权限不足：仅管理员可执行技能脚本");
    }

    // 1. 技能存在性 + 脚本路径闸门（canonical 校验，穿越/符号链接一律拒绝）
    Path skillDir;
    try {
      skillDir = skills.load(skill).dir();
    } catch (NotFoundException | IllegalArgumentException ex) {
      return reject(skill, script, ex.getMessage());
    }
    if (script == null || script.isBlank()) {
      return reject(skill, script, "脚本路径为空");
    }
    String normalized = script.trim().replace('\\', '/');
    // 穿越优先报「路径不合法」：scripts/ 前缀检查只是位置约束，穿越是安全约束
    if (normalized.startsWith("/") || normalized.contains("..")) {
      return reject(skill, script, "脚本路径不合法（禁止绝对路径与 .. 穿越）: " + normalized);
    }
    if (!normalized.startsWith("scripts/")) {
      return reject(skill, script, "脚本必须位于技能的 scripts/ 目录内（当前: " + normalized + "）");
    }
    Path scriptPath;
    try {
      scriptPath = CopilotSkillService.resolveInside(skillDir, normalized, "脚本路径不合法");
    } catch (IllegalArgumentException ex) {
      return reject(skill, script, ex.getMessage());
    }
    if (!Files.isRegularFile(scriptPath)) {
      return reject(skill, script, "脚本不存在: " + normalized);
    }

    // 2. 解释器白名单（按扩展名；大小写不敏感）
    int dot = normalized.lastIndexOf('.');
    String extension = dot < 0 ? "" : normalized.substring(dot).toLowerCase(Locale.ROOT);
    List<String> command = interpreterOverrides.containsKey(extension)
        ? interpreterOverrides.get(extension)
        : INTERPRETERS.get(extension);
    if (command == null) {
      return reject(skill, script,
          "不支持的脚本类型" + (extension.isEmpty() ? "（无扩展名）" : "（" + extension + "）")
              + "；解释器白名单：.py / .ps1 / .sh / .bat / .cmd");
    }

    // 3. 并发闸门：立即尝试获取（拿不到就是 429 语义，不排队）
    boolean acquired = permits.tryAcquire();
    if (!acquired) {
      Map<String, Object> busy = reject(skill, script,
          "技能脚本并发已达上限（" + MAX_CONCURRENT + "），请稍后再试");
      busy.put("busy", true);
      recordAudit(skill, script, args, null, busy, elapsedMs(start), 0);
      return busy;
    }

    Path runDir = skills.newRunDirectory();
    try {
      // 4. 组装进程：解释器 + 脚本路径 + 参数；工作目录=技能根；环境=白名单
      List<String> fullCommand = new ArrayList<>(command);
      if (".ps1".equals(extension)) {
        // powershell 的 -File 后面必须紧跟脚本路径
        fullCommand.add(scriptPath.toString());
      } else {
        fullCommand.add(scriptPath.toString());
      }
      if (args != null) {
        fullCommand.addAll(args);
      }
      ProcessBuilder builder = new ProcessBuilder(fullCommand);
      builder.directory(skillDir.toFile());
      builder.environment().clear();
      builder.environment().putAll(buildEnvironment());
      builder.redirectErrorStream(false);

      Process process = builder.start();

      // 5. 读输出（必须与进程存活并发读，否则缓冲区塞满会互相死锁）
      OutputCatcher stdout = new OutputCatcher(process.getInputStream());
      OutputCatcher stderr = new OutputCatcher(process.getErrorStream());
      Thread outThread = new Thread(stdout, "copilot-skill-stdout");
      Thread errThread = new Thread(stderr, "copilot-skill-stderr");
      outThread.start();
      errThread.start();

      boolean finished = process.waitFor(timeout.toMillis(), TimeUnit.MILLISECONDS);
      if (!finished) {
        process.descendants().forEach(ProcessHandle::destroyForcibly);
        process.destroyForcibly();
        outThread.join(2_000);
        errThread.join(2_000);
        Map<String, Object> result = base(skill, elapsedMs(start));
        result.put("ok", false);
        result.put("timedOut", true);
        result.put("error", "脚本执行超时（" + timeout.toSeconds() + "s），已强制终止");
        result.put("stdout", truncatedHead(stdout));
        result.put("stderr", truncatedTail(stderr));
        recordAudit(skill, script, args, null, result, elapsedMs(start), stdout.size() + stderr.size());
        stats.touch(skill, false);
        return result;
      }

      outThread.join(5_000);
      errThread.join(5_000);
      int exitCode = process.exitValue();
      long durationMs = elapsedMs(start);
      int totalBytes = stdout.size() + stderr.size();

      // 6. head+tail 截断 + spool 全文
      String stdoutText = render(stdout, runDir, "stdout.log");
      String stderrText = render(stderr, runDir, "stderr.log");

      Map<String, Object> result = base(skill, durationMs);
      result.put("ok", exitCode == 0);
      result.put("exitCode", exitCode);
      result.put("stdout", stdoutText);
      result.put("stderr", stderrText);
      if (runDir != null) {
        result.put("outputSpoolPath",
            skills.root().relativize(runDir).toString().replace('\\', '/'));
      }
      recordAudit(skill, script, args, exitCode, result, durationMs, totalBytes);
      stats.touch(skill, exitCode == 0);
      return result;
    } catch (IOException ex) {
      // 解释器不存在（IOException: CreateProcess error=2）等启动失败：可读拒绝
      Map<String, Object> result = base(skill, elapsedMs(start));
      result.put("ok", false);
      result.put("error", "解释器启动失败（" + extension + "）："
          + (ex.getMessage() == null ? ex.getClass().getSimpleName() : ex.getMessage()));
      recordAudit(skill, script, args, null, result, elapsedMs(start), 0);
      stats.touch(skill, false);
      return result;
    } catch (InterruptedException ex) {
      Thread.currentThread().interrupt();
      Map<String, Object> result = base(skill, elapsedMs(start));
      result.put("ok", false);
      result.put("error", "脚本执行被中断");
      recordAudit(skill, script, args, null, result, elapsedMs(start), 0);
      stats.touch(skill, false);
      return result;
    } finally {
      permits.release();
    }
  }

  /**
   * 子进程环境白名单（包内可见供测试断言）：只保留 PATH 类运行时变量。
   *
   * <p>OPENSCA_* 一律不进——LLM Key、MinIO 凭据、内部令牌都挂在这个前缀下；
   * 脚本是给技能作者排障用的，平台凭据不是它的输入。
   */
  static Map<String, String> buildEnvironment() {
    Map<String, String> env = new LinkedHashMap<>();
    Map<String, String> current = System.getenv();
    for (String key : ENV_KEEP) {
      String value = current.get(key);
      if (value != null) {
        env.put(key, value);
      }
    }
    return env;
  }

  // ── 内部 ─────────────────────────────────────────────────────────────

  /** 闸门拒绝（进程未启动）：统一形态 + 审计留痕（统计记失败）。 */
  private Map<String, Object> reject(String skill, String script, String reason) {
    Map<String, Object> result = base(skill, 0);
    result.put("ok", false);
    result.put("error", reason == null ? "脚本执行被拒绝" : reason);
    recordAudit(skill, script, List.of(), null, result, 0, 0);
    stats.touch(skill, false);
    return result;
  }

  private static Map<String, Object> base(String skill, long durationMs) {
    Map<String, Object> result = new LinkedHashMap<>();
    result.put("skill", skill);
    result.put("durationMs", durationMs);
    return result;
  }

  private void recordAudit(String skill, String script, List<String> args, Integer exitCode,
      Map<String, Object> result, long durationMs, int outputBytes) {
    try {
      Map<String, Object> detail = new LinkedHashMap<>();
      detail.put("source", "copilot");
      detail.put("skill", skill);
      detail.put("script", script == null ? "" : script);
      detail.put("args", args == null ? "" : String.join(" ", args));
      detail.put("exitCode", exitCode == null ? result.get("exitCode") : exitCode);
      detail.put("durationMs", durationMs);
      detail.put("outputBytes", outputBytes);
      detail.put("ok", Boolean.TRUE.equals(result.get("ok")));
      if (result.get("outputSpoolPath") != null) {
        detail.put("outputSpoolPath", result.get("outputSpoolPath"));
      }
      AuthService.SessionUser actor = TenantContext.get();
      auditService.record(actor == null ? "system" : actor.username(),
          CopilotSkillService.AUDIT_SCRIPT_EXEC, "copilot_skill", skill, detail);
    } catch (RuntimeException e) {
      log.warn("技能脚本执行审计写入失败: skill={} script={}（{}）", skill, script, e.getMessage());
    }
  }

  private static long elapsedMs(long startNanos) {
    return TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos);
  }

  /** 把采集到的字节渲染成文本：≤head+tail 直接返回；超出则截断 + spool。 */
  private String render(OutputCatcher catcher, Path runDir, String fileName) {
    byte[] bytes = catcher.snapshot();
    if (bytes.length <= OUTPUT_HEAD_BYTES + OUTPUT_TAIL_BYTES) {
      return textOf(bytes);
    }
    if (runDir != null) {
      try {
        Files.write(runDir.resolve(fileName), bytes);
      } catch (IOException e) {
        log.warn("脚本输出 spool 失败: {}", e.getMessage());
      }
    }
    return truncatedView(bytes);
  }

  /** head+tail 截断视图（中间以可读 marker 连接）。 */
  private static String truncatedView(byte[] bytes) {
    String head = textOf(slice(bytes, 0, OUTPUT_HEAD_BYTES));
    String tail = textOf(slice(bytes,
        Math.max(OUTPUT_HEAD_BYTES, bytes.length - OUTPUT_TAIL_BYTES), OUTPUT_TAIL_BYTES));
    return head + "\n[输出截断，共 " + bytes.length + " 字节]\n" + tail;
  }

  private static byte[] slice(byte[] bytes, int from, int length) {
    int end = Math.min(bytes.length, from + length);
    if (from >= bytes.length) {
      return new byte[0];
    }
    byte[] out = new byte[end - from];
    System.arraycopy(bytes, from, out, 0, out.length);
    return out;
  }

  private static String textOf(byte[] bytes) {
    // cmd.exe 在中文 Windows 上以 OEM 代码页（GBK）输出；Java 18+ 的默认字符集已是 UTF-8，
    // 直接用它会得到乱码。按 JVM 的 native.encoding 解码（bash 写原始字节，同样适用）。
    String nativeEncoding = System.getProperty("native.encoding", "UTF-8");
    try {
      return new String(bytes, java.nio.charset.Charset.forName(nativeEncoding));
    } catch (Exception e) {
      return new String(bytes, StandardCharsets.UTF_8);
    }
  }

  /** 超时路径下的 stdout（catcher 线程可能没跑完，取当前快照并只保留头）。 */
  private static String truncatedHead(OutputCatcher catcher) {
    return textOf(slice(catcher.snapshot(), 0, OUTPUT_HEAD_BYTES));
  }

  private static String truncatedTail(OutputCatcher catcher) {
    byte[] bytes = catcher.snapshot();
    if (bytes.length <= OUTPUT_TAIL_BYTES) {
      return textOf(bytes);
    }
    return textOf(slice(bytes, bytes.length - OUTPUT_TAIL_BYTES, OUTPUT_TAIL_BYTES));
  }

  /** 有界输出采集器：边读边累积到内存（总量上限由进程超时兜住）。 */
  private static final class OutputCatcher implements Runnable {
    private final java.io.InputStream in;
    private final java.io.ByteArrayOutputStream buffer = new java.io.ByteArrayOutputStream();

    OutputCatcher(java.io.InputStream in) {
      this.in = in;
    }

    @Override
    public void run() {
      byte[] chunk = new byte[4096];
      try {
        int read;
        while ((read = in.read(chunk)) >= 0) {
          synchronized (buffer) {
            buffer.write(chunk, 0, read);
          }
        }
      } catch (IOException ignored) {
        // 进程被杀时流会以 IOException 结束：属预期路径
      }
    }

    int size() {
      synchronized (buffer) {
        return buffer.size();
      }
    }

    byte[] snapshot() {
      synchronized (buffer) {
        return buffer.toByteArray();
      }
    }
  }
}
