package com.opensca.api.ai;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.opensca.api.ai.action.CopilotActionService;
import com.opensca.api.audit.AuditService;
import com.opensca.api.auth.AuthService;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.finding.FindingService;
import com.opensca.api.project.ProjectService;
import com.opensca.api.scan.ScanService;
import com.opensca.api.scanner.ScannerBusinessClient;
import com.opensca.api.security.TenantContext;
import com.opensca.api.system.AiConfigService;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * 系统提示长度守卫。
 *
 * <p>scanner 的单条消息上限是 20000 字符（{@code MAX_MESSAGE_CHARS}），系统提示是最长的那条。
 * 结构化 tool calling 把「教模型手写 JSON/XML」的一大段换成了工具定义 + 一句兜底，理论上变短；
 * 但提示词只增不减是常态，所以把实测长度钉成断言：一旦越过上限，开启 Copilot 的对话会整轮 400。
 *
 * <p>取最坏情况：{@code remediation}（工具最多 + 有写动作，动作清单与工具协议两段都在）。
 */
class CopilotPromptSizeTest {

  /** scanner 的单条消息上限，与 {@code llm_gateway.MAX_MESSAGE_CHARS} 一致。 */
  private static final int SCANNER_MAX_MESSAGE_CHARS = 20_000;

  /**
   * 系统提示的实测上限（断言用），低于 scanner 硬上限。
   *
   * <p><b>为什么从 9000 提到 12000（批次②，2026-12-15）：</b>批次②给 scan / report 角色追加了
   * 三个写动作（report.generate / scan.create.repo / scan.cancel），动作协议随动作数线性增长
   * （每个动作一条 id + 中文说明 + JSON 参数 schema，约 300~500 字符）。收紧既有描述省不出
   * 这个量级——动作的参数说明是模型正确填参的唯一来源，删了就会出现「提案总是缺参数」。
   * 取 12000 的依据：scanner 的 20000 是**单条消息**硬上限，系统提示只是其中一条，仍需给
   * 对话历史、本轮用户消息与工具回灌留余量；12000 ≈ 硬上限的 60%，与工具结果 8000 截断
   * 同一量级，改动后实测值见下方打印（仍留有 8000 字符的缓冲）。
   *
   * <p>批次③（2026-12-15）给 risk / remediation / asset 追加四个写动作（customer.create /
   * project.create / remediation.generate / asset.create）后实测：risk 9118（新最坏）、
   * remediation 9117、scan 9091、asset 9032、report 8939——距 12000 仍有约 2900 余量，
   * 无需再次提额。
   *
   * <p>批次④（2026-12-18）给 scan focus 追加两条示例句/重传指引、给分工清单序言追加一行
   * 显式指路后实测：scan 11192（新最坏）、risk 10251、remediation 10250、asset 10165、
   * report 10072——scan 距 12000 仍有约 800 余量，无需提额。
   *
   * <p>批次⑤（2026-12-18）给 scan 角色接只读工具 scans.recentUploads（历史制品重扫：
   * 工具清单一行 + focus 取数指引两条）后实测：scan 11471（仍最坏，+279）、risk 10251、
   * remediation 10250、asset 10165、report 10072（其余四角色不动）——距 12000 约 529 余量，
   * 无需提额；scan 再次增长前先考虑裁既有描述。
   *
   * <p><b>为什么从 12000 提到 12500（批次⑥，2026-12-18）：</b>risk（默认角色）获准提案三个
   * 扫描动作（scan.create.repo / scan.create.upload / scan.cancel）后，其动作清单从 2 条变
   * 5 条——动作协议按动作线性增长（每动作一条 id+说明+JSON 参数 schema，约 700 字符），
   * 仅结构增长即 +2075，新增的引导要点（制品扫描取数/示例句）只占 ~340。即使删光引导
   * risk 也到 ~11986，逼近 12000；所以裁提示词救不回这个量级，与批次②③的提额先例一致
   * （动作参数说明是模型正确填参的唯一来源，删不得）。取 12500 的依据：仍远低于 scanner
   * 的 20000 单条硬上限（risk 实测 12326，余量 7674 ≈ 硬上限的 38%），给对话历史与本轮
   * 消息留足空间。
   *
   * <p><b>为什么从 12500 提到 13500（批次⑦，2026-12-19）：</b>新增阶段门禁助手与
   * 例外与 VEX 助手两智能体（analysis 组）及 stages.list / exceptions.list 两只读工具后，
   * 分工清单（roster）每个角色都带、多两行；两角色 focus 文本块整段进提示。risk 原本
   * 12326 距 12500 余量不足必然超限；裁既有描述省不出这个量级（角色说明是模型正确指路的
   * 唯一来源，提额先例 9000→12000→12500）。取 13500 的依据：仍远低于 scanner 的 20000
   * 单条硬上限，给对话历史与本轮消息留足空间；各角色实测值见本测试打印。
   *
   * <p><b>为什么从 13500 提到 14500（批次⑧，2026-12-19）：</b>阶段编排助手（原「阶段门禁助手」）
   * 扩入三个写动作（stage.transition / evidence.add / exception.create）并按编排链路重写 focus 后
   * 实测：stages 14270（新最坏；重写前 13929 已越 13500；次最坏 risk 12571）。13500 下余量不足；
   * 裁既有描述省不出这个量级（动作参数说明与编排链路指引是模型正确填参/推进的唯一来源，
   * 删不得；禁止为压线删关键语义——提案≠执行/防拼造/ADMIN 边界）。取 14500 的依据：仍远低于
   * scanner 的 20000 单条硬上限（stages 实测 14270，余量 5730 ≈ 硬上限的 28%），给对话历史与
   * 本轮消息留足空间；提额先例 9000→12000→12500→13500→14500，各角色实测值见本测试打印。
   * 注意：stages 距 cap 仅余 230，动 stages focus/动作协议前先跑本测试。
   *
   * <p><b>批次⑨（2026-12-20 收尾批）新增 exception.revoke（撤销例外审批，仅授 vex）后实测：
   * stages 14270 不变</b>（revoke 未授权 stages，动作清单段按 belongsToAgent 过滤、逐字不动）；
   * vex 10808（动作清单 +1 行，距 14500 余量 3692）；risk 12571 不变。无需提额；
   * 给 stages 加动作或扩 focus 前仍先跑本测试。
   */
  static final int PROMPT_CAP = 14_500;

  private ScannerBusinessClient scanner;
  private AiConfigService aiConfigService;

  @BeforeEach
  void setUp() {
    scanner = mock(ScannerBusinessClient.class);
    aiConfigService = mock(AiConfigService.class);
    Map<String, Object> config = new HashMap<>();
    config.put("llm_enabled", true);
    config.put("llm_endpoint", "https://llm.example.com/v1/chat/completions");
    config.put("llm_api_key", "sk-test");
    config.put("llm_model", "test-model");
    when(aiConfigService.effectiveConfig()).thenReturn(config);
    when(scanner.postMap(anyString(), any())).thenReturn(Map.of("answer", "好的。"));
    TenantContext.set(new AuthService.SessionUser(1L, "admin", "Administrator", "ADMIN", 0L, 1L));
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  private static CopilotService service(
      ScannerBusinessClient scanner, AiConfigService aiConfigService) {
    CopilotKnowledge knowledge =
        new CopilotKnowledge(mock(JdbcTemplate.class), mock(AuditService.class));
    CopilotService created = new CopilotService(scanner, mock(FindingService.class), mock(ProjectService.class),
        mock(ScanService.class), mock(AuditService.class), aiConfigService,
        new JsonSupport(new ObjectMapper()), mock(CopilotConversationService.class),
        knowledge, mock(CopilotTools.class), mock(CopilotActionService.class), true);
    created.setSkillCollaborators(
        new CopilotSkillService("target/test-skill-dir-" + System.nanoTime(),
            mock(JdbcTemplate.class), mock(AuditService.class)),
        null, null);
    return created;
  }

  /** 发给上游的 system 消息。 */
  @SuppressWarnings("unchecked")
  private String systemContent() {
    ArgumentCaptor<Object> payload = ArgumentCaptor.forClass(Object.class);
    verify(scanner).postMap(eq("/internal/copilot/chat"), payload.capture());
    List<Map<String, Object>> messages =
        (List<Map<String, Object>>) ((Map<String, Object>) payload.getValue()).get("messages");
    return String.valueOf(messages.get(0).get("content"));
  }

  @Test
  void 系统提示长度不超过scanner单条上限() {
    // 最坏情况分布：remediation（只读工具最多 + 两个写动作 + 批次③草稿生成动作，共 3 个）、
    // scan（工具 + 批次②两个扫描动作）、report（工具 + 批次②报告动作）、
    // risk（批次③建档两动作）、asset（批次③资产创建动作）。五个都要测：动作清单按角色过滤，
    // 最长的角色会随动作增删而漂移，只钉一个角色挡不住下一次增长。
    for (String agent : List.of("remediation", "scan", "report", "risk", "asset",
        "sbom", "provenance", "triage", "upstream", "stages", "vex")) {
      // 每个角色用一套新 mock：systemContent() 里 verify(scanner) 只允许一次调用
      scanner = mock(ScannerBusinessClient.class);
      when(scanner.postMap(anyString(), any())).thenReturn(Map.of("answer", "好的。"));
      service(scanner, aiConfigService).chat("/", "none", "", null, "你好", agent);
      int length = systemContent().length();
      // 打印实测值：报告里要给出改动后的准确长度
      System.out.println(
          "[CopilotPromptSizeTest] " + agent + " system prompt length = " + length);
      assertThat(length)
          .as("agent=%s 的系统提示超过 scanner 的 20000 字符上限会让整轮对话 400", agent)
          .isLessThan(SCANNER_MAX_MESSAGE_CHARS);
      assertThat(length)
          .as("agent=%s 的系统提示超过实测上限（" + PROMPT_CAP + "）——若是有意放宽，请同步更新 PROMPT_CAP 的注释依据", agent)
          .isLessThan(PROMPT_CAP);
    }
  }

  /**
   * 分工清单必须在提示里。
   *
   * <p>回归的是一个实测缺口：在「风险评估助手」（工具只有 findings/scans/projects/risk）里问
   * 「有哪些合规基线可选」，模型答「当前数据不足，我不能凭猜测列出」——它没撒谎，但用户被卡住了，
   * 而合规三件套就在「合规评估助手」手里。清单进了提示，越界问题才能变成「请切到某某助手」。
   */
  @Test
  void 系统提示包含助手分工清单() {
    service(scanner, aiConfigService).chat("/", "none", "", null, "有哪些合规基线可选", "risk");

    assertThat(systemContent())
        .as("缺了分工清单，越界问题只会得到「数据不足」")
        .contains("平台助手分工")
        .contains("合规评估助手")
        .contains("许可证合规助手")
        .contains("修复建议助手")
        .contains("风险评估助手");
  }

  /**
   * scan 角色提示必须给「模糊扫描请求」可执行的示例句。
   *
   * <p>实测缺口（2026-12-18）：scan 助手 + 「帮我执行全流程的扫描任务」（工作区已绑定项目）→
   * 模型调 scans.recent 后回了一篇「原因/二选一」长文，但**没有给出用户下一句该说什么**。
   * 提示里钉两个示例句后，模糊请求必须落到「复制即可用」的下一句话上。
   */
  @Test
  void scan角色提示包含模糊扫描请求的示例句() {
    service(scanner, aiConfigService).chat("/", "none", "", null, "帮我执行全流程的扫描任务", "scan");

    assertThat(systemContent())
        .as("模糊扫描请求必须给出可复制执行的示例句，而不是只给二选一论文")
        .contains("仓库扫描示例")
        .contains("请为项目 <id> 发起对 <仓库地址> 的仓库扫描")
        .contains("制品扫描示例")
        .contains("请评估我刚上传的制品，项目用 <id>");
  }

  /**
   * scan 角色提示必须教「口头引用历史制品」的正确重传方式。
   *
   * <p>实测缺口（2026-12-18）：scan 助手 + 「请为项目 69 的 uploads/scan_xxx/smoke-app2.zip
   * 发起扫描」→ 模型正确拒绝（对象键必须来自本轮附件），但只说「把文件作为附件发给我」，
   * 没讲完整流程（📎 重传 → 系统给对象键 → 再生成提案）。钉一句固定话术后，拒绝即教学。
   */
  @Test
  void scan角色提示包含口头引用历史制品的重传指引() {
    service(scanner, aiConfigService).chat("/", "none", "", null,
        "请为项目 69 的 uploads/scan_xxx/smoke-app2.zip 发起扫描", "scan");

    assertThat(systemContent())
        .as("口头引用历史制品被拒后，必须教用户 📎 重传与对象键机制，而不是只说『发给我』")
        .contains("重新选择该制品文件")
        .contains("旧对象键无法口头引用");
  }

  /**
   * 分工清单必须带扫描/报告/合规的显式指路行。
   *
   * <p>实测缺口（2026-12-18）：risk 助手 + 「帮我执行全流程的扫描任务」→ 模型正确说
   * 「我的写动作仅限创建客户/创建项目」，但**没告诉用户哪个助手能扫描**——分工清单一行一条
   * 的描述没有回答「我现在该切到谁」。开头钉一行常用指路后，越界回答必带切换目的地。
   *
   * <p>2026-12-19 修订：risk（默认）批次⑥获准提案扫描/取消后，「发起/取消扫描请切到扫描
   * 诊断助手」已不准确——改为「『风险评估助手』与『扫描诊断助手』均可直接提案」。
   */
  @Test
  void 分工清单包含扫描报告合规的指路行() {
    service(scanner, aiConfigService).chat("/", "none", "", null, "帮我执行全流程的扫描任务", "risk");

    assertThat(systemContent())
        .as("越界回答必须给出切换目的地：扫描/报告/合规三类的指路行要钉在分工清单开头")
        .contains("发起/取消扫描：『风险评估助手』与『扫描诊断助手』均可直接提案")
        .contains("生成报告请切到『报告解读助手』")
        .contains("合规评估请切到『合规评估助手』");
  }

  /**
   * 技能目录必须在提示里（渐进式披露，2026-12-16）。
   *
   * <p>目录段带指引标题与每个出厂技能的一行摘要；正文不进提示（正文只随 {@code skill}
   * 工具的结果按需进入上下文）。这条断言与 {@code CopilotSkillToolsTest} 的「不含正文」
   * 断言互补：一个锁「目录在」，一个锁「正文不在」。
   */
  @Test
  void 系统提示包含技能目录() {
    service(scanner, aiConfigService).chat("/", "none", "", null, "你好", "risk");

    assertThat(systemContent())
        .contains("可用技能")
        .contains("platform-operations")
        .contains("dengbao-baseline-guide")
        .contains("license-compliance-playbook")
        .contains("finding-triage-playbook");
  }
}
