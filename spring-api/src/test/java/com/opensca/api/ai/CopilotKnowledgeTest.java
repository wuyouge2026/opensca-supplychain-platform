package com.opensca.api.ai;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.ClassPathResource;

/**
 * Copilot 知识库的加载与口径校验。
 *
 * <p>为什么值得单独测：知识库是**喂给模型的"平台口径"**，它写错了模型就会照着错答，
 * 而模型不会报错。这里锁四类东西：
 * <ol>
 *   <li>加载与版本：能读到、version 不是 unknown（改了内容必须改 version，否则无法归因）；</li>
 *   <li>关键口径：可达性 UNREACHABLE 不得判为无需修复、VEX 是权威、多引擎命中含义；</li>
 *   <li><b>引擎与问题的覆盖</b>：8 个编排引擎 + 结果分块 + "问题类型 → 处置套路" + 五段式
 *       ——缺哪一块，用户问到那个引擎/那类问题时助手就只能瞎猜；</li>
 *   <li>硬规则与地图，以及**容量**：全文不得超上限（截断会让后半段口径静默消失）。</li>
 * </ol>
 */
class CopilotKnowledgeTest {

  private final CopilotKnowledge knowledge = new CopilotKnowledge();

  @Test
  void loadsAndExposesVersion() {
    assertFalse(knowledge.text().isBlank(), "知识库不应为空（检查 resources/ai/copilot-knowledge.md）");
    assertNotEquals("unknown", knowledge.version(), "version 行缺失或格式不对，会导致无法归因");
    assertTrue(knowledge.version().matches("\\d{4}-\\d{2}-\\d{2}[a-z]?"),
        "version 形如 2026-09-22a：" + knowledge.version());
  }

  @Test
  void keepsWithinSizeCap() {
    assertTrue(knowledge.text().length() <= CopilotKnowledge.MAX_CHARS,
        "知识库超出上限会被截断，口径可能被切一半——请精简或拆分");
  }

  // ── 常驻/按需拆分：守住“系统消息不得再被知识库撑爆”（实测 400 事故） ──────────

  /**
   * 常驻部分必须带够红线，否则模型会漏规则；且必须显著小于整本知识库。
   *
   * <p>回归背景：知识库整本下发时，系统消息 = 固定提示 + 知识库 + 工具协议；实测 6436 字符
   * 的知识库再加一条规则就把第一条消息顶过网关上限 8000，助手直接 400 不可用。
   */
  @Test
  void briefCarriesResidentRulesAndSectionIndex() {
    String brief = knowledge.brief();

    assertTrue(brief.contains("禁止编造"), "硬规则必须常驻");
    assertTrue(brief.contains("VEX"), "平台口径必须常驻（VEX 是权威判定）");
    assertTrue(brief.contains("逐字引用"), "包名/版本逐字引用这条红线必须常驻");
    assertFalse(brief.contains("## 1. 平台在做什么"), "非红线章节不该整节常驻");
    assertTrue(brief.contains("- 9. 界面地图"), "索引里必须列出可按需取的章节：" + brief);
    assertTrue(brief.length() * 2 < knowledge.text().length(),
        "常驻部分应显著小于整本知识库：brief=" + brief.length() + " text=" + knowledge.text().length());
  }

  @Test
  void sectionResolvesByNumberTitleAndSubstring() {
    assertTrue(knowledge.section("5.4").contains("来源串"), "按编号取节");
    assertTrue(knowledge.section("界面地图").contains("界面地图"), "按标题子串取节");
    assertTrue(knowledge.section("2. 硬规则（回答时必须遵守，优先于本文件其它内容）").contains("禁止编造"),
        "带编号的完整标题也要能取到");
    assertEquals("", knowledge.section("这节不存在"));
    assertEquals("", knowledge.section(null));
  }

  @Test
  void everySectionIsReachableByItsIndexKey() {
    // 索引与解析不一致时，模型会照着索引一直取到空——每个索引项都必须真能取到正文
    for (String key : knowledge.sections().keySet()) {
      assertFalse(knowledge.section(key).isBlank(), "索引项取不到正文：" + key);
    }
    assertTrue(knowledge.sections().size() >= 8, "章节数异常：" + knowledge.sections().keySet());
  }

  /**
   * 直接读资源**原文**断言不超上限。
   *
   * <p>为什么要多这一条：{@link CopilotKnowledge} 超限时是**截断**而不是报错，被切掉的
   * 通常是文件后半段（处置套路、回答配方）。只断言截断后的文本长度会永远通过，
   * 等于默许口径被悄悄丢掉。
   */
  @Test
  void resourceFileFitsWithinCapSoNothingIsSilentlyCut() throws IOException {
    String raw;
    try (InputStream in = new ClassPathResource("ai/copilot-knowledge.md").getInputStream()) {
      raw = new String(in.readAllBytes(), StandardCharsets.UTF_8);
    }
    assertTrue(raw.length() <= CopilotKnowledge.MAX_CHARS,
        "知识库原文 " + raw.length() + " 字符 > 上限 " + CopilotKnowledge.MAX_CHARS
            + "：会被截断，请精简内容或显式上调 CopilotKnowledge.MAX_CHARS");
    assertFalse(knowledge.truncated(), "截断标志必须与实际一致");
  }

  @Test
  void containsReachabilitySemantics() {
    String text = knowledge.text();
    assertTrue(text.contains("UNREACHABLE"), "要写明可达性三态取值");
    assertTrue(text.contains("不得因此判为\"无需修复\""), "必须写明：不可达不等于无需修复（存在假阴性）");
    assertTrue(text.contains("UNKNOWN"), "要写明 UNKNOWN 表示平台没给结论、不得假设为安全");
  }

  @Test
  void containsAuthorityAndMultiEngineRules() {
    String text = knowledge.text();
    assertTrue(text.contains("以 VEX 为准"), "VEX 是权威判定，冲突时以它为准");
    assertTrue(text.contains("多个引擎独立报出"), "多引擎命中 a+b 的含义要写清");
  }

  /** 8 个参与编排的引擎都要有"报什么/怎么处置"的口径，否则问到就答不上来。 */
  @Test
  void coversEveryOrchestratedEngine() {
    String text = knowledge.text();
    for (String engine : new String[] {
        "opensca", "trivy", "semgrep", "depreach", "osvscanner", "jelly", "guarddog", "ai_malicious"}) {
      assertTrue(text.contains(engine), "缺少引擎口径：" + engine);
    }
  }

  /** 内置检测器与结果分块：用户看到的分块名必须能在知识库里找到解释。 */
  @Test
  void coversBuiltinDetectorsAndResultPanels() {
    String text = knowledge.text();
    for (String source : new String[] {
        "secret-builtin", "provenance", "code-clone", "container", "cicd", "lifecycle",
        "activity", "iast", "fuzzing", "dast", "nuclei", "zap"}) {
      assertTrue(text.contains(source), "缺少结果分块/检测器口径：" + source);
    }
    assertTrue(text.contains("0 条"), "要写明某引擎 0 条 = 未开启或未命中，不能当成没问题");
  }

  @Test
  void containsRemediationPlaybook() {
    String text = knowledge.text();
    for (String section : new String[] {
        "问题定位", "修复方案", "临时缓解措施", "验证方式", "依据与不确定项"}) {
      assertTrue(text.contains(section), "五段式缺少：" + section);
    }
    assertTrue(text.contains("fixed_version"), "处置套路必须指向平台已有的修复版本字段");
    assertTrue(text.contains("fixed_version_hint"),
        "要写明：结构化字段缺失时可用文本推导的 hint，且必须注明来源、照旧列为缺失");
    assertTrue(text.contains("不做自动修复"), "要写明平台不做自动修复，助手只给方向");
    assertTrue(text.contains("/remediation-drafts"), "结构化方案要引导到修复建议草稿");
  }

  /** 回答配方：把"问什么→用哪个工具"写死，模型就不必猜工具怎么用（工具名是契约）。 */
  @Test
  void containsQueryRecipesForTools() {
    String text = knowledge.text();
    for (String tool : new String[] {"findings.list", "findings.context", "findings.stats",
        "scans.recent", "checklist.summary"}) {
      assertTrue(text.contains(tool), "回答配方缺少工具：" + tool);
    }
  }

  @Test
  void containsHardRulesAndUiMap() {
    String text = knowledge.text();
    for (String rule : new String[] {"当前数据不足", "禁止编造", "不得声称已完成", "不输出密钥"}) {
      assertTrue(text.contains(rule), "硬规则缺失：" + rule);
    }
    for (String entry : new String[] {"/tools", "/risks", "/checklist", "/checklist/assessments"}) {
      assertTrue(text.contains(entry), "界面地图缺少入口：" + entry);
    }
  }

  @Test
  void isSubstantialEnoughToCarryTheSemantics() {
    // 口径要真的写全：太短说明只剩标题，模型拿不到判读规则
    assertTrue(knowledge.text().length() > 2000, "知识库过短，可能只剩标题：" + knowledge.text().length());
    assertTrue(knowledge.text().contains("平台口径"), "要有『平台口径』专节");
    assertTrue(knowledge.text().contains("硬规则"), "要有『硬规则』专节");
    assertTrue(knowledge.text().contains("界面地图"), "要有『界面地图』专节");
  }
}
