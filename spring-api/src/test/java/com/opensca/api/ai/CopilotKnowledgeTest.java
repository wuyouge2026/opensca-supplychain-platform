package com.opensca.api.ai;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/**
 * Copilot 知识库的加载与口径校验。
 *
 * <p>为什么值得单独测：知识库是**喂给模型的"平台口径"**，它写错了模型就会照着错答，
 * 而模型不会报错。这里锁住三类东西：
 * <ol>
 *   <li>加载与版本：能读到、version 不是 unknown（改了内容必须改 version，否则无法归因）；</li>
 *   <li>关键口径：可达性 UNREACHABLE 不得判为无需修复、VEX 是权威、多引擎命中含义；</li>
 *   <li>硬规则与地图：禁止编造、不得声称已完成、界面入口（工具与引擎 / 检查表评估）要在。</li>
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