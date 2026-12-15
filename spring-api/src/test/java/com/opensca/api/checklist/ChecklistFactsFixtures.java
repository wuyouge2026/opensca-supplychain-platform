package com.opensca.api.checklist;

import java.util.List;
import java.util.Map;

/** 测试用的事实快照（25 个字段逐个给值，避免用 null 掩盖装配问题）。 */
final class ChecklistFactsFixtures {

  private ChecklistFactsFixtures() {}

  /** 空库口径：没有任何发现/组件/SBOM，人工确认项一律未确认（null，不是 false）。 */
  static ChecklistFacts empty() {
    return new ChecklistFacts(
        Map.of("critical", 0, "high", 0, "medium", 0, "low", 0),
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, List.of(),
        null, null, null, null, null, null);
  }

  /**
   * 有发现的口径（供报告章节用例：t6.detection 与 improve 取自事实快照，不取发现表）。
   *
   * @param critical 严重发现数
   * @param high 高危发现数
   * @param medium 中危发现数
   * @param low 低危发现数
   */
  static ChecklistFacts withFindings(int critical, int high, int medium, int low) {
    return new ChecklistFacts(
        Map.of("critical", critical, "high", high, "medium", medium, "low", low),
        critical + high + medium + low, 0, 10, 4, 1, 0, 0, 10, 6, 2, 1, 1, 10, 0, 0, 2, 2,
        List.of(), null, null, null, null, null, null);
  }
}
