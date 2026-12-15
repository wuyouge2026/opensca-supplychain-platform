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
}
