package com.opensca.api.ai;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * 技能使用统计（copilot_skill_stats 表）的写入与读取契约。
 *
 * <p>统计语义：每次技能加载/脚本执行 UPSERT 累加（total + success/failed + last_used_at）；
 * 表不存在（回滚后）静默降级——统计不参与任何业务判断，绝不让缺表拖垮工具调用。
 */
class CopilotSkillStatsTest {

  private JdbcTemplate jdbcTemplate;
  private CopilotSkillStats stats;

  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    stats = new CopilotSkillStats(jdbcTemplate);
  }

  @Test
  void touch_成功时total与success各加一并刷新last_used_at() {
    stats.touch("demo-skill", true);

    ArgumentCaptor<Object[]> params = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).update(contains("ON DUPLICATE KEY UPDATE"), params.capture());
    Object[] values = params.getValue();
    assertThat(values[0]).isEqualTo("demo-skill");
    assertThat(values[1]).isEqualTo(1);
    assertThat(values[2]).isEqualTo(1);
    assertThat(values[3]).isEqualTo(0);
  }

  @Test
  void touch_失败时failed加一() {
    stats.touch("demo-skill", false);

    ArgumentCaptor<Object[]> params = ArgumentCaptor.forClass(Object[].class);
    verify(jdbcTemplate).update(contains("ON DUPLICATE KEY UPDATE"), params.capture());
    Object[] values = params.getValue();
    assertThat(values[2]).isEqualTo(0);
    assertThat(values[3]).isEqualTo(1);
  }

  @Test
  void touch_缺表时静默降级_不抛异常() {
    when(jdbcTemplate.update(anyString(), any(Object[].class)))
        .thenThrow(new org.springframework.dao.DataAccessResourceFailureException("表不存在"));

    org.assertj.core.api.Assertions.assertThatCode(() -> stats.touch("demo-skill", true))
        .doesNotThrowAnyException();
  }

  @Test
  void list_返回全部统计行() {
    List<Map<String, Object>> rows = new java.util.ArrayList<>();
    Map<String, Object> rowA = new java.util.LinkedHashMap<>();
    rowA.put("name", "a");
    rowA.put("total", 5L);
    rowA.put("success", 4L);
    rowA.put("failed", 1L);
    rowA.put("last_used_at", "2026-12-16 10:00:00");
    Map<String, Object> rowB = new java.util.LinkedHashMap<>();
    rowB.put("name", "b");
    rowB.put("total", 2L);
    rowB.put("success", 2L);
    rowB.put("failed", 0L);
    rowB.put("last_used_at", null);
    rows.add(rowA);
    rows.add(rowB);
    when(jdbcTemplate.queryForList(anyString())).thenReturn(rows);

    List<Map<String, Object>> items = stats.list();

    assertThat(items).hasSize(2);
    assertThat(items.get(0).get("name")).isEqualTo("a");
  }

  @Test
  void list_缺表时返回空列表_不抛异常() {
    when(jdbcTemplate.queryForList(anyString()))
        .thenThrow(new org.springframework.dao.DataAccessResourceFailureException("表不存在"));

    assertThat(stats.list()).isEmpty();
  }

  @Test
  void touch_空技能名直接忽略() {
    stats.touch(" ", true);
    stats.touch(null, true);

    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
  }
}
