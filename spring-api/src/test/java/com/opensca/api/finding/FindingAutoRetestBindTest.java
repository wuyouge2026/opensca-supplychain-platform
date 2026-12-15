package com.opensca.api.finding;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.audit.AuditService;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.customer.CustomerScope;
import com.opensca.api.scan.ScanService;
import com.opensca.api.security.TenantScope;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * 「仓库扫描自动复测」的登记环节（CI/PR 触发）。
 *
 * <p>为什么不能复用 submitRetest：它会**再派发一次重扫**，而 CI 触发的仓库扫描本身就是
 * "改动后的新一次扫描" —— 用它会造成自我循环（扫描 → 复测 → 再扫描 → …）。
 * 所以这里只登记"复测记录 + 绑定本次扫描 + 置 RETESTING"，比对收口交给既有的
 * resolveRetestsForScan（判定口径：同组件 + 同 rule_id）。
 */
class FindingAutoRetestBindTest {

  private static final long RETEST_SCAN_ID = 101L;

  private JdbcTemplate jdbcTemplate;
  private FindingService findingService;

  @SuppressWarnings("unchecked")
  @BeforeEach
  void setUp() {
    jdbcTemplate = mock(JdbcTemplate.class);
    @SuppressWarnings("unchecked")
    ObjectProvider<ScanService> provider = mock(ObjectProvider.class);
    findingService =
        new FindingService(
            jdbcTemplate,
            mock(JsonSupport.class),
            mock(AuditService.class),
            mock(TenantScope.class),
            mock(CustomerScope.class),
            provider);
    when(jdbcTemplate.update(anyString(), any(), any(), any())).thenReturn(1);
    when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);
  }

  @Test
  void bindsEachFindingToTheCurrentScanAndMarksRetesting() {
    int bound = findingService.bindRetestsToScan(List.of(1L, 2L), RETEST_SCAN_ID, "CI 自动复测");

    assertThat(bound).isEqualTo(2);
    ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate, times(2)).update(sql.capture(), any(), any(), any());
    assertThat(sql.getAllValues())
        .allSatisfy(
            s -> {
              assertThat(s).contains("INSERT INTO finding_retest");
              assertThat(s).contains("'RUNNING'");
              // previous_status 由 SQL 自己从 finding 取，少一次查询也少一个竞态窗口
              assertThat(s).contains("SELECT id, ?, 'RUNNING', ?, status FROM finding");
            });
    // finding 进「复测中」，随后由 resolveRetestsForScan 收口（要么 FIXED，要么还原）。
    // 用具体 findingId 断言而不是 any(Object[].class)：后者会把 3 参数的插入调用一起匹配（测试会假失败）
    ArgumentCaptor<String> markSql = ArgumentCaptor.forClass(String.class);
    verify(jdbcTemplate, times(1)).update(markSql.capture(), eq(1L));
    verify(jdbcTemplate, times(1)).update(markSql.capture(), eq(2L));
    assertThat(markSql.getAllValues()).allSatisfy(s -> assertThat(s).contains("'RETESTING'"));
  }

  @Test
  void emptyInputIsNoop() {
    assertThat(findingService.bindRetestsToScan(List.of(), RETEST_SCAN_ID, "x")).isZero();
    assertThat(findingService.bindRetestsToScan(null, RETEST_SCAN_ID, "x")).isZero();

    verify(jdbcTemplate, never()).update(anyString(), any(), any(), any());
    verify(jdbcTemplate, never()).update(anyString(), any(Object[].class));
  }

  @Test
  void nullElementIsSkippedInsteadOfThrowing() {
    assertThat(findingService.bindRetestsToScan(Arrays.asList(1L, null), RETEST_SCAN_ID, "x"))
        .isEqualTo(1);

    verify(jdbcTemplate, times(1)).update(anyString(), any(), any(), any());
  }
}
