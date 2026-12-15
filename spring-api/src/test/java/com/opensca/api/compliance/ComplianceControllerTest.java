package com.opensca.api.compliance;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.opensca.api.common.NotFoundException;
import com.opensca.api.scanner.ScannerBusinessClient;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

/**
 * 合规控制器行为锁定（纯单元测试，无 Spring 上下文）。
 *
 * <p>回归要点：{@code baseline} 只在显式传入时才出现在调用路径上——缺省路径必须与
 * 改动前逐字符一致；上游 4xx（例如非法基线 id 的 400）必须原样上抛，不能被包装成 500。
 */
class ComplianceControllerTest {

  private ScannerBusinessClient scanner;
  private ComplianceService complianceService;
  private ComplianceController controller;

  @BeforeEach
  void setUp() {
    scanner = mock(ScannerBusinessClient.class);
    complianceService = mock(ComplianceService.class);
    controller = new ComplianceController(scanner, complianceService);
  }

  @Test
  void 控制项_不传基线_调用路径与历史一致() {
    List<Map<String, Object>> expected = List.of(Map.of("id", "8.1.1", "name", "身份鉴别"));
    when(scanner.getList("/compliance/controls")).thenReturn(expected);

    assertThat(controller.controls(null)).isSameAs(expected);
    verify(scanner).getList("/compliance/controls");
  }

  @Test
  void 控制项_传基线_透传为查询参数() {
    List<Map<String, Object>> expected = List.of(Map.of("id", "F1", "name", "开源组件管理"));
    when(scanner.getList("/compliance/controls?baseline=financial_2024")).thenReturn(expected);

    assertThat(controller.controls("financial_2024")).isSameAs(expected);
    verify(scanner).getList("/compliance/controls?baseline=financial_2024");
  }

  @Test
  void 控制项_空白基线_视为缺省() {
    when(scanner.getList("/compliance/controls")).thenReturn(List.of());

    assertThat(controller.controls("  ")).isEmpty();
    verify(scanner).getList("/compliance/controls");
  }

  @Test
  void 基线列表_原样代理扫描服务() {
    List<Map<String, Object>> baselines = List.of(
        Map.of("id", "dbll_v2", "name", "等保 2.0", "description", "等级保护 2.0 供应链安全相关控制项"),
        Map.of("id", "financial_2024", "name", "金融行业", "description", "金融行业供应链安全评估基线"),
        Map.of("id", "basic", "name", "基础评估", "description", "通用基础供应链安全评估基线"));
    when(scanner.getList("/compliance/baselines")).thenReturn(baselines);

    assertThat(controller.baselines()).isSameAs(baselines);
    verify(scanner).getList("/compliance/baselines");
  }

  @Test
  void 合规检查_由持久化发现构建请求并调用新端点() {
    Map<String, Object> payload = new LinkedHashMap<>();
    payload.put("findings", List.of(Map.of("rule_id", "MALICIOUS_001")));
    payload.put("project_name", "demo");
    payload.put("scan_id", "scan-1");
    when(complianceService.findingsPayloadForTenant(7L)).thenReturn(payload);
    Map<String, Object> expected = Map.of("total_count", 6);
    when(scanner.postMap("/compliance/check-findings", payload)).thenReturn(expected);

    assertThat(controller.check(7L, null)).isSameAs(expected);
    verify(complianceService).findingsPayloadForTenant(7L);
    verify(scanner).postMap("/compliance/check-findings", payload);
    verify(scanner, never()).getMap(anyString());
  }

  @Test
  void 合规检查_显式基线放进请求体() {
    when(complianceService.findingsPayloadForTenant(7L))
        .thenReturn(new LinkedHashMap<>());
    when(scanner.postMap(eq("/compliance/check-findings"), any())).thenReturn(Map.of());

    controller.check(7L, "basic");

    ArgumentCaptor<Object> body = ArgumentCaptor.forClass(Object.class);
    verify(scanner).postMap(eq("/compliance/check-findings"), body.capture());
    assertThat((Map<String, Object>) body.getValue()).containsEntry("baseline", "basic");
  }

  @Test
  void 合规检查_空白基线不写入请求体() {
    Map<String, Object> payload = new LinkedHashMap<>();
    when(complianceService.findingsPayloadForTenant(7L)).thenReturn(payload);
    when(scanner.postMap(eq("/compliance/check-findings"), any())).thenReturn(Map.of());

    controller.check(7L, "  ");

    assertThat(payload).doesNotContainKey("baseline");
  }

  @Test
  void 合规检查_任务不存在或跨租户_404且不调用扫描服务() {
    when(complianceService.findingsPayloadForTenant(99L))
        .thenThrow(new NotFoundException("扫描任务不存在: 99"));

    assertThatThrownBy(() -> controller.check(99L, null))
        .isInstanceOf(NotFoundException.class)
        .hasMessageContaining("99");
    verifyNoInteractions(scanner);
  }

  @Test
  void 上游非法基线_400_原样上抛且原因可读() {
    when(scanner.getList("/compliance/controls?baseline=bad"))
        .thenThrow(new ResponseStatusException(
            HttpStatus.BAD_REQUEST,
            "未知的合规基线: bad；可用基线: dbll_v2, financial_2024, basic"));

    assertThatThrownBy(() -> controller.controls("bad"))
        .isInstanceOfSatisfying(ResponseStatusException.class, ex -> {
          assertThat(ex.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
          assertThat(ex.getReason()).contains("dbll_v2", "financial_2024", "basic");
        });
  }
}
