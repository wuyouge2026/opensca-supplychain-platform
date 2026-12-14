package com.opensca.api.compliance;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.scanner.ScannerBusinessClient;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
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
  void 合规检查_不传基线_路径不变() {
    when(complianceService.scannerTaskIdForTenant(7L)).thenReturn("scan-1");
    Map<String, Object> expected = Map.of("total_count", 6);
    when(scanner.getMap("/compliance/check/scan-1")).thenReturn(expected);

    assertThat(controller.check(7L, null)).isSameAs(expected);
    verify(scanner).getMap("/compliance/check/scan-1");
  }

  @Test
  void 合规检查_传基线_同一基线透传() {
    when(complianceService.scannerTaskIdForTenant(7L)).thenReturn("scan-1");
    when(scanner.getMap("/compliance/check/scan-1?baseline=basic")).thenReturn(Map.of());

    controller.check(7L, "basic");

    verify(scanner).getMap("/compliance/check/scan-1?baseline=basic");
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
