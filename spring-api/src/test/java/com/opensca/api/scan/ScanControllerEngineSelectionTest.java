package com.opensca.api.scan;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

/**
 * 扫描创建接口的引擎勾选（2026-12-14）：controller 接参、校验、向下透传。
 *
 * <p>纯 JUnit + Mockito，不起 Spring MVC 上下文：这里验的是"绑定后的行为"——
 * 重复参数/逗号分隔最终都归一为同一个列表交给 service，非法值在 controller 就变成
 * {@link IllegalArgumentException}（全局异常处理 → 400）。
 */
class ScanControllerEngineSelectionTest {

  private ScanService scanService;
  private ScanController controller;

  @BeforeEach
  void setUp() {
    scanService = mock(ScanService.class);
    controller = new ScanController(scanService, mock(ScanArchiveService.class));
  }

  /** 走 multipart 创建入口（其余参数取与线上默认一致的固定值）。 */
  private ScanController.CreateScanRequest createWith(List<String> enabledEngines) {
    controller.create(
        null,
        "Demo",
        "json",
        "default",
        false, // enableAi
        false, // enableCicdCheck
        true, // enableCnVuln
        true, // enableMalicious
        true, // enableSourceRisk
        true, // enableVersionPolicy
        true, // enableLicenseCheck
        false, // enableSecretScan
        false, // enableProvenanceCheck
        false, // enableCodeClone
        false, // enableContainerCheck
        false, // enableLifecycleCheck
        false, // enableActivityCheck
        false, // enableMisconfigCheck
        false, // enableSummary
        false, // enableCompliance
        "", // dastUrl
        "", // dastPath
        false, // enableIast
        "", // iastPath
        "", // iastReportPath
        false, // enableFuzzing
        "", // fuzzingPath
        "", // fuzzingCorpusPath
        "", // customRulesPath（断链修复新增参数；本测试关注引擎勾选，规则目录取缺省）
        "all", // scanScope
        enabledEngines,
        null); // file（本测试只验参数搬运，不落盘）
    ArgumentCaptor<ScanController.CreateScanRequest> captor =
        ArgumentCaptor.forClass(ScanController.CreateScanRequest.class);
    verify(scanService).createTask(captor.capture());
    return captor.getValue();
  }

  @Test
  void multipartEndpointPassesEnabledEnginesDown() {
    assertThat(createWith(List.of("trivy", "semgrep")).enabledEngines())
        .containsExactly("trivy", "semgrep");
  }

  @Test
  void multipartEndpointAbsentEnginesStayNull() {
    assertThat(createWith(null).enabledEngines()).isNull();
  }

  @Test
  void multipartEndpointRejectsUnknownEngineBeforeService() {
    assertThatThrownBy(() -> createWith(List.of("nope")))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("未知的扫描引擎")
        .hasMessageContaining("nope");
    verify(scanService, never()).createTask(org.mockito.ArgumentMatchers.any());
  }

  @Test
  void jsonEndpointPassesEnabledEnginesDown() {
    ScanController.CreateObjectScanRequest request = new ScanController.CreateObjectScanRequest(
        null, "Demo", "uploads/biz-1/x.zip", "x.zip", "json", "default", false,
        List.of("code_clone"), null);

    controller.createFromObject(request);

    ArgumentCaptor<ScanController.CreateObjectScanRequest> captor =
        ArgumentCaptor.forClass(ScanController.CreateObjectScanRequest.class);
    verify(scanService).createObjectTask(captor.capture());
    assertThat(captor.getValue().enabledEngines()).containsExactly("code_clone");
  }

  @Test
  void jsonEndpointRejectsEmptySelectionBeforeService() {
    ScanController.CreateObjectScanRequest request = new ScanController.CreateObjectScanRequest(
        null, "Demo", "uploads/biz-1/x.zip", "x.zip", "json", "default", false,
        List.of(), null);

    assertThatThrownBy(() -> controller.createFromObject(request))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("不能为空");
    verify(scanService, never()).createObjectTask(org.mockito.ArgumentMatchers.any());
  }
}
