package com.opensca.api.scan;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.mock.web.MockMultipartFile;

/**
 * 自定义规则目录断链修复（2026-12-17）：两个扫描创建入口都必须接住这个参数。
 *
 * <p>此前 JSON 体里的 {@code custom_rules_path} 被前端发了几个月，后端没有任何字段接它
 * （multipart 也没有参数）——值在绑定层就被丢弃。本测试与
 * {@link ScanServiceCustomRulesPathTest} 各守一段：这里守 HTTP 绑定层
 * （multipart 参数名 {@code customRulesPath} / JSON 字段 {@code customRulesPath}），
 * 那里守服务层到 ScannerTaskRequest 的透传。
 */
class ScanControllerCustomRulesPathTest {

  private ScanService scanService;
  private ScanController controller;

  @BeforeEach
  void setUp() {
    scanService = mock(ScanService.class);
    controller = new ScanController(scanService, mock(ScanArchiveService.class));
  }

  /** multipart 入口的其余参数取与线上默认一致的固定值（与 ScanControllerEngineSelectionTest 同口径）。 */
  private void createMultipart(String customRulesPath) {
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
        customRulesPath,
        "all", // scanScope
        List.of("trivy"), // enabledEngines
        new MockMultipartFile("file", "x.zip", "application/zip", "zip".getBytes()));
  }

  @Test
  void multipart入口绑定customRulesPath参数() {
    createMultipart("/app/data/custom-rules/team");

    ArgumentCaptor<ScanController.CreateScanRequest> captor =
        ArgumentCaptor.forClass(ScanController.CreateScanRequest.class);
    verify(scanService).createTask(captor.capture());
    assertThat(captor.getValue().customRulesPath()).isEqualTo("/app/data/custom-rules/team");
  }

  @Test
  void multipart入口_缺省参数为空串() {
    createMultipart("");

    ArgumentCaptor<ScanController.CreateScanRequest> captor =
        ArgumentCaptor.forClass(ScanController.CreateScanRequest.class);
    verify(scanService).createTask(captor.capture());
    assertThat(captor.getValue().customRulesPath()).isEmpty();
  }

  @Test
  void json入口携带customRulesPath字段() {
    ScanController.CreateObjectScanRequest request = new ScanController.CreateObjectScanRequest(
        null, "Demo", "uploads/biz-1/x.zip", "x.zip", "json", "default", false,
        List.of("trivy"), null, "/app/data/custom-rules/team");

    controller.createFromObject(request);

    ArgumentCaptor<ScanController.CreateObjectScanRequest> captor =
        ArgumentCaptor.forClass(ScanController.CreateObjectScanRequest.class);
    verify(scanService).createObjectTask(captor.capture());
    assertThat(captor.getValue().customRulesPath()).isEqualTo("/app/data/custom-rules/team");
  }

  @Test
  void json入口_缺省字段为空串() {
    ScanController.CreateObjectScanRequest request = new ScanController.CreateObjectScanRequest(
        null, "Demo", "uploads/biz-1/x.zip", "x.zip", "json", "default", false,
        null, null);

    controller.createFromObject(request);

    ArgumentCaptor<ScanController.CreateObjectScanRequest> captor =
        ArgumentCaptor.forClass(ScanController.CreateObjectScanRequest.class);
    verify(scanService).createObjectTask(captor.capture());
    assertThat(captor.getValue().customRulesPath()).isEmpty();
  }
}
