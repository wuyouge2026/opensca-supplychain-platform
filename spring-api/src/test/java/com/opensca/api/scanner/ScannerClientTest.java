package com.opensca.api.scanner;

import com.opensca.api.config.AppProperties;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.header;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

class ScannerClientTest {

  private static final String INTERNAL_TOKEN = "test-internal-token";
  private static final String BASE_URL = "http://scanner:8000/api/internal/scanner";

  private static ScannerClient.ScannerTaskRequest sampleRequest() {
    return new ScannerClient.ScannerTaskRequest(
        "biz-1",
        "1",
        "Demo",
        "uploads/biz-1/sample.txt",
        "results/biz-1",
        "default",
        List.of("json"),
        "sample.txt",
        "http://spring/api/internal/scanner/callback",
        "",
        0.8,
        false,
        false,
        "",
        "",
        true,
        true,
        true,
        true,
        true,
        "/usr/local/bin/trivy",
        "fs",
        "/usr/local/bin/semgrep",
        "auto",
         "/usr/local/bin/osv-scanner",
         false, // cicdCheck
         false, // secretScan
         false, // provenanceCheck
        false, // codeClone
        false, // containerCheck
        false, // lifecycleCheck
        false, // activityCheck
        "", // dast_url（动态测试目标）
        "", // dast_path（动态测试工具）
        "", // repo_url（按仓库扫描；CI/PR 触发）
        "",
        false, // enable_iast
        "", // iast_path
        "", // iast_report_path
        false, // enable_fuzzing
        "", // fuzzing_path
        "", // fuzzing_corpus_path
        // G-02：休眠引擎供给路径（depreach/zizmor/jelly/jelly_vulns/fingerprint_db）
        "",
        "",
        "",
        "",
        "",
        // G-14：IaC/镜像配置合规开关
        false,
        // G-17：扫描范围
        "all");  }

  @Test
  void createTaskShouldPostJsonWithInternalToken() {    AppProperties properties = new AppProperties();
    properties.getScanner().setBaseUrl(BASE_URL);
    // 内部接口已改为 fail-closed：调用方必须携带服务间共享凭据
    properties.getScanner().setInternalToken(INTERNAL_TOKEN);

    RestClient.Builder builder = RestClient.builder();
    MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
    server.expect(requestTo(BASE_URL + "/tasks"))
        .andExpect(method(HttpMethod.POST))
        .andExpect(header("X-Internal-Token", INTERNAL_TOKEN))
        .andRespond(withSuccess(
            """
            {"business_task_id":"biz-1","scanner_task_id":"scan-1","status":"queued","message":"任务已接收","queue_position":1}
            """,
            MediaType.APPLICATION_JSON));

    ScannerClient.ScannerTaskResponse response =
        new ScannerClient(builder.build(), properties).createTask(sampleRequest());

    assertThat(response.scanner_task_id()).isEqualTo("scan-1");
    server.verify();
  }

  @Test
  void createTaskShouldFailFastWithoutInternalToken() {
    RestClient restClient = mock(RestClient.class);
    AppProperties properties = new AppProperties(); // internal-token 缺省为空
    ScannerClient client = new ScannerClient(restClient, properties);

    // 未配置凭据时必须显式失败，绝不以无凭据方式调用内部接口（fail-closed）
    assertThrows(IllegalStateException.class, () -> client.createTask(sampleRequest()));
  }
}