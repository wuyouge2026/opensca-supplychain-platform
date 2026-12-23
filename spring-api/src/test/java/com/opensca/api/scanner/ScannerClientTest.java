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
    return sampleRequest(null);
  }

  /** @param enabledEngines 引擎勾选；null = 不传该字段（老行为：全部引擎） */
  private static ScannerClient.ScannerTaskRequest sampleRequest(List<String> enabledEngines) {
    return sampleRequest(enabledEngines, "", "");
  }

  private static ScannerClient.ScannerTaskRequest sampleRequest(
      List<String> enabledEngines, String repoUrl, String repoBranch) {
    return sampleRequest(enabledEngines, repoUrl, repoBranch, "");
  }

  private static ScannerClient.ScannerTaskRequest sampleRequest(
      List<String> enabledEngines, String repoUrl, String repoBranch, String customRulesPath) {
    return sampleRequest(enabledEngines, repoUrl, repoBranch, customRulesPath, "", "");
  }

  /**
   * G-02 休眠引擎供给（2026-12-18）：depreach/jelly 路径随请求下发。
   *
   * @param depreachPath DepReach 模块目录（site-packages）；空串 = 引擎关闭
   * @param jellyPath Jelly 可执行文件路径；空串 = 引擎关闭
   */
  private static ScannerClient.ScannerTaskRequest sampleRequest(
      List<String> enabledEngines,
      String repoUrl,
      String repoBranch,
      String customRulesPath,
      String depreachPath,
      String jellyPath) {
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
        // 断链修复（2026-12-17）：custom_rules_path（ai_model_path 之后）
        customRulesPath,
        0.8,
        false,
        false,
        "",
        "",
        true, // anonymize_paths（默认开启：路径不外发）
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
         // G-02（2026-12-18）：depreach_path 在 osvscanner_path 之后、jelly_path 在其后
         depreachPath,
         jellyPath,
         false, // enable_cicd_check
         false, // enable_secret_scan
         false, // enable_provenance_check
         false, // enable_code_clone
         false, // enable_container_check
         false, // enable_lifecycle_check
         false, // enable_activity_check
         "", // dast_url
         "", // dast_path
         repoUrl, // repo_url
         repoBranch, // repo_branch
         false, // enable_iast
         "", // iast_path
         "", // iast_report_path
         false, // enable_fuzzing
         "", // fuzzing_path
         "", // fuzzing_corpus_path
         false, // enable_misconfig_check
         "all", // scan_scope
         enabledEngines,
         false, // enable_summary
         false); // enable_compliance
  }

  @Test
  void createTaskShouldPostJsonWithInternalToken() {
    AppProperties properties = new AppProperties();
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

  /**
   * per-engine selection（2026-12-14）：引擎勾选必须以 {@code enabled_engines} 字段
   * 出现在扫描 body 里——scanner 侧靠这个字段名区分"未传"（全跑）与"只跑这些"。
   */
  @Test
  void createTaskShouldSerialiseEnabledEngines() {
    RestClient.Builder builder = RestClient.builder();
    MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
    server.expect(requestTo(BASE_URL + "/tasks"))
        .andExpect(request -> assertThat(bodyOf(request))
            .contains("\"enabled_engines\":[\"trivy\",\"semgrep\"]"))
        .andRespond(withSuccess(
            """
            {"business_task_id":"biz-1","scanner_task_id":"scan-1","status":"queued","message":"任务已接收","queue_position":1}
            """,
            MediaType.APPLICATION_JSON));

    new ScannerClient(builder.build(), propertiesWithToken())
        .createTask(sampleRequest(List.of("trivy", "semgrep")));

    server.verify();
  }

  /** 未指定引擎时字段为 null：不能伪装成"空数组"（那会被 scanner 按 400 拒绝）。 */
  @Test
  void createTaskShouldSendNullEnabledEnginesWhenAbsent() {
    RestClient.Builder builder = RestClient.builder();
    MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
    server.expect(requestTo(BASE_URL + "/tasks"))
        .andExpect(request -> assertThat(bodyOf(request)).contains("\"enabled_engines\":null"))
        .andRespond(withSuccess(
            """
            {"business_task_id":"biz-1","scanner_task_id":"scan-1","status":"queued","message":"任务已接收","queue_position":1}
            """,
            MediaType.APPLICATION_JSON));

    new ScannerClient(builder.build(), propertiesWithToken()).createTask(sampleRequest(null));

    server.verify();
  }

  /** 按仓库扫描：repo_url / repo_branch 必须原样进入 scanner 请求（CI/PR 触发路径 A）。 */
  @Test
  void createTaskShouldSerialiseRepoSource() {
    RestClient.Builder builder = RestClient.builder();
    MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
    server.expect(requestTo(BASE_URL + "/tasks"))
        .andExpect(request -> assertThat(bodyOf(request))
            .contains("\"repo_url\":\"https://gitlab.example.com/g/p.git\"")
            .contains("\"repo_branch\":\"feature/x\""))
        .andRespond(withSuccess(
            """
            {"business_task_id":"biz-1","scanner_task_id":"scan-1","status":"queued","message":"任务已接收","queue_position":1}
            """,
            MediaType.APPLICATION_JSON));

    new ScannerClient(builder.build(), propertiesWithToken())
        .createTask(sampleRequest(null, "https://gitlab.example.com/g/p.git", "feature/x"));

    server.verify();
  }

  /**
   * 数据外发防护（2026-12-16）：路径匿名化开关必须以 {@code anonymize_paths} 字段
   * 出现在扫描 body 里——Spring 不下发时 scanner 侧按默认 true 兜底，但显式下发
   * 是两端契约，便于审计"该次扫描路径是否脱敏"。
   */
  @Test
  void createTaskShouldSerialiseAnonymizePaths() {
    RestClient.Builder builder = RestClient.builder();
    MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
    server.expect(requestTo(BASE_URL + "/tasks"))
        .andExpect(request -> assertThat(bodyOf(request))
            .contains("\"anonymize_paths\":true"))
        .andRespond(withSuccess(
            """
            {"business_task_id":"biz-1","scanner_task_id":"scan-1","status":"queued","message":"任务已接收","queue_position":1}
            """,
            MediaType.APPLICATION_JSON));

    new ScannerClient(builder.build(), propertiesWithToken()).createTask(sampleRequest(null));

    server.verify();
  }

  /**
   * 断链修复（2026-12-17）：{@code custom_rules_path} 必须以该字段名出现在扫描 body 里
   * （scanner 侧 fastapi_app.py 按 {@code req.custom_rules_path} 消费）。
   */
  @Test
  void createTaskShouldSerialiseCustomRulesPath() {
    RestClient.Builder builder = RestClient.builder();
    MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
    server.expect(requestTo(BASE_URL + "/tasks"))
        .andExpect(request -> assertThat(bodyOf(request))
            .contains("\"custom_rules_path\":\"/app/data/custom-rules/team\""))
        .andRespond(withSuccess(
            """
            {"business_task_id":"biz-1","scanner_task_id":"scan-1","status":"queued","message":"任务已接收","queue_position":1}
            """,
            MediaType.APPLICATION_JSON));

    new ScannerClient(builder.build(), propertiesWithToken())
        .createTask(sampleRequest(null, "", "", "/app/data/custom-rules/team"));

    server.verify();
  }

  /** 未指定规则目录时该字段为空串（与 scanner 侧字符串字段缺省一致，不发 null）。 */
  @Test
  void createTaskShouldSendEmptyCustomRulesPathWhenAbsent() {
    RestClient.Builder builder = RestClient.builder();
    MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
    server.expect(requestTo(BASE_URL + "/tasks"))
        .andExpect(request -> assertThat(bodyOf(request))
            .contains("\"custom_rules_path\":\"\""))
        .andRespond(withSuccess(
            """
            {"business_task_id":"biz-1","scanner_task_id":"scan-1","status":"queued","message":"任务已接收","queue_position":1}
            """,
            MediaType.APPLICATION_JSON));

    new ScannerClient(builder.build(), propertiesWithToken()).createTask(sampleRequest(null));

    server.verify();
  }

  /**
   * G-02 休眠引擎供给（2026-12-18）：depreach_path / jelly_path 必须以这些字段名
   * 出现在扫描 body 里——scanner 侧 DepReachStage/JellyStage 按
   * {@code engine.depreach_path} / {@code engine.jelly_path} 判定启用，
   * Spring 不下发时永远为空，镜像内装好的引擎永远「未启用」（任务 136 复盘）。
   */
  @Test
  void createTaskShouldSerialiseDepreachAndJellyPaths() {
    RestClient.Builder builder = RestClient.builder();
    MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
    server.expect(requestTo(BASE_URL + "/tasks"))
        .andExpect(request -> assertThat(bodyOf(request))
            .contains("\"depreach_path\":\"/usr/local/lib/python3.13/site-packages\"")
            .contains("\"jelly_path\":\"/opt/jelly/bin/jelly\""))
        .andRespond(withSuccess(
            """
            {"business_task_id":"biz-1","scanner_task_id":"scan-1","status":"queued","message":"任务已接收","queue_position":1}
            """,
            MediaType.APPLICATION_JSON));

    new ScannerClient(builder.build(), propertiesWithToken())
        .createTask(sampleRequest(null, "", "", "",
            "/usr/local/lib/python3.13/site-packages", "/opt/jelly/bin/jelly"));

    server.verify();
  }

  /** 未配置休眠引擎时两个字段为空串（与 scanner 侧字符串字段缺省一致，不发 null）。 */
  @Test
  void createTaskShouldSendEmptyDepreachAndJellyPathsWhenAbsent() {
    RestClient.Builder builder = RestClient.builder();
    MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
    server.expect(requestTo(BASE_URL + "/tasks"))
        .andExpect(request -> assertThat(bodyOf(request))
            .contains("\"depreach_path\":\"\"")
            .contains("\"jelly_path\":\"\""))
        .andRespond(withSuccess(
            """
            {"business_task_id":"biz-1","scanner_task_id":"scan-1","status":"queued","message":"任务已接收","queue_position":1}
            """,
            MediaType.APPLICATION_JSON));

    new ScannerClient(builder.build(), propertiesWithToken()).createTask(sampleRequest());

    server.verify();
  }

  private static AppProperties propertiesWithToken() {
    AppProperties properties = new AppProperties();
    properties.getScanner().setBaseUrl(BASE_URL);
    properties.getScanner().setInternalToken(INTERNAL_TOKEN);
    return properties;
  }

  /** 取实际发出的 JSON body（MockRestServiceServer 的请求对象自带缓存）。 */
  private static String bodyOf(org.springframework.http.client.ClientHttpRequest request) {
    return ((org.springframework.mock.http.client.MockClientHttpRequest) request).getBodyAsString();
  }
}