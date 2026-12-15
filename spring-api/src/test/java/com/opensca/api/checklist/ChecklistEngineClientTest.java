package com.opensca.api.checklist;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.opensca.api.config.AppProperties;
import com.opensca.api.config.JsonSupport;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.client.ClientHttpRequest;
import org.springframework.mock.http.client.MockClientHttpRequest;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;

/**
 * 自动回填端点的请求体契约。
 *
 * <p>守一件事：<b>{@code projectId} 是可选上下文</b>（客户级管理评估没有项目）。
 * 没有项目时**整个键都不能出现**——扫描服务侧按 {@code payload.get("projectId")} 取，
 * 多一个 {@code "projectId": null} 对它只是噪音，对将来收紧成严格 pydantic 模型就是 400。
 * 有项目时必须原样带上（项目级行为不能变）。
 */
class ChecklistEngineClientTest {

  private static final String BUSINESS_URL = "http://scanner:8000/api";
  private static final String INTERNAL_TOKEN = "test-internal-token";

  private MockRestServiceServer server;
  private ChecklistEngineClient client;

  private void bind(java.util.function.Consumer<String> bodyAssertion) {
    AppProperties properties = new AppProperties();
    properties.getScanner().setBusinessUrl(BUSINESS_URL);
    properties.getScanner().setInternalToken(INTERNAL_TOKEN);
    RestClient.Builder builder = RestClient.builder();
    server = MockRestServiceServer.bindTo(builder).build();
    client = new ChecklistEngineClient(builder.build(), properties,
        new JsonSupport(new ObjectMapper()));
    server.expect(requestTo(BUSINESS_URL + ChecklistEngineClient.AUTOFILL_PATH))
        .andExpect(method(HttpMethod.POST))
        .andExpect(request -> bodyAssertion.accept(bodyOf(request)))
        .andRespond(withSuccess(
            """
            {"filled":1,"skipped":[],"responses":[],"autoRulesStatus":"OK"}
            """,
            MediaType.APPLICATION_JSON));
  }

  /** 客户级：没有项目 → 请求体里不能有 projectId 键（连 {@code null} 都不发）。 */
  @Test
  void 自动回填_客户级无项目_请求体不含projectId() {
    bind(body -> assertThat(body).doesNotContain("projectId"));

    // 用包装类型变量而不是字面 null：客户级作业的 projectId 就是 Long null，
    // 这一层包装（而不是拆箱成 long）正是本次修复的要点（见 2026-12-15 P0-1）。
    Long projectId = null;
    Map<String, Object> result = client.autofill(projectId, ChecklistFactsFixtures.empty(), items());

    assertThat(result).containsEntry("filled", 1);
    server.verify();
  }

  /** 项目级：有项目 → 必须原样带上（既有行为，不许被本次修复改掉）。 */
  @Test
  void 自动回填_项目级_请求体带projectId() {
    bind(body -> assertThat(body).contains("\"projectId\":7"));

    client.autofill(7L, ChecklistFactsFixtures.empty(), items());

    server.verify();
  }

  private static List<Map<String, Object>> items() {
    return List.of(Map.of("itemNo", "1.1", "autoRuleCode", "R1"));
  }

  /** 取实际发出的 JSON body（MockRestServiceServer 的请求对象自带缓存）。 */
  private static String bodyOf(ClientHttpRequest request) {
    return ((MockClientHttpRequest) request).getBodyAsString();
  }
}
