package com.opensca.api.scanner;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withStatus;

import com.opensca.api.config.AppProperties;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;
import org.springframework.web.server.ResponseStatusException;

/**
 * 业务接口客户端错误映射（无 Spring 上下文）。
 *
 * <p>为什么单独锁定：合规基线 id 非法时扫描服务返回 400，本客户端若把它压成 500，
 * 前端就只能看到「调用扫描服务失败」，拿不到「可用基线: ...」这条可操作信息。
 */
class ScannerBusinessClientErrorTest {

  private static final String BASE_URL = "http://scanner:8000/api";

  @Test
  void 上游400_保留状态码与可读原因() {
    AppProperties properties = new AppProperties();
    properties.getScanner().setBusinessUrl(BASE_URL);
    properties.getScanner().setInternalToken("test-internal-token");

    RestClient.Builder builder = RestClient.builder();
    MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
    server.expect(requestTo(BASE_URL + "/compliance/controls?baseline=bad"))
        .andRespond(withStatus(HttpStatus.BAD_REQUEST)
            .contentType(MediaType.APPLICATION_JSON)
            .body("{\"detail\":\"未知的合规基线: bad；可用基线: dbll_v2, financial_2024, basic\"}"));

    ScannerBusinessClient client = new ScannerBusinessClient(builder.build(), properties);

    assertThatThrownBy(() -> client.getList("/compliance/controls?baseline=bad"))
        .isInstanceOfSatisfying(ResponseStatusException.class, ex -> {
          assertThat(ex.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
          assertThat(ex.getReason()).contains("dbll_v2", "financial_2024", "basic");
        });
    server.verify();
  }
}
