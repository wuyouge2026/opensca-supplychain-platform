package com.opensca.api.config;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

/** 可观测性配置锁定：Prometheus 指标出口必须暴露，且不需要新增依赖。 */
class ActuatorExposureConfigTest {

  @Test
  void applicationYml_exposesPrometheusEndpoint() throws Exception {
    try (InputStream stream = getClass().getResourceAsStream("/application.yml")) {
      assertThat(stream).as("classpath:/application.yml 存在").isNotNull();
      String yaml = new String(stream.readAllBytes(), StandardCharsets.UTF_8);

      assertThat(yaml).contains("include: health,info,prometheus");
    }
  }
}
