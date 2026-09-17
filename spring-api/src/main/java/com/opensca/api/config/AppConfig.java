package com.opensca.api.config;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.minio.MinioClient;
import java.util.Arrays;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.client.RestClient;
import org.springframework.web.servlet.config.annotation.CorsRegistry;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

@Configuration
@EnableConfigurationProperties(AppProperties.class)
public class AppConfig {
  @Bean
  public PasswordEncoder passwordEncoder() {
    return new BCryptPasswordEncoder();
  }

  @Bean
  public RestClient restClient(RestClient.Builder builder) {
    SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
    factory.setConnectTimeout(10_000);
    factory.setReadTimeout(120_000);
    return builder.requestFactory(factory).build();
  }

  @Bean
  public MinioClient minioClient(AppProperties properties) {
    AppProperties.Minio minio = properties.getMinio();
    return MinioClient.builder()
        .endpoint(minio.getEndpoint())
        .credentials(minio.getAccessKey(), minio.getSecretKey())
        .build();
  }

  @Bean
  public JsonSupport jsonSupport(ObjectMapper objectMapper) {
    return new JsonSupport(objectMapper);
  }

  @Bean
  public WebMvcConfigurer webMvcConfigurer(
      AuthInterceptor authInterceptor,
      @Value("${opensca.web.allowed-origins:}") String allowedOrigins) {
    return new WebMvcConfigurer() {
      @Override
      public void addCorsMappings(CorsRegistry registry) {
        // 默认不注册任何跨域规则（前端与 API 同源部署）。
        // 确需跨域时用 OPENSCA_ALLOWED_ORIGINS 显式列出；禁止通配 + 携带凭据的组合
        // （原先 allowedOriginPatterns("*") + allowCredentials(true) 允许任意站点带凭据访问）。
        if (allowedOrigins == null || allowedOrigins.isBlank()) {
          return;
        }
        String[] origins = Arrays.stream(allowedOrigins.split(","))
            .map(String::trim)
            .filter(origin -> !origin.isEmpty() && !"*".equals(origin))
            .toArray(String[]::new);
        if (origins.length == 0) {
          return;
        }
        registry.addMapping("/api/**")
            .allowedOrigins(origins)
            .allowedMethods("GET", "POST", "PUT", "DELETE", "OPTIONS")
            .allowedHeaders("Authorization", "Content-Type", "Accept")
            .allowCredentials(true);
      }

      @Override
      public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(authInterceptor)
            .addPathPatterns("/api/**")
            .excludePathPatterns("/api/auth/login", "/api/health");
      }
    };
  }
}