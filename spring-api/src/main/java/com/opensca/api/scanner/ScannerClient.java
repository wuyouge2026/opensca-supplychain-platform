package com.opensca.api.scanner;

import com.opensca.api.config.AppProperties;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.http.MediaType;
import org.springframework.web.client.RestClient;

@Component
public class ScannerClient {
  private static final Logger log = LoggerFactory.getLogger(ScannerClient.class);
  private final RestClient restClient;
  private final AppProperties properties;

  public ScannerClient(RestClient restClient, AppProperties properties) {
    this.restClient = restClient;
    this.properties = properties;
  }

  public ScannerTaskResponse createTask(ScannerTaskRequest request) {
    long deadline = System.currentTimeMillis() + properties.getScanner().getTaskTimeoutMs();
    int maxAttempts = properties.getScanner().getMaxRetries();
    Exception lastError = null;

    for (int attempt = 1; attempt <= maxAttempts; attempt++) {
      try {
        if (System.currentTimeMillis() > deadline) {
          throw new RuntimeException("Scanner API 超时（超过 " + properties.getScanner().getTaskTimeoutMs() + "ms）");
        }
        return restClient.post()
            .uri(properties.getScanner().getBaseUrl() + "/tasks")
            .contentType(MediaType.APPLICATION_JSON)
            .body(request)
            .retrieve()
            .body(ScannerTaskResponse.class);
      } catch (Exception ex) {
        lastError = ex;
        if (attempt < maxAttempts) {
          long backoff = (long) Math.pow(2, attempt) * 1000L;
          log.warn("Scanner API 调用失败（第{}/{}次）, {}ms 后重试: {}", attempt, maxAttempts, backoff, ex.getMessage());
          try { Thread.sleep(Math.min(backoff, 10_000L)); } catch (InterruptedException ie) { Thread.currentThread().interrupt(); break; }
        }
      }
    }
    throw new RuntimeException("Scanner API 调用失败，已重试 " + maxAttempts + " 次", lastError);
  }

  public ScannerStatusResponse getTask(String scannerTaskId) {
    return restClient.get()
        .uri(properties.getScanner().getBaseUrl() + "/tasks/" + scannerTaskId)
        .retrieve()
        .body(ScannerStatusResponse.class);
  }

  public record ScannerTaskRequest(
      String business_task_id,
      String project_id,
      String project_name,
      String input_object_key,
      String output_prefix,
      String report_template,
      List<String> formats,
      String source_object_name,
      String callback_url,
      String ai_model_path,
      boolean enable_ai,
      boolean enable_cn_vuln,
      boolean enable_malicious,
      boolean enable_source_risk,
      boolean enable_version_policy,
      boolean enable_license_check,
      String trivy_path,
      String trivy_scan_type,
      String semgrep_path,
      String semgrep_config,
      String osvscanner_path) {}

  public record ScannerTaskResponse(
      String business_task_id,
      String scanner_task_id,
      String status,
      String message,
      int queue_position) {}

  public void cancelTask(String scannerTaskId) {
    restClient.post()
        .uri(properties.getScanner().getBaseUrl() + "/tasks/" + scannerTaskId + "/cancel")
        .retrieve()
        .toBodilessEntity();
  }

  public record ScannerStatusResponse(
      String business_task_id,
      String scanner_task_id,
      String status,
      int progress,
      String error,
      String result_object_key,
      List<String> report_object_keys,
      Map<String, Object> summary) {}
}
