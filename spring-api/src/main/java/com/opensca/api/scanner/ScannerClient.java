package com.opensca.api.scanner;

import com.opensca.api.config.AppProperties;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import org.springframework.core.ParameterizedTypeReference;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.http.MediaType;
import org.springframework.web.client.HttpClientErrorException;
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
    // 凭据缺失直接失败：不进入重试循环（匿名重试无意义，且会掩盖配置错误）
    String internalToken = internalToken();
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
            .header("X-Internal-Token", internalToken())
            .contentType(MediaType.APPLICATION_JSON)
            .body(request)
            .retrieve()
            .body(ScannerTaskResponse.class);
      } catch (HttpClientErrorException ex) {
        // 4xx 属于请求/配置错误（如输入路径不在白名单、参数校验失败）：重试无意义，
        // 直接失败并保留上游错误信息，避免 3 次重试 + 退避把失败反馈拖到数秒后。
        throw new RuntimeException(
            "Scanner API 拒绝请求（" + ex.getStatusCode() + "）: " + ex.getResponseBodyAsString(), ex);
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
        .header("X-Internal-Token", internalToken())
        .retrieve()
        .body(ScannerStatusResponse.class);
  }

  /**
   * 内部扫描接口（{@code /api/internal/**}）的共享凭据。
   *
   * <p>未配置时直接抛异常：宁可不扫描，也不允许以“无凭据”方式调用内部接口
   * （扫描服务侧同样 fail-closed 地拒绝）。
   *
   * @return 非空的内部调用凭据
   * @throws IllegalStateException 未配置 {@code OPENSCA_INTERNAL_TOKEN}
   */
  private String internalToken() {
    String token = properties.getScanner().getInternalToken();
    if (token == null || token.isBlank()) {
      throw new IllegalStateException(
          "未配置 opensca.scanner.internal-token（OPENSCA_INTERNAL_TOKEN），拒绝调用扫描服务内部接口");
    }
    return token;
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
      // 自定义规则目录（2026-12-17 断链修复）：此前前端一直提交该字段但本 record 没有它，
      // 值在绑定层被静默丢弃，扫描器侧 fastapi_app.py 消费 req.custom_rules_path 永远为空。
      // 缺省 ""（空 = 仅内置规则与 RuleHub 分发规则库），语义与 scanner 侧 schema 一致
      String custom_rules_path,
      double ai_threshold,
      boolean enable_ai,
      boolean enable_llm,
      String llm_api_key,
      String llm_endpoint,
      // 数据外发防护（2026-12-16）：路径匿名化开关透传（安全默认 true；scanner 侧缺省同样为 true）
      boolean anonymize_paths,
      boolean enable_cn_vuln,
      boolean enable_malicious,
      boolean enable_source_risk,
      boolean enable_version_policy,
      boolean enable_license_check,
      String trivy_path,
      String trivy_scan_type,
      String semgrep_path,
      String semgrep_config,
      String osvscanner_path,
      // G-02 休眠引擎供给（2026-12-18）：depreach（模块目录）与 jelly（可执行文件）。
      // 此前两个值只进容器环境、从不进请求体，镜像内装好的引擎永远「未启用」
      // （任务 136 复盘）。空串 = 引擎关闭；下发路径须满足扫描侧 scan_guard 白名单。
      String depreach_path,
      String jelly_path,
      boolean enable_cicd_check,
      boolean enable_secret_scan,
      boolean enable_provenance_check,
      boolean enable_code_clone,
      boolean enable_container_check,
      boolean enable_lifecycle_check,
      boolean enable_activity_check,
      // 动态测试接入通道
      String dast_url,
      String dast_path,
      // 按仓库扫描（CI/PR 触发）：两个都为空时扫描器按 input_object_key 取制品
      String repo_url,
      String repo_branch,
      // IAST（运行时探针产物回传）与模糊测试（工具 + 语料）的接入通道
      boolean enable_iast,
      String iast_path,
      String iast_report_path,
      boolean enable_fuzzing,
      String fuzzing_path,
      String fuzzing_corpus_path,
      // IaC/镜像配置检查：默认关闭（历史上引擎已支持，但平台没这条通道，UI 无法开启）
      boolean enable_misconfig_check,
      // G-17：扫描范围（all | direct_only）
      String scan_scope,
      // 扫描引擎可勾选：null = 不指定（scanner 侧全部引擎按现有逻辑跑，老行为不变）；
      // 非空列表 = 只跑这些引擎（scanner 侧会再校验一次，未知名 → 400）
      List<String> enabled_engines,
      boolean enable_summary,
      boolean enable_compliance) {}

  /**
   * 计算供应链依赖拓扑（扫描服务内部图接口）。
   *
   * <p>为什么按负载传递（组件/依赖/发现）：图算法在扫描服务侧只有一份实现，
   * Java 侧重写一遍必然出现"页面与报告口径不一致"。
   *
   * @param payload components / dependencies / findings / binary_components
   * @return 图结构 + 摘要（nodes / edges / criticalPath / stats / summary）
   */
  public Map<String, Object> supplyChainGraph(Map<String, Object> payload) {
    return restClient
        .post()
        .uri(properties.getScanner().getGraphUrl())
        .header("X-Internal-Token", internalToken())
        .contentType(MediaType.APPLICATION_JSON)
        .body(payload)
        .retrieve()
        .body(new ParameterizedTypeReference<Map<String, Object>>() {});
  }

  public record ScannerTaskResponse(
      String business_task_id,
      String scanner_task_id,
      String status,
      String message,
      int queue_position) {}

  public void cancelTask(String scannerTaskId) {
    restClient.post()
        .uri(properties.getScanner().getBaseUrl() + "/tasks/" + scannerTaskId + "/cancel")
        .header("X-Internal-Token", internalToken())
        .retrieve()
        .toBodilessEntity();
  }

  public record ScannerStatusResponse(
      String business_task_id,
      String scanner_task_id,
      String status,
      int progress,
      String stage_message,
      String error,
      String result_object_key,
      List<String> report_object_keys,
      Map<String, Object> summary) {}
}