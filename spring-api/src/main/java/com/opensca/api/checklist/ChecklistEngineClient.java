package com.opensca.api.checklist;

import com.opensca.api.config.AppProperties;
import com.opensca.api.config.AuthInterceptor;
import com.opensca.api.config.JsonSupport;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.core.io.ByteArrayResource;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

/**
 * 调用扫描服务的检查表口径端点（设计文档 §D.9 的通道）。
 *
 * <p>为什么口径在扫描服务：{@code core/checklist/} 是唯一实现（解析/规则/评分/渲染），
 * 且 Java 侧没有 docx 库；两端各写一遍必然漂移（既有 {@code internal_graph} 同一考量）。
 * Java 只负责取数、落库、判权、审计与编排。
 *
 * <p>错误语义（服务间接口，稳定性优先）：
 * <ul>
 *   <li>4xx（文件不合规、参数错）→ {@link IllegalArgumentException}，<b>不重试</b>
 *       （重试不会变好，只会把失败反馈拖后）；</li>
 *   <li>网络/5xx → 重试一次后抛 {@link IllegalStateException}，附上原因；</li>
 *   <li>凭据未配置 → 直接失败（fail-closed，与 {@code ScannerClient} 同规则）。</li>
 * </ul>
 */
@Component
public class ChecklistEngineClient {

  private static final Logger log = LoggerFactory.getLogger(ChecklistEngineClient.class);

  /** 模板解析端点（相对 {@code opensca.scanner.business-url}，即扫描服务 {@code /api/**} 业务根）。 */
  static final String PARSE_TEMPLATE_PATH = "/internal/checklist/templates/parse";

  /** 自动回填端点（规则判据、冲突消解、得分都在扫描服务侧算，见设计 §D.9）。 */
  static final String AUTOFILL_PATH = "/internal/checklist/autofill";

  /** 纯口径端点：只算生效判定/冲突/得分（不跑规则、不碰事实），供填写时逐条重算。 */
  static final String RESOLVE_PATH = "/internal/checklist/resolve";

  /** 合成端点（模块得分/覆盖率/否决门/结论都在扫描服务侧算）。 */
  static final String SUMMARIZE_PATH = "/internal/checklist/summarize";

  /** 报告渲染端点（返回 docx 字节）。 */
  static final String RENDER_PATH = "/internal/checklist/render";

  /** 综合报告渲染端点（技术检测 × 检测表，返回 docx 字节；口径同在扫描服务侧）。 */
  static final String RENDER_COMPOSITE_PATH = "/internal/report/composite";

  /** 客户整体报告渲染端点（N 软件技术评估 + 1 管理评估，返回 docx 字节）。 */
  static final String RENDER_CUSTOMER_PATH = "/internal/report/customer";

  /** 标准报告渲染端点（按已入库的 report.json 还原 Report 后渲染 html/json/pdf）。 */
  static final String RENDER_STANDARD_REPORT_PATH = "/internal/reports/render";

  private final RestClient restClient;
  private final AppProperties properties;
  private final JsonSupport json;

  public ChecklistEngineClient(RestClient restClient, AppProperties properties, JsonSupport json) {
    this.restClient = restClient;
    this.properties = properties;
    this.json = json;
  }

  /**
   * 解析检查表 docx，返回可直接落库的条款/分组/术语替换结构（扫描服务侧不落库）。
   *
   * @param filename 原文件名（仅用于选择解析器与错误提示）
   * @param content docx 字节
   * @return {@code {checksum, sourceFormat, itemCount, sections[], items[], substitutions[],
   *     warnings[], autoRulesStatus, autoBound{}, unboundRules[], bindingProblems[], moduleCounts{}}}
   * @throws IllegalArgumentException 文件不合规（4xx）
   * @throws IllegalStateException 凭据未配置或扫描服务不可用
   */
  public Map<String, Object> parseTemplate(String filename, byte[] content) {
    String token = internalToken();
    String url = businessUrl() + PARSE_TEMPLATE_PATH;
    RestClientException lastError = null;

    for (int attempt = 1; attempt <= 2; attempt++) {
      try {
        Map<String, Object> body = restClient.post()
            .uri(url)
            .header(AuthInterceptor.INTERNAL_TOKEN_HEADER, token)
            .contentType(MediaType.MULTIPART_FORM_DATA)
            .body(multipart(filename, content))
            .retrieve()
            .body(new ParameterizedTypeReference<Map<String, Object>>() {});
        if (body == null) {
          throw new IllegalStateException("检查表解析未返回内容");
        }
        log.info("检查表解析完成：{} 条，checksum={}", body.get("itemCount"), body.get("checksum"));
        return body;
      } catch (HttpClientErrorException ex) {
        throw new IllegalArgumentException(
            "检查表解析被拒绝（" + ex.getStatusCode() + "）：" + errorDetail(ex), ex);
      } catch (RestClientException ex) {
        lastError = ex;
        log.warn("检查表解析调用失败（第 {}/2 次）：{}", attempt, ex.getMessage());
      }
    }
    throw new IllegalStateException("检查表解析服务不可用：" + (lastError == null ? "" : lastError.getMessage()),
        lastError);
  }

  /**
   * 执行自动回填：由扫描服务按事实快照算出机器判定、**生效判定与冲突**、得分。
   *
   * <p>为什么连冲突消解与得分也要它算：那是口径（设计 §D.9 的边界清单），
   * 在 Java 再实现一遍就是两份口径，必然漂移。
   *
   * <p>项目是**可选上下文**：规则判据只吃 {@code facts}（扫描服务侧 {@code _rule_*} 全部是
   * {@code Facts -> AutoFillResult}），{@code projectId} 只用于把证据里的 {@code {projectId}}
   * 占位换成真实项目。客户级管理评估没有项目（{@code project_id = NULL}），此时
   * <b>整个键都不发</b>——扫描服务侧按 {@code payload.get("projectId")} 取，缺键即"没有项目"，
   * 占位原样保留（不猜）；发一个 {@code "projectId": null} 只会是噪音，对严格模型就是 400。
   *
   * @param projectId 项目 ID（可空：客户级评估没有项目）
   * @param facts 事实快照（Java 侧聚合产出，字段名与扫描服务侧同契约）
   * @param items 逐条请求：{@code {itemNo, autoRuleCode, manualVerdict?}}
   * @return {@code {filled, skipped[], responses[], autoRulesStatus}}
   * @throws IllegalArgumentException 载荷被拒（4xx）
   * @throws IllegalStateException 凭据未配置或扫描服务不可用
   */
  public Map<String, Object> autofill(Long projectId, Object facts, List<Map<String, Object>> items) {
    Map<String, Object> body = new LinkedHashMap<>();
    if (projectId != null) {
      body.put("projectId", projectId);
    }
    body.put("facts", facts);
    body.put("items", items);
    return postJson(AUTOFILL_PATH, body);
  }

  /**
   * 由人工判定（＋已有机器判定）算生效判定、冲突与得分（纯口径，不跑规则、不碰事实）。
   *
   * <p>填写接口用它对单条或一批应答**当场重算**：105 条里绝大多数条款没有绑定规则，
   * 走 {@link #autofill} 会被“未绑定规则”跳过，因此单独一个端点。
   *
   * @param items {@code [{itemNo, manualVerdict?, machineVerdict?}]}（枚举名或中文标签；空 = 未评估）
   * @return {@code {responses[], skipped[]}}
   * @throws IllegalArgumentException 载荷被拒（4xx）
   * @throws IllegalStateException 凭据未配置或扫描服务不可用
   */
  public Map<String, Object> resolve(List<Map<String, Object>> items) {
    return postJson(RESOLVE_PATH, Map.of("items", items));
  }

  /**
   * 合成评分摘要（模块得分/覆盖率/否决门/结论/材料缺口都在扫描服务算）。
   *
   * @param items 条款（含人工/机器判定）
   * @param facts 事实快照
   * @return {@code {engineVersion, payloadHash, overall, modules[], counts{}, coverage,
   *     gates[], vetoPassed, conclusion, missingMaterials[]}}
   */
  public Map<String, Object> summarize(List<Map<String, Object>> items, Object facts) {
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("facts", facts);
    body.put("items", items);
    return postJson(SUMMARIZE_PATH, body);
  }

  /**
   * 渲染报告 docx（口径与渲染都在扫描服务；Java 只负责存取与登记）。
   *
   * @param items 条款（含判定）
   * @param facts 事实快照
   * @param blocks 引擎无法推导的章节（标准清单/产品清单/风险与处置/证据清单等）
   * @param params 报告参数（编号/密级/日期/签署栏）
   * @return docx 字节
   * @throws IllegalArgumentException 渲染校验未通过（4xx 响应里会**列出缺哪些章节根键**）
   * @throws IllegalStateException 凭据未配置或扫描服务不可用
   */
  public byte[] render(List<Map<String, Object>> items, Object facts,
                       Map<String, Object> blocks, Map<String, Object> params) {
    String token = internalToken();
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("facts", facts);
    body.put("items", items);
    if (blocks != null && !blocks.isEmpty()) {
      body.put("blocks", blocks);
    }
    if (params != null && !params.isEmpty()) {
      body.put("params", params);
    }
    try {
      return restClient.post()
          .uri(businessUrl() + RENDER_PATH)
          .header(AuthInterceptor.INTERNAL_TOKEN_HEADER, token)
          .contentType(MediaType.APPLICATION_JSON)
          .body(body)
          .retrieve()
          .body(byte[].class);
    } catch (HttpClientErrorException ex) {
      throw new IllegalArgumentException(
          "报告渲染被拒绝（" + ex.getStatusCode() + "）：" + errorDetail(ex), ex);
    } catch (RestClientException ex) {
      throw new IllegalStateException("报告渲染服务不可用：" + ex.getMessage(), ex);
    }
  }

  /**
   * 渲染综合报告 docx（技术检测 × 检测表；口径与渲染都在扫描服务侧，见 plan.md CON-1）。
   *
   * @param findings 技术检测发现行（原始行透传，评分由扫描服务按 core/scoring 重构）
   * @param items 条款（含判定）
   * @param facts 事实快照
   * @param blocks 引擎无法推导的章节（与检测表报告同一套装配）
   * @param params 报告参数（编号/密级/日期/签署栏）
   * @return docx 字节
   * @throws IllegalArgumentException 渲染校验未通过（4xx 响应里会列出缺哪些根键）
   * @throws IllegalStateException 凭据未配置或扫描服务不可用
   */
  public byte[] renderComposite(List<Map<String, Object>> findings,
                                List<Map<String, Object>> items, Object facts,
                                Map<String, Object> blocks, Map<String, Object> params) {
    String token = internalToken();
    Map<String, Object> body = new LinkedHashMap<>();
    if (findings != null) {
      body.put("findings", findings);
    }
    body.put("facts", facts);
    body.put("items", items);
    if (blocks != null && !blocks.isEmpty()) {
      body.put("blocks", blocks);
    }
    if (params != null && !params.isEmpty()) {
      body.put("params", params);
    }
    try {
      return restClient.post()
          .uri(businessUrl() + RENDER_COMPOSITE_PATH)
          .header(AuthInterceptor.INTERNAL_TOKEN_HEADER, token)
          .contentType(MediaType.APPLICATION_JSON)
          .body(body)
          .retrieve()
          .body(byte[].class);
    } catch (HttpClientErrorException ex) {
      throw new IllegalArgumentException(
          "综合报告渲染被拒绝（" + ex.getStatusCode() + "）：" + errorDetail(ex), ex);
    } catch (RestClientException ex) {
      throw new IllegalStateException("综合报告渲染服务不可用：" + ex.getMessage(), ex);
    }
  }

  /**
   * 渲染客户整体报告 docx（N 软件技术评估 + 1 管理评估；口径与渲染都在扫描服务侧）。
   *
   * @param customer 客户元数据（name/code/contact/industry/description）
   * @param softwares 每软件发现行（评分在扫描服务侧按 core/scoring 重构）
   * @param items 客户级管理评估条款（可空：未开展时降级）
   * @param facts 客户聚合事实快照（可空）
   * @param blocks 管理评估章节装配（与检测表报告同源）
   * @param params 报告参数（编号/密级/日期/签署栏）
   * @return docx 字节
   */
  public byte[] renderCustomer(Map<String, Object> customer,
                               List<Map<String, Object>> softwares,
                               List<Map<String, Object>> items, Object facts,
                               Map<String, Object> blocks, Map<String, Object> params) {
    String token = internalToken();
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("customer", customer);
    body.put("softwares", softwares);
    body.put("items", items);
    body.put("facts", facts);
    if (blocks != null && !blocks.isEmpty()) {
      body.put("blocks", blocks);
    }
    if (params != null && !params.isEmpty()) {
      body.put("params", params);
    }
    try {
      return restClient.post()
          .uri(businessUrl() + RENDER_CUSTOMER_PATH)
          .header(AuthInterceptor.INTERNAL_TOKEN_HEADER, token)
          .contentType(MediaType.APPLICATION_JSON)
          .body(body)
          .retrieve()
          .body(byte[].class);
    } catch (HttpClientErrorException ex) {
      throw new IllegalArgumentException(
          "客户整体报告渲染被拒绝（" + ex.getStatusCode() + "）：" + errorDetail(ex), ex);
    } catch (RestClientException ex) {
      throw new IllegalStateException("客户整体报告渲染服务不可用：" + ex.getMessage(), ex);
    }
  }

  /**
   * 按完整 {@code Report} 模型渲染标准报告（html/json/pdf）。
   *
   * <p>渲染口径在扫描服务（{@code core/report/*Renderer}）；Java 只负责透传
   * {@code report.json} 内容与请求格式，并处理返回的 base64 文件/失败项。
   *
   * @param report 完整 Report 模型 dict（即扫描产出的 {@code report.json}）
   * @param formats 请求格式（html/json/pdf），原样透传
   * @return {@code {files: [{format, filename, contentBase64}], failures: [{format, reason}]}}
   * @throws IllegalArgumentException 扫描服务 4xx（如 formats 为空/含未知格式、report 非法）
   * @throws IllegalStateException 凭据未配置或扫描服务不可用
   */
  public Map<String, Object> renderStandardReport(Map<String, Object> report,
                                                 List<String> formats) {
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("report", report);
    body.put("formats", formats);
    return postJson(RENDER_STANDARD_REPORT_PATH, body);
  }

  /** POST 一个 JSON 并取回 Map（4xx→IllegalArgumentException；网络/5xx 重试一次）。 */
  private Map<String, Object> postJson(String path, Object body) {
    String token = internalToken();
    String url = businessUrl() + path;
    RestClientException lastError = null;
    for (int attempt = 1; attempt <= 2; attempt++) {
      try {
        Map<String, Object> response = restClient.post()
            .uri(url)
            .header(AuthInterceptor.INTERNAL_TOKEN_HEADER, token)
            .contentType(MediaType.APPLICATION_JSON)
            .body(body)
            .retrieve()
            .body(new ParameterizedTypeReference<Map<String, Object>>() {});
        if (response == null) {
          throw new IllegalStateException("扫描服务未返回内容：" + path);
        }
        return response;
      } catch (HttpClientErrorException ex) {
        throw new IllegalArgumentException(
            "扫描服务拒绝请求（" + ex.getStatusCode() + "）：" + errorDetail(ex), ex);
      } catch (RestClientException ex) {
        lastError = ex;
        log.warn("调用扫描服务失败（第 {}/2 次）{}：{}", attempt, path, ex.getMessage());
      }
    }
    throw new IllegalStateException("扫描服务不可用：" + path + " — "
        + (lastError == null ? "" : lastError.getMessage()), lastError);
  }

  /** 组装 multipart 请求体（文件名必须给，否则扫描服务侧拿不到后缀）。 */
  private MultiValueMap<String, Object> multipart(String filename, byte[] content) {
    MultiValueMap<String, Object> form = new LinkedMultiValueMap<>();
    String name = filename == null || filename.isBlank() ? "checklist.docx" : filename;
    form.add("file", new ByteArrayResource(content) {
      @Override
      public String getFilename() {
        return name;
      }
    });
    return form;
  }

  /** 从 FastAPI 的错误体里取可读原因（形如 {@code {"detail": "..."}}）。 */
  private String errorDetail(HttpClientErrorException ex) {
    try {
      String body = ex.getResponseBodyAsString(StandardCharsets.UTF_8);
      Map<String, Object> parsed = json.readMap(body);
      Object detail = parsed.get("detail");
      return detail == null ? body : String.valueOf(detail);
    } catch (Exception ignore) {
      return ex.getResponseBodyAsString(StandardCharsets.UTF_8);
    }
  }

  /** 扫描服务 {@code /api/**} 业务接口根地址（与拓扑调用同一根，不跨族拼前缀）。 */
  private String businessUrl() {
    String url = properties.getScanner().getBusinessUrl();
    if (url == null || url.isBlank()) {
      throw new IllegalStateException("未配置 opensca.scanner.business-url，无法调用检查表口径接口");
    }
    return url.endsWith("/") ? url.substring(0, url.length() - 1) : url;
  }

  /**
   * 内部接口共享凭据。
   *
   * @return 非空凭据
   * @throws IllegalStateException 未配置（宁可不解析，也不允许无凭据调用内部接口）
   */
  private String internalToken() {
    String token = properties.getScanner().getInternalToken();
    if (token == null || token.isBlank()) {
      throw new IllegalStateException(
          "未配置 opensca.scanner.internal-token（OPENSCA_INTERNAL_TOKEN），拒绝调用扫描服务内部接口");
    }
    return token;
  }

  /** 供调试与单测观察实际请求地址。 */
  Map<String, Object> describeTarget() {
    Map<String, Object> target = new LinkedHashMap<>();
    target.put("url", businessUrl() + PARSE_TEMPLATE_PATH);
    target.put("hasInternalToken",
        properties.getScanner().getInternalToken() != null
            && !properties.getScanner().getInternalToken().isBlank());
    return target;
  }
}