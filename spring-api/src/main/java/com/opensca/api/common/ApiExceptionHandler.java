package com.opensca.api.common;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.validation.FieldError;
import org.springframework.web.HttpMediaTypeNotSupportedException;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import org.springframework.web.bind.MissingServletRequestParameterException;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;
import org.springframework.web.servlet.resource.NoResourceFoundException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.multipart.MaxUploadSizeExceededException;
import org.springframework.web.server.ResponseStatusException;

@RestControllerAdvice
public class ApiExceptionHandler {
  private static final Logger log = LoggerFactory.getLogger(ApiExceptionHandler.class);

  @ExceptionHandler(NotFoundException.class)
  public ResponseEntity<Map<String, Object>> notFound(NotFoundException ex) {
    return error(HttpStatus.NOT_FOUND, ex.getMessage());
  }

  /**
   * 认证凭据无效：401。
   *
   * <p>登录失败与「令牌无效/过期/缺失」均属未认证，统一返回 401：
   * 语义正确，且便于前端统一处理（401 → 重新登录）与安全监控统计。
   */
  @ExceptionHandler(InvalidCredentialsException.class)
  public ResponseEntity<Map<String, Object>> invalidCredentials(InvalidCredentialsException ex) {
    return error(HttpStatus.UNAUTHORIZED, ex.getMessage());
  }

  @ExceptionHandler(IllegalArgumentException.class)
  public ResponseEntity<Map<String, Object>> badRequest(IllegalArgumentException ex) {
    return error(HttpStatus.BAD_REQUEST, ex.getMessage());
  }

  @ExceptionHandler(ForbiddenException.class)
  public ResponseEntity<Map<String, Object>> forbidden(ForbiddenException ex) {
    return error(HttpStatus.FORBIDDEN, ex.getMessage());
  }

  /** 资源状态与操作冲突（如取消已终态的任务）→ 409，客户端可理解可操作。 */
  @ExceptionHandler(StateConflictException.class)
  public ResponseEntity<Map<String, Object>> stateConflict(StateConflictException ex) {
    return error(HttpStatus.CONFLICT, ex.getMessage());
  }

  /**
   * 阶段准出门禁未通过 → 409，body 额外带完整失败规则列表。
   *
   * <p>为什么单独建异常而不是把 failures 塞进 StateConflictException：门禁 409 的价值在
   * 「一次看到全部未满足的准出条件」（前端整列渲染），普通 409 只有一条 message；
   * 响应形如 {@code {message, gate:{passed:false, failures:[{rule, message}]}}}。
   */
  @ExceptionHandler(GateRejectedException.class)
  public ResponseEntity<Map<String, Object>> gateRejected(GateRejectedException ex) {
    Map<String, Object> body = new java.util.LinkedHashMap<>();
    body.put("timestamp", Instant.now().toString());
    body.put("status", HttpStatus.CONFLICT.value());
    body.put("error", HttpStatus.CONFLICT.getReasonPhrase());
    body.put("message", ex.getMessage() == null ? "" : ex.getMessage());
    body.put("gate", Map.of(
        "passed", false,
        "failures", ex.failures() == null ? List.of() : ex.failures()));
    return ResponseEntity.status(HttpStatus.CONFLICT).body(body);
  }

  /** 频次超限（登录防爆破）→ 429，与 401 分开便于客户端提示"稍后再试"。 */
  @ExceptionHandler(TooManyRequestsException.class)
  public ResponseEntity<Map<String, Object>> tooManyRequests(TooManyRequestsException ex) {
    return error(HttpStatus.TOO_MANY_REQUESTS, ex.getMessage());
  }

  /** 会话客户与资源归属不一致 → 403，提示切换客户视角。 */
  @ExceptionHandler(CustomerMismatchException.class)
  public ResponseEntity<Map<String, Object>> customerMismatch(CustomerMismatchException ex) {
    return error(HttpStatus.FORBIDDEN, ex.getMessage());
  }

  @ExceptionHandler(MethodArgumentNotValidException.class)
  public ResponseEntity<Map<String, Object>> validation(MethodArgumentNotValidException ex) {
    String message = ex.getBindingResult().getFieldErrors().stream()
        .findFirst()
        .map(FieldError::getDefaultMessage)
        .orElse("请求参数不合法");
    return error(HttpStatus.BAD_REQUEST, message);
  }

  @ExceptionHandler(NoResourceFoundException.class)
  public ResponseEntity<Map<String, Object>> noResource(NoResourceFoundException ex) {
    return error(HttpStatus.NOT_FOUND, "接口不存在");
  }

  /**
   * 请求方法不被支持（如对仅接受 POST 的内部接口发起 GET）。
   *
   * <p>此类条件属客户端错误，必须返回 4xx：映射成 500 会失真状态语义，
   * 并在日志里伪造成“服务端内部错误”，掩盖真实的 4xx 信号。
   */
  @ExceptionHandler(HttpRequestMethodNotSupportedException.class)
  public ResponseEntity<Map<String, Object>> methodNotAllowed(HttpRequestMethodNotSupportedException ex) {
    return error(HttpStatus.METHOD_NOT_ALLOWED, "请求方法不被支持");
  }

  /** 请求体缺失或无法解析（含 JSON 格式错误）。 */
  @ExceptionHandler(HttpMessageNotReadableException.class)
  public ResponseEntity<Map<String, Object>> unreadableBody(HttpMessageNotReadableException ex) {
    return error(HttpStatus.BAD_REQUEST, "请求体缺失或格式不正确");
  }

  /** 请求 Content-Type 不受支持。 */
  @ExceptionHandler(HttpMediaTypeNotSupportedException.class)
  public ResponseEntity<Map<String, Object>> unsupportedMediaType(
      HttpMediaTypeNotSupportedException ex) {
    return error(HttpStatus.UNSUPPORTED_MEDIA_TYPE, "请求 Content-Type 不受支持");
  }

  /** 缺少必填请求参数。 */
  @ExceptionHandler(MissingServletRequestParameterException.class)
  public ResponseEntity<Map<String, Object>> missingParameter(
      MissingServletRequestParameterException ex) {
    return error(HttpStatus.BAD_REQUEST, "缺少必填参数：" + ex.getParameterName());
  }

  /** 参数类型不匹配（如路径变量应为数字却传了文本）。 */
  @ExceptionHandler(MethodArgumentTypeMismatchException.class)
  public ResponseEntity<Map<String, Object>> typeMismatch(MethodArgumentTypeMismatchException ex) {
    return error(HttpStatus.BAD_REQUEST, "参数类型不正确：" + ex.getName());
  }

  /**
   * 显式声明的 HTTP 状态异常（如 413 文件过大）：按其声明的状态返回，
   * 不得被下面的通用处理器降级成 500。
   */
  @ExceptionHandler(ResponseStatusException.class)
  public ResponseEntity<Map<String, Object>> responseStatus(ResponseStatusException ex) {
    HttpStatus status = HttpStatus.resolve(ex.getStatusCode().value());
    return error(status != null ? status : HttpStatus.BAD_REQUEST,
        ex.getReason() != null ? ex.getReason() : "请求被拒绝");
  }

  /** 上传文件超过 Spring 配置的 multipart 上限。 */
  @ExceptionHandler(MaxUploadSizeExceededException.class)
  public ResponseEntity<Map<String, Object>> uploadTooLarge(MaxUploadSizeExceededException ex) {
    return error(HttpStatus.PAYLOAD_TOO_LARGE, "上传文件超过大小上限");
  }

  /**
   * 唯一约束撞车（如供应商编号/用户名重复）。
   *
   * <p>映射成 409 + 可读文案：以前这类异常会落到通用处理器变成 500「服务端内部错误」，
   * 用户只看到“系统错了”，不知道是自己填的编号已存在。
   */
  @ExceptionHandler(DuplicateKeyException.class)
  public ResponseEntity<Map<String, Object>> duplicateKey(DuplicateKeyException ex) {
    log.warn("唯一约束冲突: {}", ex.getMessage());
    return error(HttpStatus.CONFLICT, "数据已存在（编号或名称重复），请换一个再试");
  }

  @ExceptionHandler(Exception.class)
  public ResponseEntity<Map<String, Object>> internal(Exception ex) {
    log.error("未预期的服务端错误", ex);
    return error(HttpStatus.INTERNAL_SERVER_ERROR, "服务端内部错误");
  }

  private ResponseEntity<Map<String, Object>> error(HttpStatus status, String message) {
    return ResponseEntity.status(status).body(Map.of(
        "timestamp", Instant.now().toString(),
        "status", status.value(),
        "error", status.getReasonPhrase(),
        "message", message == null ? "" : message));
  }
}