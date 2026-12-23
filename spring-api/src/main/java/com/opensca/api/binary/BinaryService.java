package com.opensca.api.binary;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.opensca.api.audit.AuditService;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.config.AppProperties;
import com.opensca.api.scanner.ScannerBusinessClient;
import com.opensca.api.security.TenantContext;
import com.opensca.api.security.TenantScope;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.util.unit.DataSize;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;

/**
 * 二进制制品上传（单一前门架构）。
 *
 * <p>浏览器只访问本服务；本服务在完成用户鉴权、文件基本校验、项目归属判定后，把文件以
 * 流式方式转发给扫描服务分析（携带内部共享凭据）。
 *
 * <p>安全控制：
 * <ul>
 *   <li>大小上限（默认 500MB，可由 {@code opensca.binary.max-size} 调整）；</li>
 *   <li>文件名去除路径成分，避免把路径语义透传给上游；</li>
 *   <li>{@code project_id} 若提供则必须属于当前租户，否则 404（不泄露跨租户项目是否存在）；</li>
 *   <li>上传行为写入审计日志（操作者、文件名、大小、binary_id）。</li>
 * </ul>
 *
 * <p>不额外加扩展名白名单：产品本身支持固件/厂商二进制等非标准扩展名，硬性白名单会阻断
 * 合法上传；类型判定由扫描服务按其魔数完成，不支持的类型会返回明确错误。
 */
@Service
public class BinaryService {

  private static final Logger log = LoggerFactory.getLogger(BinaryService.class);

  private final ScannerBusinessClient scanner;
  private final JdbcTemplate jdbcTemplate;
  private final TenantScope tenantScope;
  private final AuditService auditService;
  private final ObjectMapper objectMapper = new ObjectMapper();
  private final long maxSizeBytes;

  public BinaryService(
      ScannerBusinessClient scanner,
      JdbcTemplate jdbcTemplate,
      TenantScope tenantScope,
      AuditService auditService,
      AppProperties properties) {
    this.scanner = scanner;
    this.jdbcTemplate = jdbcTemplate;
    this.tenantScope = tenantScope;
    this.auditService = auditService;
    this.maxSizeBytes = properties.getBinary().getMaxSize().toBytes();
  }

  /**
   * 上传二进制制品并转发给扫描服务分析。
   *
   * @param file 上传文件
   * @param projectId 关联项目 id（可选；提供时必须属于当前租户）
   * @return 扫描服务返回的分析结果
   */
  public Map<String, Object> upload(MultipartFile file, String projectId) {
    if (file == null || file.isEmpty()) {
      throw new IllegalArgumentException("未提供文件");
    }
    if (file.getSize() > maxSizeBytes) {
      throw new ResponseStatusException(
          HttpStatus.PAYLOAD_TOO_LARGE,
          "文件过大，最大支持 " + DataSize.ofBytes(maxSizeBytes).toMegabytes() + "MB");
    }
    String filename = sanitizeFilename(file.getOriginalFilename());
    Long ownedProjectId = requireOwnedProject(projectId);

    var builder = new org.springframework.http.client.MultipartBodyBuilder();
    builder.part("file", file.getResource()).filename(filename);
    if (ownedProjectId != null) {
      builder.part("project_id", String.valueOf(ownedProjectId));
    }

    Map<String, Object> result = scanner.postMultipart("/binary/upload", builder.build());
    if (result == null) {
      result = new LinkedHashMap<>();
    }

    Map<String, Object> auditDetail = new LinkedHashMap<>();
    auditDetail.put("filename", filename);
    auditDetail.put("size", file.getSize());
    auditDetail.put("fileType", String.valueOf(result.get("type")));
    auditDetail.put("binaryId", String.valueOf(result.get("binary_id")));
    if (ownedProjectId != null) {
      auditDetail.put("projectId", String.valueOf(ownedProjectId));
    }
    persistBinary(ownedProjectId, resolveBinaryCustomerId(ownedProjectId), filename, file.getSize(), result);
    auditService.record(currentActor(), "UPLOAD_BINARY", "binary",
        String.valueOf(result.get("binary_id")), auditDetail);
    log.info("二进制上传转发完成: {} ({} bytes) -> {}", filename, file.getSize(), result.get("binary_id"));

    return result;
  }

  private void persistBinary(Long projectId, Long customerId, String filename, long size,
      Map<String, Object> result) {
    try {
      Long tenantId = tenantScope.requireTenantId();
      if (tenantId == null) {
        return;
      }
      String binaryId = String.valueOf(result.getOrDefault("binary_id", ""));
      if (binaryId.isBlank() || "null".equals(binaryId)) {
        return;
      }
      jdbcTemplate.update(
          """
          INSERT INTO binary_asset (tenant_id, customer_id, project_id, binary_id, filename, file_type, size_bytes, result_json, created_by)
          VALUES (?, ?, ?, ?, ?, ?, ?, CAST(? AS JSON), ?)
          ON DUPLICATE KEY UPDATE customer_id = VALUES(customer_id), project_id = VALUES(project_id),
            filename = VALUES(filename), file_type = VALUES(file_type),
            size_bytes = VALUES(size_bytes), result_json = VALUES(result_json), created_by = VALUES(created_by)
          """,
          tenantId, customerId, projectId, binaryId, filename, String.valueOf(result.getOrDefault("type", "")), size,
          objectMapper.writeValueAsString(result), currentActor());
    } catch (Exception ex) {
      // 分析结果已成功返回；历史持久化失败只记警告，不把一次成功上传变成 500。
      log.warn("二进制分析历史落库失败（不影响本次结果）: {}", ex.getMessage());
    }
  }

  /** 当前租户/当前会话客户的二进制分析历史（按上传时间倒序）。 */
  public List<Map<String, Object>> list(int limit) {
    Long tenantId = tenantScope.requireTenantId();
    Long sessionCustomerId = TenantContext.customerId();
    int safeLimit = limit <= 0 ? 50 : Math.min(limit, 200);
    List<Map<String, Object>> rows = new ArrayList<>();
    String sql = "SELECT id, project_id, binary_id, filename, file_type, size_bytes, result_json, created_by, created_at "
        + "FROM binary_asset WHERE tenant_id = ?"
        + (sessionCustomerId == null ? "" : " AND customer_id = ?")
        + " ORDER BY id DESC LIMIT ?";
    Object[] params = sessionCustomerId == null
        ? new Object[] {tenantId, safeLimit}
        : new Object[] {tenantId, sessionCustomerId, safeLimit};
    jdbcTemplate.query(sql, rs -> {
      rows.add(binaryRow(rs));
    }, params);
    return rows;
  }

  /** 按 binary_id 读取历史记录（租户 + 会话客户隔离）。 */
  public Map<String, Object> get(String binaryId) {
    Long tenantId = tenantScope.requireTenantId();
    Long sessionCustomerId = TenantContext.customerId();
    List<Map<String, Object>> rows = new ArrayList<>();
    String sql = "SELECT id, project_id, binary_id, filename, file_type, size_bytes, result_json, created_by, created_at "
        + "FROM binary_asset WHERE tenant_id = ? AND binary_id = ?"
        + (sessionCustomerId == null ? "" : " AND customer_id = ?")
        + " LIMIT 1";
    Object[] params = sessionCustomerId == null
        ? new Object[] {tenantId, binaryId}
        : new Object[] {tenantId, binaryId, sessionCustomerId};
    jdbcTemplate.query(sql, rs -> {
      rows.add(binaryRow(rs));
    }, params);
    if (rows.isEmpty()) {
      throw new NotFoundException("二进制制品不存在: " + binaryId);
    }
    return rows.get(0);
  }

  private Map<String, Object> binaryRow(ResultSet rs) throws SQLException {
    Map<String, Object> row = new LinkedHashMap<>();
    row.put("id", rs.getString("binary_id"));
    row.put("binaryId", rs.getString("binary_id"));
    row.put("filename", rs.getString("filename"));
    row.put("type", rs.getString("file_type"));
    row.put("size", rs.getLong("size_bytes"));
    long projectId = rs.getLong("project_id");
    row.put("projectId", rs.wasNull() ? null : projectId);
    row.put("uploadedAt", rs.getTimestamp("created_at"));
    row.put("createdBy", rs.getString("created_by"));
    try {
      @SuppressWarnings("unchecked")
      Map<String, Object> result = objectMapper.readValue(rs.getString("result_json"), Map.class);
      row.put("components", result.getOrDefault("components_count", 0));
      row.put("vulns", result.getOrDefault("vuln_count", 0));
      row.put("analysis", result.get("analysis"));
      row.put("vulnerabilities", result.getOrDefault("vulnerabilities", List.of()));
    } catch (Exception ex) {
      row.put("components", 0);
      row.put("vulns", 0);
      row.put("analysis", null);
      row.put("vulnerabilities", List.of());
    }
    return row;
  }

  /** 删除租户/会话客户内的二进制历史记录（仅删记录，不追对象存储）。 */
  public void delete(String binaryId) {
    Long tenantId = tenantScope.requireTenantId();
    Long sessionCustomerId = TenantContext.customerId();
    int affected = sessionCustomerId == null
        ? jdbcTemplate.update(
            "DELETE FROM binary_asset WHERE tenant_id = ? AND binary_id = ?", tenantId, binaryId)
        : jdbcTemplate.update(
            "DELETE FROM binary_asset WHERE tenant_id = ? AND binary_id = ? AND customer_id = ?",
            tenantId, binaryId, sessionCustomerId);
    if (affected == 0) {
      throw new NotFoundException("二进制制品不存在: " + binaryId);
    }
  }

  /** 当前会话客户优先；ADMIN 全客户视角从所属项目推导。 */
  private Long resolveBinaryCustomerId(Long projectId) {
    Long sessionCustomerId = TenantContext.customerId();
    if (sessionCustomerId != null) {
      return sessionCustomerId;
    }
    if (projectId == null) {
      return null;
    }
    try {
      Long projectCustomerId = jdbcTemplate.queryForObject(
          "SELECT customer_id FROM project WHERE id = ?", Long.class, projectId);
      return projectCustomerId != null && projectCustomerId > 0 ? projectCustomerId : null;
    } catch (EmptyResultDataAccessException ex) {
      return null;
    }
  }

  /** 校验项目归属当前租户；未提供时返回 {@code null}。 */
  private Long requireOwnedProject(String projectId) {
    if (projectId == null || projectId.isBlank()) {
      return null;
    }
    long id;
    try {
      id = Long.parseLong(projectId.trim());
    } catch (NumberFormatException ex) {
      throw new IllegalArgumentException("project_id 不是合法的数字 id");
    }
    Long tenantId = tenantScope.requireTenantId();
    Long sessionCustomerId = TenantContext.customerId();
    try {
      if (sessionCustomerId == null) {
        return jdbcTemplate.queryForObject(
            "SELECT id FROM project WHERE id = ? AND tenant_id = ?", Long.class, id, tenantId);
      }
      return jdbcTemplate.queryForObject(
          "SELECT id FROM project WHERE id = ? AND tenant_id = ? AND customer_id = ?",
          Long.class, id, tenantId, sessionCustomerId);
    } catch (EmptyResultDataAccessException ex) {
      throw new NotFoundException("项目不存在: " + projectId);
    }
  }

  /**
   * 去掉路径成分与首尾空白，避免把路径语义透传给上游。
   *
   * <p>必须同时按 {@code /} 与 {@code \} 切分：{@code Path.of(x).getFileName()} 是**平台相关**的，
   * 在 Linux 上 {@code \} 只是普通字符，形如 {@code ..\..\tmp\evil.jar} 的名字会被原样放行；
   * 一旦下游把它拼进路径（Windows 部署、跨平台转发或落盘）就是目录穿越。
   */
  private String sanitizeFilename(String original) {
    if (original == null || original.isBlank()) {
      throw new IllegalArgumentException("未提供文件名");
    }
    String trimmed = original.trim();
    int cut = Math.max(trimmed.lastIndexOf('/'), trimmed.lastIndexOf('\\'));
    String name = (cut >= 0 ? trimmed.substring(cut + 1) : trimmed).trim();
    if (name.isEmpty() || ".".equals(name) || "..".equals(name)) {
      throw new IllegalArgumentException("文件名不合法");
    }
    return name;
  }

  private String currentActor() {
    var actor = com.opensca.api.security.TenantContext.get();
    return actor != null ? actor.username() : "anonymous";
  }
}