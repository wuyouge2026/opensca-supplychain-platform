package com.opensca.api.binary;

import com.opensca.api.audit.AuditService;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.config.AppProperties;
import com.opensca.api.scanner.ScannerBusinessClient;
import com.opensca.api.security.TenantScope;
import java.util.LinkedHashMap;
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
    auditService.record(currentActor(), "UPLOAD_BINARY", "binary",
        String.valueOf(result.get("binary_id")), auditDetail);
    log.info("二进制上传转发完成: {} ({} bytes) -> {}", filename, file.getSize(), result.get("binary_id"));

    return result;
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
    try {
      return jdbcTemplate.queryForObject(
          "SELECT id FROM project WHERE id = ? AND tenant_id = ?", Long.class, id, tenantId);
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