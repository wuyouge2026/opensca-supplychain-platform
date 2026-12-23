package com.opensca.api.sbom;

import com.opensca.api.common.NotFoundException;
import com.opensca.api.common.ForbiddenException;
import com.opensca.api.config.AppProperties;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.customer.CustomerScope;
import com.opensca.api.security.TenantContext;
import com.opensca.api.security.TenantScope;
import io.minio.BucketExistsArgs;
import io.minio.GetObjectArgs;
import io.minio.MakeBucketArgs;
import io.minio.MinioClient;
import io.minio.PutObjectArgs;
import io.minio.StatObjectArgs;
import io.minio.StatObjectResponse;
import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import org.springframework.core.io.InputStreamResource;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.jdbc.support.KeyHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class SbomService {
  private final JdbcTemplate jdbcTemplate;
  private final MinioClient minioClient;
  private final AppProperties properties;
  private final JsonSupport json;
  private final TenantScope tenantScope;
  private final CustomerScope customerScope;

  public SbomService(
      JdbcTemplate jdbcTemplate,
      MinioClient minioClient,
      AppProperties properties,
      JsonSupport json,
      TenantScope tenantScope,
      CustomerScope customerScope) {
    this.jdbcTemplate = jdbcTemplate;
    this.minioClient = minioClient;
    this.properties = properties;
    this.json = json;
    this.tenantScope = tenantScope;
    this.customerScope = customerScope;
  }

  public List<SbomDto> listSboms(Long projectId, Long scanTaskId) {
    return listSboms(projectId, scanTaskId, null);
  }

  public List<SbomDto> listSboms(Long projectId, Long scanTaskId, Long customerId) {
    customerId = customerScope.requireOwnedCustomer(customerId);
    var filter = customerScope.projectFilter(customerId, "s.project_id");
    var sql = new StringBuilder("""
        SELECT s.id, s.scan_task_id, s.project_id, p.name AS project_name,
               st.project_name AS scan_project_name, st.summary_json,
               s.format, s.object_key, s.created_at
        FROM sbom_record s
        LEFT JOIN project p ON p.id = s.project_id
        LEFT JOIN scan_task st ON st.id = s.scan_task_id
          AND st.tenant_id = (SELECT tenant_id FROM project WHERE id = s.project_id)
        WHERE %s
        """.formatted(filter.sql()));
    if (projectId != null) {
      sql.append(" AND s.project_id = ?");
    }
    if (scanTaskId != null) {
      sql.append(" AND s.scan_task_id = ?");
    }
    sql.append(" ORDER BY s.created_at DESC");

    List<Object> params = new java.util.ArrayList<>(filter.params());
    if (projectId != null) {
      params.add(projectId);
    }
    if (scanTaskId != null) {
      params.add(scanTaskId);
    }
    return jdbcTemplate.query(sql.toString(), mapper(), params.toArray());
  }

  public SbomDto getSbom(long id) {
    Long tenantId = tenantScope.requireTenantId();
    Long sessionCustomerId = TenantContext.customerId();
    String ownership = sessionCustomerId == null
        ? "s.project_id IN (SELECT id FROM project WHERE tenant_id = ?)"
        : "s.project_id IN (SELECT id FROM project WHERE tenant_id = ? AND customer_id = ?)";
    String sql = """
        SELECT s.id, s.scan_task_id, s.project_id, p.name AS project_name,
               st.project_name AS scan_project_name, st.summary_json,
               s.format, s.object_key, s.created_at
        FROM sbom_record s
        LEFT JOIN project p ON p.id = s.project_id
        LEFT JOIN scan_task st ON st.id = s.scan_task_id
          AND st.tenant_id = (SELECT tenant_id FROM project WHERE id = s.project_id)
        WHERE s.id = ? AND %s
        """.formatted(ownership);
    List<Object> params = new ArrayList<>(List.of(id, tenantId));
    if (sessionCustomerId != null) {
      params.add(sessionCustomerId);
    }
    try {
      return jdbcTemplate.queryForObject(sql, mapper(), params.toArray());
    } catch (EmptyResultDataAccessException ex) {
      throw new NotFoundException("SBOM 记录不存在: " + id);
    }
  }

  @Transactional
  public SbomDto uploadSbom(Map<String, Object> request) {
    Map<String, Object> document = sbomDocument(request);
    long projectId = longValue(request.get("projectId"), request.get("project_id"), 0);
    // SBOM 是项目资产：没有项目时写入的记录 project_id 为空，后续按项目做租户过滤会读不回来
    // （表现为 404「SBOM 记录不存在」），因此这里直接拒绍，而不是先写库再报错。
    if (projectId <= 0) {
      throw new IllegalArgumentException("必须指定关联项目（SBOM 属于项目资产）");
    }
    // 归属校验：不允许把 SBOM 记录挂到其他租户/客户的项目下
    Long sessionCustomerId = TenantContext.customerId();
    if (projectId > 0) {
      Integer owned = sessionCustomerId == null
          ? jdbcTemplate.queryForObject(
              "SELECT COUNT(*) FROM project WHERE id = ? AND tenant_id = ?",
              Integer.class, projectId, tenantScope.requireTenantId())
          : jdbcTemplate.queryForObject(
              "SELECT COUNT(*) FROM project WHERE id = ? AND tenant_id = ? AND customer_id = ?",
              Integer.class, projectId, tenantScope.requireTenantId(), sessionCustomerId);
      if (owned == null || owned == 0) {
        throw new ForbiddenException("项目不属于当前租户/客户，拒绝上传 SBOM: " + projectId);
      }
    }
    long scanTaskId = longValue(request.get("scanTaskId"), request.get("scan_task_id"), 0);
    // 归属校验：scanTaskId 必须属于当前租户且属于同一个项目（否则可通过 LEFT JOIN
    // 读到其他租户扫描任务的 summary 统计，或将 SBOM 挂到其他租户外键下）。
    if (scanTaskId > 0) {
      Integer ownedTask = sessionCustomerId == null
          ? jdbcTemplate.queryForObject(
              "SELECT COUNT(*) FROM scan_task WHERE id = ? AND tenant_id = ? AND project_id = ?",
              Integer.class, scanTaskId, tenantScope.requireTenantId(), projectId)
          : jdbcTemplate.queryForObject(
              "SELECT COUNT(*) FROM scan_task WHERE id = ? AND tenant_id = ? AND project_id = ? AND customer_id = ?",
              Integer.class, scanTaskId, tenantScope.requireTenantId(), projectId, sessionCustomerId);
      if (ownedTask == null || ownedTask == 0) {
        throw new ForbiddenException("扫描任务不属于当前租户/项目/客户，拒绝登记 SBOM: " + scanTaskId);
      }
    }
    String format = stringOr(request.get("format"), document.get("bomFormat"), "cyclonedx").toLowerCase(Locale.ROOT);
    // objectKey 只由服务端生成：此前信任客户端传入键，可把任意租户的 MinIO 对象登记后经
    // /download、/components 读出（跨租户对象读取）。
    if (!stringOr(request.get("objectKey"), request.get("object_key"), "").isBlank()) {
      throw new IllegalArgumentException("objectKey 由服务端生成，不接受客户端传入");
    }
    String objectKey = "sbom/uploads/" + UUID.randomUUID().toString().replace("-", "") + ".json";
    putJsonObject(objectKey, document);

    KeyHolder keyHolder = new GeneratedKeyHolder();
    String finalObjectKey = objectKey;
    jdbcTemplate.update(con -> {
      var ps = con.prepareStatement(
          """
          INSERT INTO sbom_record (scan_task_id, project_id, format, object_key)
          VALUES (?, ?, ?, ?)
          """,
          new String[] {"id"});
      if (scanTaskId > 0) ps.setLong(1, scanTaskId); else ps.setNull(1, java.sql.Types.BIGINT);
      if (projectId > 0) ps.setLong(2, projectId); else ps.setNull(2, java.sql.Types.BIGINT);
      ps.setString(3, format);
      ps.setString(4, finalObjectKey);
      return ps;
    }, keyHolder);
    return getSbom(keyHolder.getKey().longValue());
  }

  public List<Map<String, Object>> getComponents(long id) {
    return components(readSbomJson(id));
  }

  public Map<String, Object> getLicenses(long id) {
    List<Map<String, Object>> components = getComponents(id);
    Map<String, Integer> counts = new HashMap<>();
    for (Map<String, Object> component : components) {
      for (String license : componentLicenses(component)) {
        counts.merge(license, 1, Integer::sum);
      }
    }
    return Map.of(
        "total", counts.size(),
        "licenses", counts.entrySet().stream()
            .sorted(Map.Entry.<String, Integer>comparingByValue().reversed())
            .map(e -> Map.<String, Object>of("name", e.getKey(), "count", e.getValue()))
            .toList());
  }

  public List<Map<String, Object>> getVulnerabilities(long id) {
    Map<String, Object> doc = readSbomJson(id);
    return listOfMaps(doc.get("vulnerabilities"));
  }

  public Map<String, Object> getStatistics(long id) {
    Map<String, Object> doc = readSbomJson(id);
    List<Map<String, Object>> components = components(doc);
    List<Map<String, Object>> vulnerabilities = listOfMaps(doc.get("vulnerabilities"));
    Set<String> ecosystems = new HashSet<>();
    Set<String> licenses = new HashSet<>();
    for (Map<String, Object> component : components) {
      String type = stringOr(component.get("type"), component.get("ecosystem"), "");
      if (!type.isBlank()) ecosystems.add(type);
      licenses.addAll(componentLicenses(component));
    }
    return Map.of(
        "components", components.size(),
        "vulnerabilities", vulnerabilities.size(),
        "licenses", licenses.size(),
        "ecosystems", ecosystems.size());
  }

  public Map<String, Object> compareSboms(String base, String target) {
    Map<String, Object> baseDoc = readSbomJson(parseId(base, "base"));
    Map<String, Object> targetDoc = readSbomJson(parseId(target, "target"));
    Map<String, Map<String, Object>> baseComponents = componentIndex(baseDoc);
    Map<String, Map<String, Object>> targetComponents = componentIndex(targetDoc);

    List<Map<String, Object>> added = new ArrayList<>();
    List<Map<String, Object>> removed = new ArrayList<>();
    List<Map<String, Object>> changed = new ArrayList<>();
    List<Map<String, Object>> licenseChanged = new ArrayList<>();

    for (Map.Entry<String, Map<String, Object>> entry : targetComponents.entrySet()) {
      Map<String, Object> before = baseComponents.get(entry.getKey());
      if (before == null) {
        added.add(entry.getValue());
        continue;
      }
      Map<String, Object> after = entry.getValue();
      if (!Objects.equals(stringOr(before.get("version"), ""), stringOr(after.get("version"), ""))) {
        changed.add(Map.of("base", before, "target", after));
      }
      Set<String> beforeLicenses = new HashSet<>(componentLicenses(before));
      Set<String> afterLicenses = new HashSet<>(componentLicenses(after));
      if (!beforeLicenses.equals(afterLicenses)) {
        licenseChanged.add(Map.of("base", before, "target", after));
      }
    }
    for (Map.Entry<String, Map<String, Object>> entry : baseComponents.entrySet()) {
      if (!targetComponents.containsKey(entry.getKey())) {
        removed.add(entry.getValue());
      }
    }

    return Map.of(
        "base", base,
        "target", target,
        "added", added,
        "removed", removed,
        "changed", changed,
        "license_changed", licenseChanged,
        "summary", Map.of(
            "added", added.size(),
            "removed", removed.size(),
            "changed", changed.size(),
            "licenseChanged", licenseChanged.size()));
  }

  public SbomDownload openDownload(long id) {
    SbomDto sbom = getSbom(id);
    try {
      String bucket = properties.getMinio().getBucket();
      StatObjectResponse stat = minioClient.statObject(StatObjectArgs.builder()
          .bucket(bucket)
          .object(sbom.objectKey())
          .build());
      InputStream stream = minioClient.getObject(GetObjectArgs.builder()
          .bucket(bucket)
          .object(sbom.objectKey())
          .build());
      return new SbomDownload(
          sbom,
          new InputStreamResource(stream),
          stat.size(),
          "json".equals(sbom.format()) || "cyclonedx".equals(sbom.format())
              ? MediaType.APPLICATION_JSON
              : MediaType.APPLICATION_OCTET_STREAM);
    } catch (Exception ex) {
      throw new IllegalArgumentException("读取 SBOM 文件失败: " + ex.getMessage(), ex);
    }
  }

  private RowMapper<SbomDto> mapper() {
    return (rs, rowNum) -> {
      Map<String, Object> summary = json.readMap(rs.getString("summary_json"));
      int components = intValue(summary.get("total_components"), summary.get("components"), 0);
      String project = stringOr(rs.getString("project_name"), rs.getString("scan_project_name"), "项目-" + rs.getLong("id"));
      Instant createdAt = instant(rs, "created_at");
      return new SbomDto(
          rs.getLong("id"),
          nullableLong(rs, "scan_task_id"),
          nullableLong(rs, "project_id"),
          project,
          "v" + rs.getLong("id"),
          rs.getString("format"),
          rs.getString("object_key"),
          components,
          levelFromSummary(summary),
          createdAt,
          createdAt);
    };
  }

  private Long nullableLong(java.sql.ResultSet rs, String column) throws java.sql.SQLException {
    long value = rs.getLong(column);
    return rs.wasNull() ? null : value;
  }

  private Instant instant(java.sql.ResultSet rs, String column) throws java.sql.SQLException {
    Timestamp value = rs.getTimestamp(column);
    return value == null ? null : value.toInstant();
  }

  private Map<String, Object> readSbomJson(long id) {
    SbomDto sbom = getSbom(id);
    try (InputStream stream = minioClient.getObject(GetObjectArgs.builder()
        .bucket(properties.getMinio().getBucket())
        .object(sbom.objectKey())
        .build())) {
      Map<String, Object> doc = json.readStream(stream);
      return doc == null ? Map.of() : doc;
    } catch (Exception ex) {
      throw new IllegalArgumentException("读取 SBOM JSON 失败: " + ex.getMessage(), ex);
    }
  }

  private void putJsonObject(String objectKey, Map<String, Object> document) {
    try {
      ensureBucket();
      byte[] bytes = json.write(document).getBytes(java.nio.charset.StandardCharsets.UTF_8);
      minioClient.putObject(PutObjectArgs.builder()
          .bucket(properties.getMinio().getBucket())
          .object(objectKey)
          .stream(new ByteArrayInputStream(bytes), bytes.length, -1)
          .contentType(MediaType.APPLICATION_JSON_VALUE)
          .build());
    } catch (Exception ex) {
      throw new IllegalArgumentException("上传 SBOM JSON 失败: " + ex.getMessage(), ex);
    }
  }

  private void ensureBucket() throws Exception {
    String bucket = properties.getMinio().getBucket();
    boolean exists = minioClient.bucketExists(BucketExistsArgs.builder().bucket(bucket).build());
    if (!exists) {
      minioClient.makeBucket(MakeBucketArgs.builder().bucket(bucket).build());
    }
  }

  @SuppressWarnings("unchecked")
  private Map<String, Object> sbomDocument(Map<String, Object> request) {
    Object sbom = request.get("sbom");
    if (sbom instanceof Map<?, ?> map) {
      return (Map<String, Object>) map;
    }
    Object document = request.get("document");
    if (document instanceof Map<?, ?> map) {
      return (Map<String, Object>) map;
    }
    if (request.containsKey("components") || request.containsKey("bomFormat")) {
      return request;
    }
    return Map.of("bomFormat", "CycloneDX", "specVersion", "1.5", "components", List.of());
  }

  private Map<String, Map<String, Object>> componentIndex(Map<String, Object> doc) {
    Map<String, Map<String, Object>> index = new HashMap<>();
    for (Map<String, Object> component : components(doc)) {
      String key = componentKey(component);
      if (!key.isBlank()) {
        index.put(key, component);
      }
    }
    return index;
  }

  private String componentKey(Map<String, Object> component) {
    String purl = stringOr(component.get("purl"), "");
    if (!purl.isBlank()) return purl;
    return stringOr(component.get("name"), "") + "@" + stringOr(component.get("version"), "");
  }

  private List<Map<String, Object>> components(Map<String, Object> doc) {
    List<Map<String, Object>> components = listOfMaps(doc.get("components"));
    if (!components.isEmpty()) return components;
    return listOfMaps(doc.get("packages"));
  }

  @SuppressWarnings("unchecked")
  private List<Map<String, Object>> listOfMaps(Object value) {
    if (!(value instanceof List<?> list)) {
      return List.of();
    }
    List<Map<String, Object>> result = new ArrayList<>();
    for (Object item : list) {
      if (item instanceof Map<?, ?> map) {
        result.add((Map<String, Object>) map);
      }
    }
    return result;
  }

  @SuppressWarnings("unchecked")
  private List<String> componentLicenses(Map<String, Object> component) {
    Object licenses = component.get("licenses");
    if (licenses instanceof List<?> list) {
      List<String> result = new ArrayList<>();
      for (Object item : list) {
        if (item instanceof Map<?, ?> map) {
          Object license = map.get("license");
          if (license instanceof Map<?, ?> licenseMap) {
            String id = stringOr(licenseMap.get("id"), licenseMap.get("name"), "");
            if (!id.isBlank()) result.add(id);
          }
          String expression = stringOr(map.get("expression"), "");
          if (!expression.isBlank()) result.add(expression);
        } else if (item != null && !String.valueOf(item).isBlank()) {
          result.add(String.valueOf(item));
        }
      }
      return result;
    }
    String license = stringOr(component.get("license"), component.get("license_name"), "");
    return license.isBlank() ? List.of("UNKNOWN") : List.of(license);
  }

  private int parseId(String raw, String name) {
    try {
      return Integer.parseInt(raw);
    } catch (NumberFormatException ex) {
      throw new IllegalArgumentException(name + " 必须是 SBOM 记录 ID");
    }
  }

  private String levelFromSummary(Map<String, Object> summary) {
    int critical = intValue(summary.get("critical"), summary.get("critical_count"), 0);
    int high = intValue(summary.get("high"), summary.get("high_count"), 0);
    if (critical > 0) return "critical";
    if (high > 0) return "high";
    int total = intValue(summary.get("total_findings"), summary.get("vulnerabilities"), 0);
    return total > 0 ? "medium" : "low";
  }

  private int intValue(Object first, Object second, int fallback) {
    Object value = first != null ? first : second;
    if (value instanceof Number number) {
      return number.intValue();
    }
    if (value != null) {
      try {
        return Integer.parseInt(String.valueOf(value));
      } catch (NumberFormatException ignored) {
      }
    }
    return fallback;
  }

  private long longValue(Object first, Object second, long fallback) {
    Object value = first != null ? first : second;
    if (value instanceof Number number) {
      return number.longValue();
    }
    if (value != null) {
      try {
        return Long.parseLong(String.valueOf(value));
      } catch (NumberFormatException ignored) {
      }
    }
    return fallback;
  }

  private String stringOr(Object value, String fallback) {
    if (value != null && !String.valueOf(value).isBlank()) return String.valueOf(value);
    return fallback;
  }

  private String stringOr(Object first, Object second, String fallback) {
    if (first != null && !String.valueOf(first).isBlank()) return String.valueOf(first);
    if (second != null && !String.valueOf(second).isBlank()) return String.valueOf(second);
    return fallback;
  }

  public record SbomDownload(
      SbomDto sbom,
      InputStreamResource resource,
      long contentLength,
      MediaType mediaType) {}
}