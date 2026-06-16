package com.opensca.api.asset;

import java.sql.ResultSet;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Service;

@Service
public class AssetService {
  private final JdbcTemplate jdbcTemplate;

  public AssetService(JdbcTemplate jdbcTemplate) {
    this.jdbcTemplate = jdbcTemplate;
  }

  public List<AssetDto> listAssets() {
    return jdbcTemplate.query("""
        SELECT a.id, a.project_id, a.name, a.version, a.ecosystem, a.purl, a.license,
               (SELECT COUNT(*) FROM finding f WHERE f.component_name = a.name) AS vulns,
               (SELECT COUNT(*) FROM finding f WHERE f.component_name = a.name AND f.severity IN ('critical','CRITICAL')) AS critical,
               a.created_at, a.updated_at
        FROM asset a
        ORDER BY a.name ASC
        """, assetMapper());
  }

  public AssetDto getAsset(long id) {
    return jdbcTemplate.queryForObject("""
        SELECT a.id, a.project_id, a.name, a.version, a.ecosystem, a.purl, a.license,
               (SELECT COUNT(*) FROM finding f WHERE f.component_name = a.name) AS vulns,
               (SELECT COUNT(*) FROM finding f WHERE f.component_name = a.name AND f.severity IN ('critical','CRITICAL')) AS critical,
               a.created_at, a.updated_at
        FROM asset a
        WHERE a.id = ?
        """, assetMapper(), id);
  }

  private RowMapper<AssetDto> assetMapper() {
    return (rs, rowNum) -> {
      int vulns = rs.getInt("vulns");
      int critical = rs.getInt("critical");
      int score = computeScore(vulns, critical);
      return new AssetDto(
          rs.getLong("id"),
          nullableLong(rs, "project_id"),
          rs.getString("name"),
          rs.getString("version"),
          rs.getString("ecosystem"),
          rs.getString("purl"),
          rs.getString("license"),
          vulns,
          critical,
          score,
          instant(rs, "created_at"),
          instant(rs, "updated_at"));
    };
  }

  private int computeScore(int vulns, int critical) {
    if (vulns == 0) return 0;
    return Math.min(100, (int) Math.round((critical * 35.0 + vulns * 10.0) / Math.max(1, vulns)));
  }

  private Long nullableLong(ResultSet rs, String column) throws java.sql.SQLException {
    long value = rs.getLong(column);
    return rs.wasNull() ? null : value;
  }

  private Instant instant(ResultSet rs, String column) throws java.sql.SQLException {
    Timestamp value = rs.getTimestamp(column);
    return value == null ? null : value.toInstant();
  }
}
