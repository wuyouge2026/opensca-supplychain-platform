package com.opensca.api.supplier;

import com.opensca.api.config.JsonSupport;
import java.sql.ResultSet;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Service;

@Service
public class SupplierService {
  private final JdbcTemplate jdbcTemplate;
  private final JsonSupport json;

  public SupplierService(JdbcTemplate jdbcTemplate, JsonSupport json) {
    this.jdbcTemplate = jdbcTemplate;
    this.json = json;
  }

  public List<SupplierDto> listSuppliers() {
    return jdbcTemplate.query("""
        SELECT s.id, s.name, s.code, s.contact, s.status,
               s.created_at, s.updated_at
        FROM supplier s
        ORDER BY s.name ASC
        """, supplierMapper());
  }

  public SupplierDto getSupplier(long id) {
    return jdbcTemplate.queryForObject("""
        SELECT s.id, s.name, s.code, s.contact, s.status,
               s.created_at, s.updated_at
        FROM supplier s
        WHERE s.id = ?
        """, supplierMapper(), id);
  }

  public boolean exists(long id) {
    Integer count = jdbcTemplate.queryForObject(
        "SELECT COUNT(*) FROM supplier WHERE id = ?", Integer.class, id);
    return count != null && count > 0;
  }

  private RowMapper<SupplierDto> supplierMapper() {
    return (rs, rowNum) -> new SupplierDto(
        rs.getLong("id"),
        rs.getString("name"),
        rs.getString("code"),
        rs.getString("contact"),
        rs.getString("status"),
        0, // packages — computed, omitted here
        0, // risks — computed, omitted here
        0, // score — computed, omitted here
        "low", // level — computed, omitted here
        instant(rs, "created_at"),
        instant(rs, "updated_at"));
  }

  private Instant instant(ResultSet rs, String column) throws java.sql.SQLException {
    Timestamp value = rs.getTimestamp(column);
    return value == null ? null : value.toInstant();
  }
}
