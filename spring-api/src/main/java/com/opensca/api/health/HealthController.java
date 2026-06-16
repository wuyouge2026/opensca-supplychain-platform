package com.opensca.api.health;

import io.minio.BucketExistsArgs;
import io.minio.MinioClient;
import java.util.LinkedHashMap;
import java.util.Map;
import javax.sql.DataSource;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api")
public class HealthController {

  private final JdbcTemplate jdbcTemplate;
  private final RedisConnectionFactory redisFactory;
  private final MinioClient minioClient;

  public HealthController(JdbcTemplate jdbcTemplate, RedisConnectionFactory redisFactory, MinioClient minioClient) {
    this.jdbcTemplate = jdbcTemplate;
    this.redisFactory = redisFactory;
    this.minioClient = minioClient;
  }

  @GetMapping("/health")
  public Map<String, Object> health() {
    Map<String, Object> result = new LinkedHashMap<>();
    result.put("status", "ok");
    result.put("service", "spring-api");
    result.put("version", "0.1.0");

    // Check MySQL connectivity
    Map<String, Object> mysql = new LinkedHashMap<>();
    try {
      jdbcTemplate.queryForObject("SELECT 1", Integer.class);
      mysql.put("status", "ok");
    } catch (Exception ex) {
      mysql.put("status", "error");
      mysql.put("message", ex.getMessage());
    }
    result.put("mysql", mysql);

    // Check Redis connectivity
    Map<String, Object> redis = new LinkedHashMap<>();
    try {
      redisFactory.getConnection().ping();
      redis.put("status", "ok");
    } catch (Exception ex) {
      redis.put("status", "error");
      redis.put("message", ex.getMessage());
    }
    result.put("redis", redis);

    // Check MinIO connectivity
    Map<String, Object> minio = new LinkedHashMap<>();
    try {
      minioClient.bucketExists(BucketExistsArgs.builder().bucket("opensca-artifacts").build());
      minio.put("status", "ok");
    } catch (Exception ex) {
      minio.put("status", "error");
      minio.put("message", ex.getMessage());
    }
    result.put("minio", minio);

    return result;
  }
}
