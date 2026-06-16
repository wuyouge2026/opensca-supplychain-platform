package com.opensca.api.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "opensca")
public class AppProperties {
  private final Auth auth = new Auth();
  private final Scanner scanner = new Scanner();
  private final Minio minio = new Minio();

  public Auth getAuth() {
    return auth;
  }

  public Scanner getScanner() {
    return scanner;
  }

  public Minio getMinio() {
    return minio;
  }

  public static class Auth {
    private final DefaultAdmin defaultAdmin = new DefaultAdmin();
    private int tokenHours = 24;
    private String jwtSecret = "change_this_to_a_long_secret_key_for_jwt!";

    public DefaultAdmin getDefaultAdmin() {
      return defaultAdmin;
    }

    public int getTokenHours() {
      return tokenHours;
    }

    public void setTokenHours(int tokenHours) {
      this.tokenHours = tokenHours;
    }

    public String getJwtSecret() {
      return jwtSecret;
    }

    public void setJwtSecret(String jwtSecret) {
      this.jwtSecret = jwtSecret;
    }
  }

  public static class DefaultAdmin {
    private String username = "admin";
    private String password = "admin123";
    private String displayName = "Administrator";

    public String getUsername() {
      return username;
    }

    public void setUsername(String username) {
      this.username = username;
    }

    public String getPassword() {
      return password;
    }

    public void setPassword(String password) {
      this.password = password;
    }

    public String getDisplayName() {
      return displayName;
    }

    public void setDisplayName(String displayName) {
      this.displayName = displayName;
    }
  }

  public static class Scanner {
    private String baseUrl = "http://localhost:8000/api/internal/scanner";
    private int maxRetries = 3;
    private int taskTimeoutMs = 180_000;
    private String trivyPath = "";
    private String semgrepPath = "";
    private String osvscannerPath = "";

    public String getBaseUrl() {
      return baseUrl;
    }

    public void setBaseUrl(String baseUrl) {
      this.baseUrl = baseUrl;
    }

    public int getMaxRetries() {
      return maxRetries;
    }

    public void setMaxRetries(int maxRetries) {
      this.maxRetries = maxRetries;
    }

    public int getTaskTimeoutMs() {
      return taskTimeoutMs;
    }

    public void setTaskTimeoutMs(int taskTimeoutMs) {
      this.taskTimeoutMs = taskTimeoutMs;
    }

    public String getTrivyPath() {
      return trivyPath;
    }

    public void setTrivyPath(String trivyPath) {
      this.trivyPath = trivyPath;
    }

    public String getSemgrepPath() {
      return semgrepPath;
    }

    public void setSemgrepPath(String semgrepPath) {
      this.semgrepPath = semgrepPath;
    }

    public String getOsvscannerPath() {
      return osvscannerPath;
    }

    public void setOsvscannerPath(String osvscannerPath) {
      this.osvscannerPath = osvscannerPath;
    }
  }

  public static class Minio {
    private String endpoint = "http://localhost:9000";
    private String accessKey = "opensca";
    private String secretKey = "opensca_minio_2026";
    private String bucket = "opensca-artifacts";

    public String getEndpoint() {
      return endpoint;
    }

    public void setEndpoint(String endpoint) {
      this.endpoint = endpoint;
    }

    public String getAccessKey() {
      return accessKey;
    }

    public void setAccessKey(String accessKey) {
      this.accessKey = accessKey;
    }

    public String getSecretKey() {
      return secretKey;
    }

    public void setSecretKey(String secretKey) {
      this.secretKey = secretKey;
    }

    public String getBucket() {
      return bucket;
    }

    public void setBucket(String bucket) {
      this.bucket = bucket;
    }
  }
}
