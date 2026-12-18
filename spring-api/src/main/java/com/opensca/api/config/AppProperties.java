package com.opensca.api.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.util.unit.DataSize;

@ConfigurationProperties(prefix = "opensca")
public class AppProperties {
  private final Auth auth = new Auth();
  private final Scanner scanner = new Scanner();
  private final Minio minio = new Minio();
  private final Binary binary = new Binary();
  private final Copilot copilot = new Copilot();
  private final Remediation remediation = new Remediation();
  private final Rulehub rulehub = new Rulehub();

  public Auth getAuth() {
    return auth;
  }

  public Scanner getScanner() {
    return scanner;
  }

  public Minio getMinio() {
    return minio;
  }

  public Binary getBinary() {
    return binary;
  }

  public Copilot getCopilot() {
    return copilot;
  }

  public Remediation getRemediation() {
    return remediation;
  }

  public Rulehub getRulehub() {
    return rulehub;
  }

  /** 规则库/特征库中心（RuleHub）连接配置：平台规则更新统一对接该服务。 */
  public static class Rulehub {
    /** 规则库中心服务地址；为空表示未部署 RuleHub（状态接口返回未启用提示）。 */
    private String baseUrl = "";
    /** reader Token（只读拉取凭据，由运维经密钥管理下发）。 */
    private String token = "";
    /** 转发查询超时（毫秒）。 */
    private int timeoutMs = 10_000;

    public String getBaseUrl() {
      return baseUrl;
    }

    public void setBaseUrl(String baseUrl) {
      this.baseUrl = baseUrl;
    }

    public String getToken() {
      return token;
    }

    public void setToken(String token) {
      this.token = token;
    }

    public int getTimeoutMs() {
      return timeoutMs;
    }

    public void setTimeoutMs(int timeoutMs) {
      this.timeoutMs = timeoutMs;
    }
  }

  /** AI Copilot 对话历史的留存与容量策略。 */
  public static class Copilot {
    /**
     * 留存天数；{@code 0} 表示**关闭历史**（不落库，等价于“关闭即清”）。
     *
     * <p>负值同样是关闭：负留存没有业务含义，按关闭处理比抛异常更安全（fail-closed）。
     */
    private int retentionDays = 30;

    /** 单个会话的消息条数上限；达到后拒绝继续追加，引导用户新建对话。 */
    private int maxMessagesPerConversation = 200;

    /** 到期会话清理任务的 cron 表达式（全局清理，跨租户）。 */
    private String purgeCron = "0 30 3 * * *";

    /** 是否启用对话历史（留存 0 或负值均视为关闭）。 */
    public boolean isHistoryEnabled() {
      return retentionDays > 0;
    }

    public int getRetentionDays() {
      return retentionDays;
    }

    public void setRetentionDays(int retentionDays) {
      this.retentionDays = retentionDays;
    }

    public int getMaxMessagesPerConversation() {
      return maxMessagesPerConversation;
    }

    public void setMaxMessagesPerConversation(int maxMessagesPerConversation) {
      this.maxMessagesPerConversation = maxMessagesPerConversation;
    }

    public String getPurgeCron() {
      return purgeCron;
    }

    public void setPurgeCron(String purgeCron) {
      this.purgeCron = purgeCron;
    }
  }

  /**
   * AI 修复建议草稿的开关与容量策略。
   *
   * <p>草稿域与业务域物理隔离：本功能的写操作只落 {@code remediation_draft} 与 {@code audit_log}，
   * **不得**写 {@code finding}/{@code finding_review}/{@code finding_retest}/{@code report}。
   */
  public static class Remediation {
    /** 是否开启该功能；关闭时生成与读写一律拒绝（前端据 /status 隐藏入口）。 */
    private boolean enabled = true;

    /** 单份草稿正文的字符上限；模型返回超长时**截断并告警**（而非拒绝，避免白烧一次额度）。 */
    private int maxContentChars = 20000;

    /** 审核/编辑意见的字符上限；超出直接拒绝。 */
    private int maxCommentChars = 1000;

    /** 每用户每分钟最多生成几次：生成要花大模型额度，比对话更贵，因此限流更紧。 */
    private int rateLimitPerMinute = 10;

    public boolean isEnabled() {
      return enabled;
    }

    public void setEnabled(boolean enabled) {
      this.enabled = enabled;
    }

    public int getMaxContentChars() {
      return maxContentChars;
    }

    public void setMaxContentChars(int maxContentChars) {
      this.maxContentChars = maxContentChars;
    }

    public int getMaxCommentChars() {
      return maxCommentChars;
    }

    public void setMaxCommentChars(int maxCommentChars) {
      this.maxCommentChars = maxCommentChars;
    }

    public int getRateLimitPerMinute() {
      return rateLimitPerMinute;
    }

    public void setRateLimitPerMinute(int rateLimitPerMinute) {
      this.rateLimitPerMinute = rateLimitPerMinute;
    }
  }

  /** 二进制制品上传相关配置。 */
  public static class Binary {
    /** 上传大小上限（与扫描服务侧限制保持一致）。 */
    private DataSize maxSize = DataSize.ofMegabytes(500);

    public DataSize getMaxSize() {
      return maxSize;
    }

    public void setMaxSize(DataSize maxSize) {
      this.maxSize = maxSize;
    }
  }

  public static class Auth {
    private final DefaultAdmin defaultAdmin = new DefaultAdmin();
    private int tokenHours = 24;
    /** JWT 签名密钥；必须由部署方注入（OPENSCA_JWT_SECRET ≥ 32 字节），不得有默认值。 */
    private String jwtSecret = "";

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
    // 口令不得有默认值：首次播种管理员时若为空/示例口令，启动即失败（见 DataInitializer）
    private String password = "";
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
    /**
     * 扫描服务「业务接口」根地址（单一前门架构）。
     *
     * <p>浏览器不直接访问扫描服务；本服务在完成用户鉴权与租户判定后，
     * 以内部共享凭据调用该地址下的 {@code /api/**} 业务接口。
     */
    private String businessUrl = "http://localhost:8000/api";
    /**
     * 供应链拓扑计算端点（扫描服务内部图接口）。
     *
     * <p>为什么不从 baseUrl 拼：baseUrl 指向 /internal/scanner 一族端点，拓扑在
     * /internal/graph 下；把前缀关系拼在代码里，端一端改路径就断。
     */
    private String graphUrl = "http://localhost:8000/api/internal/graph/supply-chain";
    private int maxRetries = 3;
    private int taskTimeoutMs = 180_000;
    private String trivyPath = "";
    private String semgrepPath = "";
    private String osvscannerPath = "";
    // G-02 休眠引擎供给（2026-12-18）：镜像内已预置 depreach（pip 装进 site-packages）
    // 与 jelly（/opt/jelly/bin）。此前值只进容器环境、无绑定无透传，扫描侧
    // DepReachStage/JellyStage 的 should_run() 永远判 False（任务 136「未启用」复盘）。
    // 空串 = 引擎关闭；下发路径须满足扫描侧 scan_guard 白名单（site-packages 在模块根、
    // /opt/jelly/bin 在工具根，均属默认放行）。
    private String depreachPath = "";
    private String jellyPath = "";

    /** 调用扫描服务内部接口（/api/internal/**）的共享凭据，由部署方注入。 */
    private String internalToken = "";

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

    public String getDepreachPath() {
      return depreachPath;
    }

    public void setDepreachPath(String depreachPath) {
      this.depreachPath = depreachPath;
    }

    public String getJellyPath() {
      return jellyPath;
    }

    public void setJellyPath(String jellyPath) {
      this.jellyPath = jellyPath;
    }

    public String getInternalToken() {
      return internalToken;
    }

    public String getBusinessUrl() {
      return businessUrl;
    }

    public void setBusinessUrl(String businessUrl) {
      this.businessUrl = businessUrl;
    }

    public String getGraphUrl() {
      return graphUrl;
    }

    public void setGraphUrl(String graphUrl) {
      this.graphUrl = graphUrl;
    }

    public void setInternalToken(String internalToken) {
      this.internalToken = internalToken;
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