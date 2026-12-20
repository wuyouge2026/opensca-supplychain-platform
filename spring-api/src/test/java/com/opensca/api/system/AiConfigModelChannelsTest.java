package com.opensca.api.system;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.audit.AuditService;
import com.opensca.api.auth.AuthService;
import com.opensca.api.common.ForbiddenException;
import com.opensca.api.scanner.ScannerBusinessClient;
import com.opensca.api.security.TenantContext;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

/**
 * 模型通道（{@code ai.copilot.model_channels}）的安全边界测试。
 *
 * <p>锁死五类护栏：apiKey 永不出视图（掩码为 ***）、字段白名单与格式校验、
 * enabled 过滤与 primary 口径（首个 enabled）、resolveChannel 的回退语义
 * （缺失/停用/未配置 → null → 调用方回落全局默认）、非管理员不可写。
 */
class AiConfigModelChannelsTest {

  private ScannerBusinessClient scanner;
  private AuditService auditService;
  private AiConfigService service;

  @BeforeEach
  void setUp() {
    scanner = mock(ScannerBusinessClient.class);
    auditService = mock(AuditService.class);
    service = new AiConfigService(scanner, auditService);
    TenantContext.set(new AuthService.SessionUser(1L, "admin", "Administrator", "ADMIN", 0L, 1L));
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  private void stored(Map<String, Object> values) {
    when(scanner.getInternalMap("/internal/system/config")).thenReturn(values);
  }

  /** 合法通道集：两个通道，第二个 enabled。 */
  private static Map<String, Object> storeWithChannels(Object channels) {
    Map<String, Object> store = new HashMap<>();
    store.put("llm_enabled", true);
    store.put("llm_endpoint", "https://primary.example.com/v1");
    store.put("llm_model", "primary-model");
    store.put(AiConfigService.CHANNELS_KEY, channels);
    return store;
  }

  // ── 视图：apiKey 永不回显 ──────────────────────────────

  @Test
  void readMasksChannelApiKeysAndNeverReturnsPlaintext() {
    stored(storeWithChannels(
        "[{\"id\":\"deepseek\",\"name\":\"深度求索\",\"endpoint\":\"https://api.deepseek.com/v1\","
            + "\"model\":\"deepseek-chat\",\"apiKey\":\"sk-channel-secret\",\"enabled\":true}]"));

    Map<String, Object> view = service.read();

    @SuppressWarnings("unchecked")
    List<Map<String, Object>> channels = (List<Map<String, Object>>) view.get("model_channels");
    assertEquals(1, channels.size());
    assertEquals("***", channels.get(0).get("apiKey"));
    assertTrue(String.valueOf(view).indexOf("sk-channel-secret") < 0,
        "视图字符串里不得出现通道密钥明文");
  }

  @Test
  void readReturnsEmptyListWhenChannelsNotConfigured() {
    stored(new HashMap<>());

    Map<String, Object> view = service.read();

    assertEquals(List.of(), view.get("model_channels"));
  }

  /** 坏 JSON / 结构不是数组：宽容为空清单（配置损坏不拖垮整个 AI 配置页）。 */
  @Test
  void readToleratesBrokenChannelsJsonAsEmptyList() {
    stored(storeWithChannels("not-json["));

    Map<String, Object> view = service.read();

    assertEquals(List.of(), view.get("model_channels"));
  }

  // ── 更新：白名单 + 校验 ────────────────────────────────

  @Test
  void updateAcceptsValidChannelsAndNormalizes() {
    stored(new HashMap<>());

    Map<String, Object> payload = new HashMap<>();
    payload.put("model_channels", """
        [{"id":"ds","name":"深度求索","endpoint":"https://api.deepseek.com/v1",
          "model":"deepseek-chat","apiKey":"sk-1","enabled":true},
         {"id":"qwen","name":"通义","endpoint":"https://dashscope.aliyuncs.com/compatible-mode/v1",
          "model":"qwen-max","apiKey":"","enabled":false}]
        """);
    service.update(payload);

    Map<String, Object> saved = captureSavedPayload();
    @SuppressWarnings("unchecked")
    List<Map<String, Object>> channels = (List<Map<String, Object>>) saved.get(AiConfigService.CHANNELS_KEY);
    assertEquals(2, channels.size());
    assertEquals("ds", channels.get(0).get("id"));
    assertEquals(true, channels.get(0).get("enabled"));
    assertEquals(false, channels.get(1).get("enabled"));
  }

  // ── P0 修复：通道密钥掩码回写（docs/superpowers/specs/2026-12-17-audit-platform-admin.md）──
  //
  // 此前 normalizeChannels 把前端回传的掩码 *** 当作新密钥原样落库：
  // 管理员编辑任一通道并保存，都会把库里的真实密钥覆盖成字面 "***"，Copilot
  // 经 resolveChannel 拿到 *** 去鉴权必失败。以下 round-trip 测试锁死新契约：
  // ***（trim 后）= 保持已存密钥；无已存密钥时 *** = 空（回落全局）；明文 = 替换。

  /** 前端保存未改动的通道时回传掩码 ***：已存密钥必须原样保留，绝不能落字面 ***。 */
  @Test
  void updateWithMaskedApiKeyKeepsStoredKeyForExistingChannel() {
    stored(storeWithChannels(
        "[{\"id\":\"qwen\",\"name\":\"通义\",\"endpoint\":\"https://q.example.com/v1\","
            + "\"model\":\"qwen-max\",\"apiKey\":\"sk-real-secret\",\"enabled\":true}]"));

    // 前端编辑器把视图中的 *** 原样送回（含义是「保持原值」）
    Map<String, Object> payload = new HashMap<>();
    payload.put("model_channels",
        "[{\"id\":\"qwen\",\"name\":\"通义改名\",\"endpoint\":\"https://q.example.com/v1\","
            + "\"model\":\"qwen-max\",\"apiKey\":\"***\",\"enabled\":true}]");
    service.update(payload);

    Map<String, Object> saved = captureSavedPayload();
    @SuppressWarnings("unchecked")
    List<Map<String, Object>> channels = (List<Map<String, Object>>) saved.get(AiConfigService.CHANNELS_KEY);
    assertEquals("sk-real-secret", channels.get(0).get("apiKey"),
        "掩码 *** 必须还原为已存密钥，而不是落字面 ***");
  }

  /** 管理员输入新明文密钥：必须替换已存密钥。 */
  @Test
  void updateWithNewPlaintextApiKeyReplacesStoredKey() {
    stored(storeWithChannels(
        "[{\"id\":\"qwen\",\"name\":\"通义\",\"endpoint\":\"https://q.example.com/v1\","
            + "\"model\":\"qwen-max\",\"apiKey\":\"sk-old\",\"enabled\":true}]"));

    Map<String, Object> payload = new HashMap<>();
    payload.put("model_channels",
        "[{\"id\":\"qwen\",\"name\":\"通义\",\"endpoint\":\"https://q.example.com/v1\","
            + "\"model\":\"qwen-max\",\"apiKey\":\"sk-new\",\"enabled\":true}]");
    service.update(payload);

    Map<String, Object> saved = captureSavedPayload();
    @SuppressWarnings("unchecked")
    List<Map<String, Object>> channels = (List<Map<String, Object>>) saved.get(AiConfigService.CHANNELS_KEY);
    assertEquals("sk-new", channels.get(0).get("apiKey"), "新明文密钥必须替换旧密钥");
  }

  /** 新通道（库里没有对应 id）带掩码 ***：没有已存密钥可还原，按空处理（回落全局密钥）。 */
  @Test
  void updateWithMaskedApiKeyForNewChannelStoresEmpty() {
    stored(new HashMap<>());

    Map<String, Object> payload = new HashMap<>();
    payload.put("model_channels",
        "[{\"id\":\"fresh\",\"name\":\"新通道\",\"endpoint\":\"https://f.example.com/v1\","
            + "\"model\":\"m\",\"apiKey\":\"***\",\"enabled\":false}]");
    service.update(payload);

    Map<String, Object> saved = captureSavedPayload();
    @SuppressWarnings("unchecked")
    List<Map<String, Object>> channels = (List<Map<String, Object>>) saved.get(AiConfigService.CHANNELS_KEY);
    assertEquals("", channels.get(0).get("apiKey"),
        "无已存密钥时 *** 按空处理（调用方回落全局密钥），绝不落字面 ***");
  }

  /** 视图状态位：有密钥 → hasKey=true + apiKey=***；无密钥 → hasKey=false 且不再伪装成 ***。 */
  @Test
  void channelViewExposesHasKeyStatusAndMasksPlaintext() {
    stored(storeWithChannels(
        "[{\"id\":\"with-key\",\"name\":\"有密钥\",\"endpoint\":\"https://a.example.com/v1\","
            + "\"model\":\"m\",\"apiKey\":\"sk-plain\",\"enabled\":true},"
            + "{\"id\":\"no-key\",\"name\":\"无密钥\",\"endpoint\":\"https://b.example.com/v1\","
            + "\"model\":\"m\",\"enabled\":false}]"));

    Map<String, Object> view = service.read();
    @SuppressWarnings("unchecked")
    List<Map<String, Object>> channels = (List<Map<String, Object>>) view.get("model_channels");

    Map<String, Object> withKey = channels.get(0);
    assertEquals(Boolean.TRUE, withKey.get("hasKey"));
    assertEquals("***", withKey.get("apiKey"), "有密钥的通道仍以 *** 掩码展示");
    Map<String, Object> noKey = channels.get(1);
    assertEquals(Boolean.FALSE, noKey.get("hasKey"));
    assertEquals("", noKey.get("apiKey"), "无密钥的通道视图不再伪装成 ***");
    assertTrue(String.valueOf(view).indexOf("sk-plain") < 0, "视图字符串里不得出现通道密钥明文");
  }

  /**
   * 关联方回归（Copilot → resolveChannel）：管理员保存「***=保持原值」的通道后，
   * 再用该通道发起 Copilot 会话，resolveChannel 必须仍能给出真实密钥明文——
   * 这是本次 P0 数据丢失事故的直接受害路径（此前拿到的是字面 ***）。
   */
  @Test
  void resolveChannelStillReturnsRealKeyAfterMaskedRoundTripEdit() {
    // mock 扫描配置存储：putMap 真正合并进 store，模拟跨请求持久化
    Map<String, Object> store = new HashMap<>();
    store.put("llm_api_key", "sk-global-fallback");
    store.put(AiConfigService.CHANNELS_KEY, List.of());
    when(scanner.getInternalMap("/internal/system/config")).thenAnswer(inv -> store);
    when(scanner.putMap(eq("/system/config"), any())).thenAnswer(inv -> {
      Object body = inv.getArgument(1);
      if (body instanceof Map<?, ?> map) {
        store.putAll((Map<String, Object>) map);
      }
      return new HashMap<>(store);
    });

    // 第一步：管理员保存通道（带明文密钥落库）
    Map<String, Object> createPayload = new HashMap<>();
    createPayload.put("model_channels",
        "[{\"id\":\"qwen\",\"name\":\"通义\",\"endpoint\":\"https://q.example.com/v1\","
            + "\"model\":\"qwen-max\",\"apiKey\":\"sk-channel-live\",\"enabled\":true}]");
    service.update(createPayload);

    // 第二步：管理员改个名字并保存，前端把 *** 回传（= 保持原值）
    Map<String, Object> editPayload = new HashMap<>();
    editPayload.put("model_channels",
        "[{\"id\":\"qwen\",\"name\":\"通义（改名）\",\"endpoint\":\"https://q.example.com/v1\","
            + "\"model\":\"qwen-max\",\"apiKey\":\"***\",\"enabled\":true}]");
    service.update(editPayload);

    // 落库检查：编辑后存储里的密钥必须是真实明文，不是字面 ***
    ArgumentCaptor<Object> saved = ArgumentCaptor.forClass(Object.class);
    verify(scanner, times(2)).putMap(eq("/system/config"), saved.capture());
    @SuppressWarnings("unchecked")
    List<Map<String, Object>> storedChannels =
        (List<Map<String, Object>>) ((Map<String, Object>) saved.getAllValues().get(1))
            .get(AiConfigService.CHANNELS_KEY);
    assertEquals("sk-channel-live", storedChannels.get(0).get("apiKey"),
        "编辑后的存储值必须保留真实密钥");

    // 第三步：Copilot 用该通道发起会话——内部解析必须拿到真实密钥，不是字面 ***
    Map<String, Object> resolved = service.resolveChannel("qwen");
    assertEquals("sk-channel-live", resolved.get("apiKey"),
        "编辑 round-trip 后 resolveChannel 仍须返回真实密钥（此前会拿到字面 *** 导致鉴权失败）");
  }

  @Test
  void updateRejectsChannelsWithDuplicateIds() {
    stored(new HashMap<>());

    Map<String, Object> payload = new HashMap<>();
    payload.put("model_channels", """
        [{"id":"ds","name":"A","endpoint":"https://a.example.com/v1","model":"m","enabled":true},
         {"id":"ds","name":"B","endpoint":"https://b.example.com/v1","model":"m","enabled":true}]
        """);

    IllegalArgumentException ex = assertThrows(IllegalArgumentException.class,
        () -> service.update(payload));
    assertTrue(String.valueOf(ex.getMessage()).contains("重复"), () -> "actual: " + ex.getMessage());
    verify(scanner, never()).putMap(anyString(), any());
  }

  @Test
  void updateRejectsChannelMissingRequiredFields() {
    stored(new HashMap<>());

    Map<String, Object> payload = new HashMap<>();
    payload.put("model_channels", "[{\"id\":\"ds\",\"name\":\"缺 endpoint\"}]");

    IllegalArgumentException ex = assertThrows(IllegalArgumentException.class,
        () -> service.update(payload));
    assertTrue(ex.getMessage().contains("endpoint"));
    verify(scanner, never()).putMap(anyString(), any());
  }

  @Test
  void updateRejectsChannelWithNonHttpEndpoint() {
    stored(new HashMap<>());

    Map<String, Object> payload = new HashMap<>();
    payload.put("model_channels",
        "[{\"id\":\"ds\",\"name\":\"A\",\"endpoint\":\"ftp://evil\",\"model\":\"m\",\"enabled\":true}]");

    assertThrows(IllegalArgumentException.class, () -> service.update(payload));
    verify(scanner, never()).putMap(anyString(), any());
  }

  @Test
  void updateRejectsUnparsableChannelsJson() {
    stored(new HashMap<>());

    Map<String, Object> payload = new HashMap<>();
    payload.put("model_channels", "[{broken");

    IllegalArgumentException ex = assertThrows(IllegalArgumentException.class,
        () -> service.update(payload));
    assertTrue(ex.getMessage().contains("JSON"));
    verify(scanner, never()).putMap(anyString(), any());
  }

  @Test
  void updateRejectsOversizedChannelsJson() {
    stored(new HashMap<>());

    // 64KB 上限：超长直接拒绝（防呆，不静默截断——截断会产生一份坏配置）
    Map<String, Object> payload = new HashMap<>();
    payload.put("model_channels", "[" + "x".repeat(AiConfigService.CHANNELS_MAX_JSON_CHARS + 1) + "]");

    IllegalArgumentException ex = assertThrows(IllegalArgumentException.class,
        () -> service.update(payload));
    assertTrue(ex.getMessage().contains("上限"));
    verify(scanner, never()).putMap(anyString(), any());
  }

  @Test
  void updateAuditsChannelChangeWithoutValues() {
    stored(new HashMap<>());

    Map<String, Object> payload = new HashMap<>();
    payload.put("model_channels",
        "[{\"id\":\"ds\",\"name\":\"A\",\"endpoint\":\"https://a.example.com/v1\","
            + "\"model\":\"m\",\"apiKey\":\"sk-secret\",\"enabled\":true}]");
    service.update(payload);

    @SuppressWarnings("unchecked")
    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(anyString(), eq("UPDATE_AI_CONFIG"), eq("ai_config"),
        anyString(), detail.capture());
    assertTrue(String.valueOf(detail.getValue()).indexOf("sk-secret") < 0,
        "审计详情不得包含通道密钥明文");
    assertEquals(true, detail.getValue().get("modelChannelsUpdated"));
  }

  // ── resolveChannel：主通道口径与回退 ────────────────────

  @Test
  void resolveChannelReturnsFirstEnabledChannelWithKey() {
    stored(storeWithChannels(
        "[{\"id\":\"disabled-one\",\"name\":\"停用\",\"endpoint\":\"https://a.example.com/v1\","
            + "\"model\":\"ma\",\"apiKey\":\"sk-a\",\"enabled\":false},"
            + "{\"id\":\"qwen\",\"name\":\"通义\",\"endpoint\":\"https://q.example.com/v1\","
            + "\"model\":\"qwen-max\",\"apiKey\":\"sk-q\",\"enabled\":true}]"));

    Map<String, Object> resolved = service.resolveChannel("qwen");

    assertEquals("qwen", resolved.get("id"));
    assertEquals("https://q.example.com/v1", resolved.get("endpoint"));
    assertEquals("qwen-max", resolved.get("model"));
    assertEquals("sk-q", resolved.get("apiKey"));
  }

  @Test
  void resolveChannelFallsBackToNullForUnknownDisabledOrMissing() {
    stored(storeWithChannels(
        "[{\"id\":\"ds\",\"name\":\"A\",\"endpoint\":\"https://a.example.com/v1\","
            + "\"model\":\"m\",\"apiKey\":\"sk-a\",\"enabled\":true}]"));

    assertNull(service.resolveChannel("no-such-channel"), "未知通道 → null（调用方回落默认）");
    assertNull(service.resolveChannel(null), "null 通道 → null");
    assertNull(service.resolveChannel(""), "空串通道 → null");
  }

  @Test
  void resolveChannelWithoutChannelsConfigReturnsNull() {
    stored(new HashMap<>());

    assertNull(service.resolveChannel("ds"));
  }

  @Test
  void resolveChannelFallsBackToGlobalApiKeyWhenChannelKeyBlank() {
    Map<String, Object> store = storeWithChannels(
        "[{\"id\":\"ds\",\"name\":\"A\",\"endpoint\":\"https://a.example.com/v1\","
            + "\"model\":\"m\",\"enabled\":true}]");
    store.put(AiConfigService.SECRET_KEY, "sk-global");
    stored(store);

    Map<String, Object> resolved = service.resolveChannel("ds");

    assertEquals("sk-global", resolved.get("apiKey"), "通道未带密钥时回落全局密钥");
  }

  // ── 权限 ────────────────────────────────────────────────

  @Test
  void nonAdminCannotReadChannels() {
    TenantContext.set(new AuthService.SessionUser(2L, "viewer", "Viewer", "USER", 0L, 1L));
    stored(new HashMap<>());

    assertThrows(ForbiddenException.class, () -> service.read());
  }

  private Map<String, Object> captureSavedPayload() {
    ArgumentCaptor<Object> captor = ArgumentCaptor.forClass(Object.class);
    verify(scanner).putMap(eq("/system/config"), captor.capture());
    @SuppressWarnings("unchecked")
    Map<String, Object> saved = (Map<String, Object>) captor.getValue();
    return saved;
  }
}
