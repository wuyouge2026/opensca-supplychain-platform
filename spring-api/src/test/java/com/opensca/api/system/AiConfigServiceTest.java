package com.opensca.api.system;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.audit.AuditService;
import com.opensca.api.auth.AuthService;
import com.opensca.api.common.ForbiddenException;
import com.opensca.api.scanner.ScannerBusinessClient;
import com.opensca.api.security.TenantContext;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

/**
 * AI 大模型配置的安全边界测试。
 *
 * <p>锁死四类容易悄悄失效的护栏：密钥不回显、密钥缺省/清除语义、字段白名单、越权与取值校验。
 */
class AiConfigServiceTest {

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

  @SuppressWarnings("unchecked")
  private Map<String, Object> captureSavedPayload() {
    ArgumentCaptor<Object> captor = ArgumentCaptor.forClass(Object.class);
    verify(scanner).putMap(eq("/system/config"), captor.capture());
    return (Map<String, Object>) captor.getValue();
  }

  @Test
  void readNeverReturnsApiKeyPlaintext() {
    Map<String, Object> store = new HashMap<>();
    store.put("llm_api_key", "sk-super-secret-value");
    store.put("llm_endpoint", "https://llm.example.com/v1/chat/completions");
    stored(store);

    Map<String, Object> view = service.read();

    assertFalse(view.containsKey(AiConfigService.SECRET_KEY), "返回值不得包含密钥键");
    assertTrue(String.valueOf(view).indexOf("sk-super-secret-value") < 0, "返回值不得包含密钥明文");
    assertEquals(true, view.get("hasLlmApiKey"));
    assertEquals("https://llm.example.com/v1/chat/completions", view.get("llm_endpoint"));
  }

  @Test
  void updateWithoutKeyKeepsExistingKey() {
    stored(new HashMap<>(Map.of("llm_api_key", "existing-key")));

    service.update(new HashMap<>(Map.of("ai_threshold", 0.9)));

    Map<String, Object> saved = captureSavedPayload();
    assertFalse(saved.containsKey(AiConfigService.SECRET_KEY), "未提交密钥时不得改写密钥");
    assertEquals(0.9, saved.get("ai_threshold"));
  }

  @Test
  void updateWithEmptyKeyClearsIt() {
    stored(new HashMap<>(Map.of("llm_api_key", "existing-key")));

    service.update(new HashMap<>(Map.of("llm_api_key", "")));

    Map<String, Object> saved = captureSavedPayload();
    assertEquals("", saved.get(AiConfigService.SECRET_KEY));
  }

  @Test
  void updateWithNewKeyStoresItAndAuditsWithoutValue() {
    stored(new HashMap<>());

    service.update(new HashMap<>(Map.of("llm_api_key", "sk-new-secret")));

    assertEquals("sk-new-secret", captureSavedPayload().get(AiConfigService.SECRET_KEY));

    @SuppressWarnings("unchecked")
    ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
    verify(auditService).record(anyString(), eq("UPDATE_AI_CONFIG"), eq("ai_config"), anyString(), detail.capture());
    assertTrue(String.valueOf(detail.getValue()).indexOf("sk-new-secret") < 0, "审计详情不得包含密钥明文");
    assertEquals(true, detail.getValue().get("apiKeySet"));
  }

  @Test
  void unknownKeysAreDroppedByWhitelist() {
    stored(new HashMap<>());

    Map<String, Object> payload = new HashMap<>();
    payload.put("ai_threshold", 0.5);
    payload.put("jwtExpiry", 9999);
    payload.put("scanTimeout", 1);
    payload.put("randomKey", "value");

    service.update(payload);

    Map<String, Object> saved = captureSavedPayload();
    assertEquals(1, saved.size(), "只有白名单内的键允许写入");
    assertTrue(saved.containsKey("ai_threshold"));
    assertFalse(saved.containsKey("jwtExpiry"));
    assertFalse(saved.containsKey("scanTimeout"));
    assertFalse(saved.containsKey("randomKey"));
  }

  @Test
  void invalidThresholdIsRejected() {
    stored(new HashMap<>());

    IllegalArgumentException ex = assertThrows(IllegalArgumentException.class,
        () -> service.update(new HashMap<>(Map.of("ai_threshold", 1.5))));

    assertTrue(ex.getMessage().contains("ai_threshold"));
    verify(scanner, never()).putMap(anyString(), any());
  }

  @Test
  void nonHttpEndpointIsRejected() {
    stored(new HashMap<>());

    assertThrows(IllegalArgumentException.class,
        () -> service.update(new HashMap<>(Map.of("llm_endpoint", "ftp://evil.example.com"))));
    verify(scanner, never()).putMap(anyString(), any());
  }

  @Test
  void nonAdminIsForbidden() {
    TenantContext.set(new AuthService.SessionUser(2L, "viewer", "Viewer", "USER", 0L, 1L));
    stored(new HashMap<>());

    assertThrows(ForbiddenException.class, () -> service.read());
    assertThrows(ForbiddenException.class, () -> service.update(new HashMap<>(Map.of("ai_threshold", 0.5))));
    verify(scanner, never()).putMap(anyString(), any());
  }

  @Test
  void unauthorizedActorIsForbidden() {
    TenantContext.clear();

    assertThrows(ForbiddenException.class, () -> service.read());
  }

  /**
   * 数据外发防护（2026-12-16）：未显式配置时路径匿名化必须默认开启——
   * 默认 endpoint 是外部 LLM，客户源码路径/文件名不得默认外发。
   */
  @Test
  void readDefaultsAnonymizePathsToTrueWhenNotConfigured() {
    stored(new HashMap<>());

    Map<String, Object> view = service.read();

    assertEquals(true, view.get("llm_anonymize_paths"), "未配置时路径匿名化默认必须为 true");
  }

  /** 显式设过 false 的用户保持 false：默认值反转不得翻转已存的显式值。 */
  @Test
  void readKeepsExplicitFalseForAnonymizePaths() {
    Map<String, Object> store = new HashMap<>();
    store.put("llm_anonymize_paths", false);
    stored(store);

    Map<String, Object> view = service.read();

    assertEquals(false, view.get("llm_anonymize_paths"), "显式 false 不得被默认值覆盖");
  }

  @Test
  void effectiveConfigKeepsSecretForInternalUse() {
    Map<String, Object> store = new HashMap<>();
    store.put(AiConfigService.SECRET_KEY, "sk-internal-use");
    stored(store);

    Map<String, Object> effective = service.effectiveConfig();

    assertNotNull(effective.get(AiConfigService.SECRET_KEY), "内部生效配置需保留密钥（用于扫描任务）");
  }
}
