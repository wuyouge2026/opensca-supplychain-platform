package com.opensca.api.binary;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.audit.AuditService;
import com.opensca.api.auth.AuthService;
import com.opensca.api.common.NotFoundException;
import com.opensca.api.config.AppProperties;
import com.opensca.api.scanner.ScannerBusinessClient;
import com.opensca.api.security.TenantContext;
import com.opensca.api.security.TenantScope;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.core.io.ByteArrayResource;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.util.MultiValueMap;
import org.springframework.util.unit.DataSize;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;

/**
 * 二进制上传的安全边界测试：大小上限、空文件、文件名去路径、跨租户项目拒绝。
 *
 * <p>这些条件都是「不测就会悄悄失效」的护栏，因此逐条锁定。
 */
class BinaryServiceTest {

  private ScannerBusinessClient scanner;
  private JdbcTemplate jdbcTemplate;
  private TenantScope tenantScope;
  private AuditService auditService;
  private BinaryService service;

  @BeforeEach
  void setUp() {
    scanner = mock(ScannerBusinessClient.class);
    jdbcTemplate = mock(JdbcTemplate.class);
    tenantScope = mock(TenantScope.class);
    auditService = mock(AuditService.class);
    AppProperties properties = new AppProperties();
    properties.getBinary().setMaxSize(DataSize.ofMegabytes(500));
    service = new BinaryService(scanner, jdbcTemplate, tenantScope, auditService, properties);
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  @Test
  void uploadRejectsEmptyFile() {
    MultipartFile file = mock(MultipartFile.class);
    when(file.isEmpty()).thenReturn(true);

    assertThrows(IllegalArgumentException.class, () -> service.upload(file, null));
  }

  @Test
  void uploadRejectsFileLargerThanLimit() {
    MultipartFile file = mock(MultipartFile.class);
    when(file.isEmpty()).thenReturn(false);
    when(file.getSize()).thenReturn(DataSize.ofMegabytes(501).toBytes());

    ResponseStatusException ex =
        assertThrows(ResponseStatusException.class, () -> service.upload(file, null));
    assertEquals(HttpStatus.PAYLOAD_TOO_LARGE, ex.getStatusCode());
  }

  @Test
  void uploadStripsPathComponentsFromFilename() {
    when(scanner.postMultipart(eq("/binary/upload"), any()))
        .thenReturn(Map.of("binary_id", "bin_test", "type", "jar"));
    MultipartFile file = mock(MultipartFile.class);
    when(file.isEmpty()).thenReturn(false);
    when(file.getSize()).thenReturn(1024L);
    when(file.getOriginalFilename()).thenReturn("..\\..\\tmp\\evil.jar");
    when(file.getResource()).thenReturn(new ByteArrayResource("x".getBytes()));

    Map<String, Object> result = service.upload(file, null);

    assertEquals("bin_test", result.get("binary_id"));
    @SuppressWarnings("unchecked")
    ArgumentCaptor<MultiValueMap<String, HttpEntity<?>>> captor =
        ArgumentCaptor.forClass(MultiValueMap.class);
    verify(scanner).postMultipart(eq("/binary/upload"), captor.capture());
    HttpEntity<?> part = (HttpEntity<?>) captor.getValue().getFirst("file");
    String forwarded = part.getHeaders().getContentDisposition().getFilename();
    assertEquals("evil.jar", forwarded);
  }

  @Test
  void uploadRejectsProjectBelongingToAnotherTenant() {
    TenantContext.set(new AuthService.SessionUser(1L, "admin", "Administrator", "ADMIN", 0L, 1L));
    when(tenantScope.requireTenantId()).thenReturn(1L);
    when(jdbcTemplate.queryForObject(anyString(), eq(Long.class), eq(7L), eq(1L)))
        .thenThrow(new EmptyResultDataAccessException(1));
    MultipartFile file = mock(MultipartFile.class);
    when(file.isEmpty()).thenReturn(false);
    when(file.getSize()).thenReturn(1024L);
    when(file.getOriginalFilename()).thenReturn("pkg.jar");

    assertThrows(NotFoundException.class, () -> service.upload(file, "7"));
  }

  @Test
  void uploadRejectsNonNumericProjectId() {
    MultipartFile file = mock(MultipartFile.class);
    when(file.isEmpty()).thenReturn(false);
    when(file.getSize()).thenReturn(1024L);
    when(file.getOriginalFilename()).thenReturn("pkg.jar");

    IllegalArgumentException ex =
        assertThrows(IllegalArgumentException.class, () -> service.upload(file, "abc"));
    assertTrue(ex.getMessage().contains("project_id"));
  }
}
