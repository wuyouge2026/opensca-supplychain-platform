package com.opensca.api.system;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.opensca.api.auth.AuthService;
import com.opensca.api.common.ForbiddenException;
import com.opensca.api.scanner.ScannerBusinessClient;
import com.opensca.api.security.TenantContext;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.ArgumentCaptor;

/**
 * 自定义规则目录注册表（{@code /api/system/custom-rule-dirs}）的行为约束。
 *
 * <p>三条主线：
 *
 * <ul>
 *   <li><b>发现</b>：规则根（OPENSCA_CUSTOM_RULES_ROOT）下含 ≥1 个 .yaml/.yml/.json 的
 *       子目录才算规则目录——修断链的同时不能把任意目录推荐给用户；</li>
 *   <li><b>注册表</b>：手动添加的目录持久化在扫描服务 system_config 键
 *       {@code ai.scan.custom_rule_dirs}（JSON 数组、去重、上限 50，与模型通道同一条
 *       配置存储），列表 = 注册表 ∪ 自动发现并以 {@code source} 标记来源；删除只影响注册表；</li>
 *   <li><b>路径安全</b>：只接受绝对路径且拒绝 {@code ..}（配合 ADMIN-only 判权，
 *       手动添加不能成为任意目录遍历通道）。</li>
 * </ul>
 */
class CustomRuleDirectoryServiceTest {

  private ScannerBusinessClient scannerClient;
  private CustomRuleDirectoryService service;

  @BeforeEach
  void setUp() {
    scannerClient = mock(ScannerBusinessClient.class);
    service = new CustomRuleDirectoryService(scannerClient);
    TenantContext.set(new AuthService.SessionUser(1L, "admin", "Administrator", "ADMIN", 0L, 1L));
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  private void storedRegistry(List<String> paths) {
    when(scannerClient.getInternalMap("/internal/system/config"))
        .thenReturn(paths.isEmpty()
            ? Map.of()
            : Map.of(CustomRuleDirectoryService.REGISTRY_KEY, paths));
  }

  @Test
  void list_根目录缺失_自动发现为空且注册表仍可见(@TempDir Path tmp) {
    Path missing = tmp.resolve("no-such-root");
    storedRegistry(List.of("/app/data/custom-rules/manual"));

    Map<String, Object> view = service.listFrom(missing);

    assertThat(view.get("root")).isEqualTo(missing.toString());
    assertThat(itemsOf(view)).hasSize(1);
    assertThat(itemsOf(view).get(0).get("name")).isEqualTo("manual");
    assertThat(itemsOf(view).get(0).get("source")).isEqualTo("registry");
    assertThat(itemsOf(view).get(0).get("ruleFiles")).isEqualTo(0);
  }

  @Test
  void list_含规则文件的子目录入选且计数(@TempDir Path tmp) throws IOException {
    Path rules = tmp.resolve("team-rules");
    Files.createDirectories(rules);
    Files.writeString(rules.resolve("crypto.yaml"), "rules: []");
    Files.writeString(rules.resolve("more.yml"), "rules: []");
    Files.createDirectories(tmp.resolve("empty-dir"));
    Files.writeString(tmp.resolve("loose.json"), "{}");

    Map<String, Object> view = service.listFrom(tmp);

    List<Map<String, Object>> items = itemsOf(view);
    assertThat(items).hasSize(1);
    assertThat(items.get(0).get("name")).isEqualTo("team-rules");
    assertThat(items.get(0).get("path")).isEqualTo(rules.toString());
    assertThat(items.get(0).get("ruleFiles")).isEqualTo(2);
    assertThat(items.get(0).get("source")).isEqualTo("auto");
  }

  @Test
  void list_自动与注册表去重合并_注册表优先(@TempDir Path tmp) throws IOException {
    Path manual = tmp.resolve("manual-dir");
    Files.createDirectories(manual);
    Files.writeString(manual.resolve("a.yaml"), "rules: []");
    Path other = tmp.resolve("other-dir");
    Files.createDirectories(other);
    Files.writeString(other.resolve("b.json"), "{}");
    storedRegistry(List.of(manual.toString()));

    Map<String, Object> view = service.listFrom(tmp);

    List<Map<String, Object>> items = itemsOf(view);
    assertThat(items).hasSize(2);
    Map<String, Object> manualItem = items.stream()
        .filter(item -> "manual-dir".equals(item.get("name")))
        .findFirst().orElseThrow();
    assertThat(manualItem.get("source")).isEqualTo("registry");
    // 注册表项也带实测计数（目录在时），给管理员"这个目录还有没有效"的信号
    assertThat(manualItem.get("ruleFiles")).isEqualTo(1);
    // 排序：按 name 稳定输出
    assertThat(items.stream().map(item -> item.get("name")).toList())
        .containsExactly("manual-dir", "other-dir");
  }

  @Test
  void list_注册表坏数据_按空清单降级(@TempDir Path tmp) {
    when(scannerClient.getInternalMap("/internal/system/config"))
        .thenReturn(Map.of(CustomRuleDirectoryService.REGISTRY_KEY, "not-a-list"));

    Map<String, Object> view = service.listFrom(tmp.resolve("root"));

    assertThat(itemsOf(view)).isEmpty();
  }

  @Test
  void add_合法目录_持久化进注册表(@TempDir Path tmp) throws IOException {
    storedRegistry(List.of());
    Path rules = tmp.resolve("my-rules");
    Files.createDirectories(rules);
    Files.writeString(rules.resolve("r.yaml"), "rules: []");

    Map<String, Object> view = service.add(rules.toString());

    assertThat(view.get("added")).isEqualTo(true);
    ArgumentCaptor<Object> captor = ArgumentCaptor.forClass(Object.class);
    verify(scannerClient).putMap(eq("/system/config"), captor.capture());
    @SuppressWarnings("unchecked")
    Map<String, Object> payload = (Map<String, Object>) captor.getValue();
    assertThat(payload.get(CustomRuleDirectoryService.REGISTRY_KEY))
        .isEqualTo(List.of(rules.toString()));
  }

  @Test
  void add_重复路径_去重不重复写(@TempDir Path tmp) throws IOException {
    Path rules = tmp.resolve("my-rules");
    Files.createDirectories(rules);
    Files.writeString(rules.resolve("r.yaml"), "rules: []");
    storedRegistry(List.of(rules.toString()));

    Map<String, Object> view = service.add(rules.toString());

    assertThat(view.get("added")).isEqualTo(false);
    verify(scannerClient, never()).putMap(any(), any());
  }

  @Test
  void add_路径穿越_拒绝() {
    assertThatThrownBy(() -> service.add("/app/data/../etc/custom-rules"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("..");
  }

  @Test
  void add_相对路径_拒绝() {
    assertThatThrownBy(() -> service.add("my-rules"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("绝对路径");
  }

  @Test
  void add_目录不存在_拒绝(@TempDir Path tmp) {
    assertThatThrownBy(() -> service.add(tmp.resolve("missing").toString()))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("不存在");
  }

  @Test
  void add_没有规则文件的目录_拒绝(@TempDir Path tmp) throws IOException {
    Path empty = tmp.resolve("empty");
    Files.createDirectories(empty);

    assertThatThrownBy(() -> service.add(empty.toString()))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("规则文件");
  }

  @Test
  void add_注册表满50_拒绝并提示(@TempDir Path tmp) throws IOException {
    Path rules = tmp.resolve("new-rules");
    Files.createDirectories(rules);
    Files.writeString(rules.resolve("r.yaml"), "rules: []");
    List<String> full = new ArrayList<>();
    for (int i = 0; i < 50; i++) {
      full.add("/app/data/custom-rules/dir-" + i);
    }
    storedRegistry(full);

    assertThatThrownBy(() -> service.add(rules.toString()))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("50");
  }

  @Test
  void remove_注册表内路径_移除并持久化(@TempDir Path tmp) throws IOException {
    Path rules = tmp.resolve("my-rules");
    Files.createDirectories(rules);
    Files.writeString(rules.resolve("r.yaml"), "rules: []");
    storedRegistry(List.of("/app/data/custom-rules/a", rules.toString()));

    Map<String, Object> view = service.remove(rules.toString());

    assertThat(view.get("removed")).isEqualTo(true);
    ArgumentCaptor<Object> captor = ArgumentCaptor.forClass(Object.class);
    verify(scannerClient).putMap(eq("/system/config"), captor.capture());
    @SuppressWarnings("unchecked")
    Map<String, Object> payload = (Map<String, Object>) captor.getValue();
    assertThat(payload.get(CustomRuleDirectoryService.REGISTRY_KEY))
        .isEqualTo(List.of("/app/data/custom-rules/a"));
  }

  @Test
  void remove_不在注册表的路径_提示且不写存储(@TempDir Path tmp) {
    storedRegistry(List.of("/app/data/custom-rules/a"));
    // 平台绝对路径但不存在的目录（Windows 上 /x/y 不算绝对路径，用 @TempDir 保证可移植）
    String absentPath = tmp.resolve("not-in-registry").toString();

    Map<String, Object> view = service.remove(absentPath);

    assertThat(view.get("removed")).isEqualTo(false);
    verify(scannerClient, never()).putMap(any(), any());
  }

  @Test
  void remove_路径穿越_拒绝() {
    assertThatThrownBy(() -> service.remove("/app/data/../etc/rules"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("..");
  }

  @Test
  void list_配置存储不可用_降级为仅自动发现不抛错(@TempDir Path tmp) throws IOException {
    when(scannerClient.getInternalMap("/internal/system/config")).thenThrow(new IllegalStateException("调用扫描服务失败"));
    Path rules = tmp.resolve("auto-rules");
    Files.createDirectories(rules);
    Files.writeString(rules.resolve("r.yaml"), "rules: []");

    Map<String, Object> view = service.listFrom(tmp);

    List<Map<String, Object>> items = itemsOf(view);
    assertThat(items).hasSize(1);
    assertThat(items.get(0).get("source")).isEqualTo("auto");
  }

  @Test
  void read_非管理员_拒绝() {
    TenantContext.set(new AuthService.SessionUser(2L, "user", "普通用户", "USER", 0L, 1L));

    assertThatThrownBy(() -> service.read())
        .isInstanceOf(ForbiddenException.class)
        .hasMessageContaining("需要管理员权限");
  }

  @SuppressWarnings("unchecked")
  private static List<Map<String, Object>> itemsOf(Map<String, Object> view) {
    return (List<Map<String, Object>>) view.get("items");
  }
}
