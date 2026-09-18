package com.opensca.api.system;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.opensca.api.auth.AuthService;
import com.opensca.api.config.JsonSupport;
import com.opensca.api.security.TenantContext;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * 离线库包信息读取的行为约束。
 *
 * <p>关键点：未安装库包时必须返回"可读的空状态"而不是报错（页面要提示而不是白屏）；
 * 已安装时既要给声明值（manifest），也要给磁盘实测值（体积/最新修改时间），
 * 两者不一致时运维才能发现文件被手工替换过。
 */
class LibpackServiceTest {

  private LibpackService service;

  @BeforeEach
  void setUp() {
    service = new LibpackService(new JsonSupport(new ObjectMapper()));
    TenantContext.set(new AuthService.SessionUser(1L, "admin", "Administrator", "ADMIN", 0L, 7L));
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }


  @Test
  void read_未配置库包_返回可读空状态(@TempDir Path tmp) {
    Map<String, Object> view = service.read();

    // 默认路径在测试机上不存在 → exists=false，且带说明（不是抛异常）
    assertThat(view).containsKey("exists");
    // 服务内部用 Path.of 规范化了路径（Windows 上 /opt/... 会变成 \opt\...），断言按同一口径比较
    assertThat(view.get("libpackRoot")).isEqualTo(Path.of(
        System.getenv().getOrDefault("OPENSCA_LIBPACK_ROOT", "/opt/opensca/libpack/current")).toString());
  }

  @Test
  void read_非管理员_拒绝() {
    TenantContext.set(new AuthService.SessionUser(2L, "user", "普通用户", "USER", 0L, 7L));

    assertThatThrownBy(() -> service.read()).hasMessageContaining("需要管理员权限");
  }

  @Test
  void read_带清单时_解析版本与库项(@TempDir Path tmp) throws IOException {
    Files.writeString(tmp.resolve("manifest.json"), """
        {
          "packageVersion": "2026.09.18-1",
          "generatedAt": "2026-09-18T06:30:00Z",
          "components": [
            {"name": "trivy-db", "version": "2", "dataDate": "2026-09-18", "path": "trivy"},
            {"name": "license-snapshot", "version": "1", "dataDate": "2026-09-18", "path": "license-snapshot.json"}
          ]
        }
        """);
    Files.createDirectories(tmp.resolve("trivy/db"));
    Files.writeString(tmp.resolve("trivy/db/trivy.db"), "db-bytes");
    Files.writeString(tmp.resolve("license-snapshot.json"), "{\"npm|lodash@4.17.20\":\"MIT\"}");

    Map<String, Object> view = service.readFrom(tmp);

    assertThat(view.get("exists")).isEqualTo(true);
    assertThat(view.get("packageVersion")).isEqualTo("2026.09.18-1");
    @SuppressWarnings("unchecked")
    List<Map<String, Object>> components = (List<Map<String, Object>>) view.get("components");
    assertThat(components).hasSize(2);

    Map<String, Object> trivy = components.get(0);
    assertThat(trivy.get("name")).isEqualTo("trivy-db");
    assertThat(trivy.get("present")).isEqualTo(true);
    assertThat(trivy.get("dataDate")).isEqualTo("2026-09-18");
    assertThat(((Number) trivy.get("sizeBytes")).longValue()).isGreaterThan(0L);
    assertThat(trivy.get("modifiedAt")).isNotNull();

    Map<String, Object> snapshot = components.get(1);
    assertThat(snapshot.get("present")).isEqualTo(true);
    assertThat(snapshot.get("fileCount")).isNull(); // 单文件不统计文件数
  }

  @Test
  void read_清单声明的库缺失_标记present为false(@TempDir Path tmp) throws IOException {
    Files.writeString(tmp.resolve("manifest.json"), """
        {"packageVersion": "v9", "components": [{"name": "osv-db", "path": "osv"}]}
        """);

    Map<String, Object> view = service.readFrom(tmp);

    @SuppressWarnings("unchecked")
    List<Map<String, Object>> components = (List<Map<String, Object>>) view.get("components");
    assertThat(components.get(0).get("present")).isEqualTo(false);
    assertThat(components.get(0).get("name")).isEqualTo("osv-db");
  }

  @Test
  void read_软链失效_给出软链指向与同级可用版本(@TempDir Path tmp) throws IOException {
    Files.createDirectories(tmp.resolve("2026.09.18-2"));
    Files.writeString(tmp.resolve("2026.09.18-2/manifest.json"), "{\"packageVersion\": \"2026.09.18-2\"}");
    Path current = tmp.resolve("current");
    // 复现现场故障：apply 脚本用绝对路径建链，换容器挂载点后目标就不存在了
    assumeTrue(tryCreateSymlink(current, Path.of("/libpack/2026.09.18-2")),
        "当前文件系统不允许创建软链（Windows 需开发者模式），跳过");

    Map<String, Object> view = service.readFrom(current);

    assertThat(view.get("exists")).isEqualTo(false);
    @SuppressWarnings("unchecked")
    Map<String, Object> diagnosis = (Map<String, Object>) view.get("diagnosis");
    assertThat(diagnosis.get("isSymlink")).isEqualTo(true);
    assertThat(diagnosis.get("exists")).isEqualTo(false);
    // 软链目标在不同平台存法不同（Windows 存反斜杠），断言按 Path 口径比较
    assertThat(Path.of(String.valueOf(diagnosis.get("linkTarget")))).isEqualTo(Path.of("/libpack/2026.09.18-2"));
    assertThat(diagnosis.get("availableVersions")).isEqualTo(List.of("2026.09.18-2"));
    // 提示必须能直接指导动作：链指到哪个不存在的路径、同级的哪一版可以指回去
    assertThat(String.valueOf(view.get("message")))
        .contains(String.valueOf(diagnosis.get("linkTarget")))
        .contains("同级可用版本");
  }

  @Test
  void read_清单文件名不符_提示候选清单文件(@TempDir Path tmp) throws IOException {
    Files.writeString(tmp.resolve("libpack-manifest.json"), "{\"packageVersion\": \"2026.09.18-1\"}");

    Map<String, Object> view = service.readFrom(tmp);

    assertThat(view.get("exists")).isEqualTo(false);
    @SuppressWarnings("unchecked")
    Map<String, Object> diagnosis = (Map<String, Object>) view.get("diagnosis");
    assertThat(diagnosis.get("manifestCandidates")).isEqualTo(List.of("libpack-manifest.json"));
    assertThat(String.valueOf(view.get("message"))).contains("libpack-manifest.json");
  }

  private boolean tryCreateSymlink(Path link, Path target) {
    try {
      Files.createSymbolicLink(link, target);
      return true;
    } catch (IOException | UnsupportedOperationException ex) {
      return false;
    }
  }
}