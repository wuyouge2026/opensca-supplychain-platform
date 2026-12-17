package com.opensca.api.system;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.opensca.api.auth.AuthService;
import com.opensca.api.common.ForbiddenException;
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
 * AI 模型目录发现（{@code GET /api/system/ai-models}）的行为约束。
 *
 * <p>目标：管理员在「AI 大模型配置」页从**下拉选择**已挂载的模型目录，而不是盲打路径。
 * 关键边界：
 *
 * <ul>
 *   <li>根目录不存在/不可读 → 返回可读的空清单（{@code items:[]}），**绝不 500**——
 *       页面是配置入口，不能因为一个挂载点缺失把整个配置页打挂；</li>
 *   <li>目录资格以 {@code config.json} 为充分标记（HF/BERT 系本地模型目录都有它）；
 *       只有一堆权重文件但没有 config.json 的目录不入选，避免把任意目录当模型推荐；</li>
 *   <li>按名称排序：页面下拉的顺序要稳定，不能依赖文件系统枚举顺序。</li>
 * </ul>
 */
class AiModelDirectoryServiceTest {

  private AiModelDirectoryService service;

  @BeforeEach
  void setUp() {
    service = new AiModelDirectoryService();
    TenantContext.set(new AuthService.SessionUser(1L, "admin", "Administrator", "ADMIN", 0L, 1L));
  }

  @AfterEach
  void tearDown() {
    TenantContext.clear();
  }

  @Test
  void list_根目录不存在_返回空清单不抛错(@TempDir Path tmp) {
    Path missing = tmp.resolve("no-such-models-root");

    Map<String, Object> view = service.listFrom(missing);

    assertThat(view.get("root")).isEqualTo(missing.toString());
    assertThat((List<?>) view.get("items")).isEmpty();
  }

  @Test
  void list_根路径是文件_按空清单处理(@TempDir Path tmp) throws IOException {
    Path notADir = tmp.resolve("a-file");
    Files.writeString(notADir, "not a directory");

    Map<String, Object> view = service.listFrom(notADir);

    assertThat((List<?>) view.get("items")).isEmpty();
  }

  @Test
  void list_含config_json的子目录入选并给出体积(@TempDir Path tmp) throws IOException {
    Path model = tmp.resolve("chinese-roberta-wwm-ext");
    Files.createDirectories(model);
    Files.writeString(model.resolve("config.json"), "{}");
    Files.writeString(model.resolve("pytorch_model.bin"), "weights-bytes");

    Map<String, Object> view = service.listFrom(tmp);

    List<Map<String, Object>> items = itemsOf(view);
    assertThat(items).hasSize(1);
    Map<String, Object> item = items.get(0);
    assertThat(item.get("name")).isEqualTo("chinese-roberta-wwm-ext");
    assertThat(item.get("path")).isEqualTo(model.toString());
    assertThat(item.get("hasConfig")).isEqualTo(true);
    assertThat((Long) item.get("sizeBytes")).isGreaterThan(0L);
  }

  @Test
  void list_没有config_json的目录不入选(@TempDir Path tmp) throws IOException {
    Path weightsOnly = tmp.resolve("weights-only");
    Files.createDirectories(weightsOnly);
    Files.writeString(weightsOnly.resolve("pytorch_model.bin"), "weights");
    Path looseFile = tmp.resolve("loose.txt");
    Files.writeString(looseFile, "root-level file must be ignored");

    Map<String, Object> view = service.listFrom(tmp);

    assertThat(itemsOf(view)).isEmpty();
  }

  @Test
  void list_多个模型目录按名称排序(@TempDir Path tmp) throws IOException {
    Path fine = tmp.resolve("fine-tuned");
    Files.createDirectories(fine);
    Files.writeString(fine.resolve("config.json"), "{}");
    Path base = tmp.resolve("chinese-roberta-wwm-ext");
    Files.createDirectories(base);
    Files.writeString(base.resolve("config.json"), "{}");
    Path alpha = tmp.resolve("alpha-model");
    Files.createDirectories(alpha);
    Files.writeString(alpha.resolve("config.json"), "{}");

    Map<String, Object> view = service.listFrom(tmp);

    assertThat(itemsOf(view).stream().map(item -> item.get("name")).toList())
        .containsExactly("alpha-model", "chinese-roberta-wwm-ext", "fine-tuned");
  }

  @Test
  void list_非管理员_拒绝() {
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
