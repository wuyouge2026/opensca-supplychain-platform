package com.opensca.api.system;

import com.opensca.api.security.AdminGuard;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

/**
 * AI 模型目录发现（{@code GET /api/system/ai-models}）。
 *
 * <p>为什么要有这个接口：{@code ai_model_path} 一直是手打的容器内绝对路径，管理员看不到
 * 容器里实际挂载了哪些模型目录，拼错一个字母要到扫描失败才被发现。这里扫描模型根目录
 * （{@code OPENSCA_AI_MODELS_ROOT}，缺省 {@code /models}），把「含 config.json 的子目录」
 * 作为可选清单下发，前端渲染成 freeSolo 下拉——既能选，也保留手动输入新路径的能力。
 *
 * <p>安全口径：只读列举固定根的一层子目录，不跟随符号链接内容、不读取模型文件本体；
 * 仅管理员可见（与 AI 配置其它接口同一判权族，{@link AdminGuard}）。
 *
 * <p>容错：根目录不存在/不可读 → {@code items:[]} 的可读空状态，绝不 500——
 * 挂载点缺失是部署常态，不能让配置页白屏。
 */
@Service
public class AiModelDirectoryService {

  private static final Logger log = LoggerFactory.getLogger(AiModelDirectoryService.class);

  /** 容器内模型根目录（bind mount 挂载点）；可用环境变量覆盖。 */
  static final String DEFAULT_ROOT = "/models";

  /** 模型目录的充分标记：HF/BERT 系本地模型目录都有 config.json。 */
  private static final String CONFIG_MARKER = "config.json";

  /**
   * 读取模型目录清单（仅管理员）。
   *
   * @return {@code {root, items:[{name, path, hasConfig, sizeBytes}]}}，items 按名称排序
   */
  public Map<String, Object> read() {
    AdminGuard.requireAdmin();
    return listFrom(Path.of(System.getenv().getOrDefault("OPENSCA_AI_MODELS_ROOT", DEFAULT_ROOT)));
  }

  /**
   * 列举指定根目录下的模型目录（管理员校验已在 {@link #read()} 完成；包级可见便于测试注入临时目录）。
   *
   * @param root 模型根目录（可能不存在）
   * @return 视图；根缺失时 items 为空清单
   */
  Map<String, Object> listFrom(Path root) {
    Map<String, Object> view = new LinkedHashMap<>();
    view.put("root", root.toString());
    List<Map<String, Object>> items = new ArrayList<>();
    if (Files.isDirectory(root)) {
      try (Stream<Path> children = Files.list(root)) {
        children.filter(Files::isDirectory).forEach(dir -> {
          // 资格判定只看 config.json 这一个标记；权重文件体积大且名字不固定，
          // 拿它当标记会把任意装过权重的目录都推荐出来
          if (!Files.isRegularFile(dir.resolve(CONFIG_MARKER))) {
            return;
          }
          Map<String, Object> item = new LinkedHashMap<>();
          item.put("name", dir.getFileName().toString());
          item.put("path", dir.toString());
          item.put("hasConfig", true);
          item.put("sizeBytes", directorySize(dir));
          items.add(item);
        });
      } catch (IOException ex) {
        // 枚举失败按空清单降级（挂载点抖动不该把配置页打挂），留下可排查日志
        log.warn("列举模型目录失败 {}: {}", root, ex.getMessage());
      }
    }
    items.sort(Comparator.comparing(item -> String.valueOf(item.get("name"))));
    view.put("items", items);
    return view;
  }

  /** 递归统计目录内文件总字节数；任何读取失败都按 0 处理（体积是参考信息，不是资格条件）。 */
  private long directorySize(Path dir) {
    try (Stream<Path> walk = Files.walk(dir)) {
      return walk.filter(Files::isRegularFile).mapToLong(this::safeSize).sum();
    } catch (IOException ex) {
      return 0L;
    }
  }

  private long safeSize(Path path) {
    try {
      return Files.size(path);
    } catch (IOException ex) {
      return 0L;
    }
  }
}
