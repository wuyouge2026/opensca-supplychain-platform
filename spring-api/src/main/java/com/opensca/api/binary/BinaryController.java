package com.opensca.api.binary;

import com.opensca.api.permission.RequirePermission;
import java.util.List;
import java.util.Map;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

/**
 * 二进制制品接口（单一前门架构）。
 *
 * <p>用户鉴权由 {@code AuthInterceptor} 统一完成；大小校验、项目归属判定与对扫描服务的
 * 流式转发见 {@link BinaryService}。
 */
@RestController
@RequestMapping("/api/binary")
public class BinaryController {

  private final BinaryService binaryService;

  public BinaryController(BinaryService binaryService) {
    this.binaryService = binaryService;
  }

  /**
   * 上传二进制制品进行分析。
   *
   * @param file 上传文件（表单字段 {@code file}）
   * @param projectId 关联项目 id（可选）
   * @return 分析结果
   */
  @PostMapping("/upload")
  @RequirePermission("binary:upload")
  public Map<String, Object> upload(
      @RequestParam("file") MultipartFile file,
      @RequestParam(value = "project_id", required = false) String projectId) {
    return binaryService.upload(file, projectId);
  }

  /** 当前租户的二进制分析历史（刷新页面后仍可查看）。 */
  @GetMapping
  public List<Map<String, Object>> list(
      @RequestParam(value = "limit", required = false, defaultValue = "50") int limit) {
    return binaryService.list(limit);
  }

  @GetMapping("/{binaryId}")
  public Map<String, Object> get(@PathVariable String binaryId) {
    return binaryService.get(binaryId);
  }

  @DeleteMapping("/{binaryId}")
  @RequirePermission("binary:upload")
  public Map<String, Object> delete(@PathVariable String binaryId) {
    binaryService.delete(binaryId);
    return Map.of("status", "ok", "binaryId", binaryId);
  }
}
