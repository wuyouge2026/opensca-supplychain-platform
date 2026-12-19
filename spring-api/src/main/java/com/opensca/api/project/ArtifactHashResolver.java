package com.opensca.api.project;

/**
 * 制品 SHA-256 惰性补算入口（阶段 7「可信验证」门禁专用，2026-12-18 P1）。
 *
 * <p>为什么不直接依赖 ScanService：ProjectStageService 若直依赖 ScanService，会在
 * 「阶段门禁 → 扫描服务」方向拉紧装配环（scan 侧也引用 project 域类型）；这里只声明
 * 阶段层需要的最小能力——把指定扫描任务的制品哈希算出来并落库——实现侧由 scan 包的
 * 适配器承担（经 ObjectProvider 延迟解析，进一步避开启动期装配环）。
 */
public interface ArtifactHashResolver {

  /**
   * 计算并留档指定扫描任务的制品 SHA-256。
   *
   * <p>哈希缺失（历史行）时读对象存储流式算一次、落库、返回；对象已被生命周期策略回收
   * 或计算失败时返回 null——阶段 7 门禁据此给可读文案（重新上传制品或等待补算），
   * 绝不伪造哈希。
   *
   * @param scanTaskId 扫描任务 ID
   * @return 64 位十六进制 SHA-256；任务不存在 / 无上传制品 / 对象缺失 / 计算失败时 null
   */
  String ensureSha256(long scanTaskId);
}
