package com.opensca.api.scan;

import com.opensca.api.project.ArtifactHashResolver;
import org.springframework.stereotype.Service;

/**
 * {@link ArtifactHashResolver} 的 scan 侧实现（P1 阶段门禁，2026-12-18）。
 *
 * <p>为什么经接口 + 独立类而不是让 ProjectStageService 直依赖 ScanService：
 * 依赖方向收敛为「project 域声明能力，scan 域实现能力」，scan → project 单向；
 * ProjectStageService 拿到的只是接口，门禁测试用 Mockito 替身即可。
 */
@Service
public class ScanArtifactHashResolver implements ArtifactHashResolver {

  private final ScanService scanService;

  public ScanArtifactHashResolver(ScanService scanService) {
    this.scanService = scanService;
  }

  /** 委托 {@link ScanService#ensureArtifactSha256}：哈希缺失时读对象存储算一次并落库。 */
  @Override
  public String ensureSha256(long scanTaskId) {
    return scanService.ensureArtifactSha256(scanTaskId);
  }
}
