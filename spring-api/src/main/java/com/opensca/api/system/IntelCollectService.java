package com.opensca.api.system;

import com.opensca.api.audit.AuditService;
import com.opensca.api.common.StateConflictException;
import com.opensca.api.scanner.ScannerBusinessClient;
import jakarta.annotation.PreDestroy;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

/**
 * 漏洞情报的手动采集触发（2026-12-13）。
 *
 * <p>为什么是**异步**而不是同步转发：扫描服务侧的 {@code /intel/collect} 会同步跑完
 * 采集→匹配→生成发现→推送通知，外网情报源响应时间不可控，很容易超过 RestClient 的
 * 120 秒读超时；同步转发会让用户看到一个「超时失败」但其实采集还在跑的结果。
 * 因此这里只负责「触发」并立刻返回，进度由前端轮询 {@link #status()}。
 *
 * <p>并发保护：定时任务（beat）与本接口可能同时触发，扫描服务侧没有幂等锁，
 * 重复触发会造成重复采集与重复发现。用 {@link AtomicBoolean} 加单线程池把它串行化
 * ——第二个请求直接收到「正在采集」而不是排队堆积。
 */
@Service
public class IntelCollectService {

  private static final Logger log = LoggerFactory.getLogger(IntelCollectService.class);

  private final ScannerBusinessClient scanner;
  private final AuditService auditService;
  private final AtomicBoolean running = new AtomicBoolean(false);
  private final ExecutorService worker =
      Executors.newSingleThreadExecutor(r -> {
        Thread thread = new Thread(r, "intel-collect");
        thread.setDaemon(true);
        return thread;
      });

  /** 最近一次触发的结果（未触发过时为空）。 */
  private volatile Map<String, Object> lastRun = Map.of();

  public IntelCollectService(ScannerBusinessClient scanner, AuditService auditService) {
    this.scanner = scanner;
    this.auditService = auditService;
  }

  @PreDestroy
  void shutdown() {
    worker.shutdownNow();
  }

  /** 是否正在采集。 */
  public boolean isRunning() {
    return running.get();
  }

  /** 最近一次结果（含 running 标记，方便前端只读一个接口）。 */
  public Map<String, Object> status() {
    Map<String, Object> body = new LinkedHashMap<>(lastRun);
    body.put("running", running.get());
    return body;
  }

  /**
   * 触发一次采集（立即返回）。
   *
   * @throws StateConflictException 已有采集在进行中（返回 409，不是 400：不是参数错，
   *     而是「当前状态不允许」）
   */
  public Map<String, Object> trigger() {
    if (!running.compareAndSet(false, true)) {
      throw new StateConflictException("已有情报采集任务在进行中，请等待本次完成后再触发");
    }
    String startedAt = Instant.now().toString();
    lastRun = Map.of("startedAt", startedAt, "running", true);
    worker.submit(() -> runOnce(startedAt));
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("triggered", true);
    body.put("startedAt", startedAt);
    body.put("message", "已触发情报采集；完成后刷新查看最后采集时间");
    return body;
  }

  private void runOnce(String startedAt) {
    Map<String, Object> record = new LinkedHashMap<>();
    record.put("startedAt", startedAt);
    try {
      Map<String, Object> result = scanner.postMap("/intel/collect", Map.of());
      record.put("ok", true);
      record.put("result", result == null ? Map.of() : result);
      log.info("手动情报采集完成: {}", result);
      auditService.record("system", "TRIGGER_INTEL_COLLECT", "intel", "manual",
          Map.of("startedAt", startedAt, "result", String.valueOf(result)));
    } catch (RuntimeException e) {
      // 采集失败要留下可读原因：用户点过一次，不能静默
      String reason = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
      record.put("ok", false);
      record.put("error", reason);
      log.warn("手动情报采集失败: {}", reason);
      auditService.record("system", "TRIGGER_INTEL_COLLECT_FAILED", "intel", "manual",
          Map.of("startedAt", startedAt, "error", reason));
    } finally {
      record.put("finishedAt", Instant.now().toString());
      record.put("running", false);
      lastRun = record;
      running.set(false);
    }
  }
}
