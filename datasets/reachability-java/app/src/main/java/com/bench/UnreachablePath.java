package com.bench;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * 基准用例 2（期望：unreachable）。
 *
 * 同样依赖 log4j 2.14.1（存在 CVE-2021-44228），但日志消息全部为编译期常量，
 * 无任何外部可控输入进入 lookup 求值 —— 漏洞代码路径不可达。
 * 这是"有漏洞 ≠ 可利用"的对照样本，用于校验可达性分析能削减误报。
 */
public class UnreachablePath {

  private static final Logger LOG = LogManager.getLogger(UnreachablePath.class);

  public void heartbeat() {
    LOG.info("heartbeat ok");
    LOG.debug("const={} static-str", 42);
  }
}
