package com.bench;

import javax.servlet.http.HttpServletRequest;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * 基准用例 1（期望：reachable）。
 *
 * 外部可控输入（HTTP 头）未经净化直接进入日志消息 —— 在 log4j 2.14.1
 * 默认启用 message lookup 的配置下，攻击者可用 ${jndi:ldap://...} 触发
 * CVE-2021-44228 的 JNDI 远程加载路径。
 */
public class ReachablePath {

  private static final Logger LOG = LogManager.getLogger(ReachablePath.class);

  public void handle(HttpServletRequest request) {
    String userAgent = request.getHeader("User-Agent");
    // 污点传播：request header → 字符串拼接 → 日志消息（lookup 求值）
    LOG.info("User-Agent: {}", userAgent);
  }
}
