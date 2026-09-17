package com.opensca.api;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication
// 定时任务仅用于跨租户的后台清理（如 AI Copilot 过期会话），不承载任何请求级业务逻辑
@EnableScheduling
public class OpenScaSpringApiApplication {
  public static void main(String[] args) {
    SpringApplication.run(OpenScaSpringApiApplication.class, args);
  }
}