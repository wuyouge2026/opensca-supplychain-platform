import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  test: {
    globals: true,
    environment: "jsdom",
    setupFiles: ["./src/test/setup.js"],
    include: ["src/**/*.{test,spec}.{js,jsx}"],
    // 默认 5s 对这套组件测试太紧：全量并行跑时，重页面（RiskCenter/SystemSetting/
    // ModelManagement 等）会因 CPU 争抢偶发超时，且每次失败的文件集合都不一样
    // （单跑必过）——这是假失败，会把真实回归淹掉。
    // 若调到 15s 后仍随机失败，应查内存/定时器泄漏，不要继续无脑加大。
    testTimeout: 15000,
    hookTimeout: 15000,
    coverage: {
      reporter: ["text", "json", "html"],
      // 阈值 = 当前实测值略降（2026-11-15 实测 52.2/44.1/41.6/54.4），只作**防回退棘轮**。
      // 想提高就先把测试补上再抬阈值；不要为了过门而调低。
      thresholds: {
        statements: 50,
        branches: 42,
        functions: 40,
        lines: 52,
      },
      include: ["src/**/*.{js,jsx}"],
      exclude: [
        "src/test/**",
        "src/mock/**",
        "src/main.jsx",
      ],
    },
  },
});
