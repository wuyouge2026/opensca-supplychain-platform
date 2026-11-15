import "@testing-library/jest-dom";
import { configure } from "@testing-library/react";

/**
 * 统一放宽 Testing Library 的异步等待窗口。
 *
 * 默认 asyncUtilTimeout = 1000ms：普通 `npx vitest run` 够用，但 `--coverage` 会对全量模块
 * 插桩，首屏渲染明显变慢，用同一断言的用例时好时坏（本地就出现过 3 个同类用例只挂 1 个）。
 * 这类假失败会把真实回归淹掉，所以统一调到 5s；单测本身仍是毫秒级，慢的只是"等 DOM 出现"的上限。
 *
 * 注意：这是等待上限不是 sleep——条件一满足立即返回，不会让用例变慢。
 */
configure({ asyncUtilTimeout: 5000 });
