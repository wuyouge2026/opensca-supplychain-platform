import React from "react";
import { render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { describe, it, expect, beforeEach } from "vitest";
import App from "../App";

/**
 * 整页挂载测试。
 *
 * 为什么必须有：页面组件单测（如 Login.test.jsx）只渲染单个组件，**永远不会执行 App 的
 * 顶层 hooks 与路由树**，因此像「用了 useEffect 但忘记 import」这类缺陷能通过构建、通过
 * 组件单测，却在浏览器里直接抛未捕获异常导致整页空白。本用例把 App 真正挂载一次，
 * 用最小的成本锁死这一类回归。
 */
describe("App mount", () => {
  beforeEach(() => {
    localStorage.clear();
  });

  it("mounts without crashing and shows the login form for anonymous users", async () => {
    render(
      <MemoryRouter initialEntries={["/"]}>
        <App />
      </MemoryRouter>
    );

    await waitFor(
      () => {
        expect(screen.getByText(/登录|login/i)).toBeTruthy();
      },
      { timeout: 5000 }
    );
  });

  it("renders into the root container (no blank page)", async () => {
    const { container } = render(
      <MemoryRouter initialEntries={["/"]}>
        <App />
      </MemoryRouter>
    );

    await waitFor(
      () => {
        expect(container.innerHTML.length).toBeGreaterThan(100);
      },
      { timeout: 5000 }
    );
  });
});
