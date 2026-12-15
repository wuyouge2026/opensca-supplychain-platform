import React from "react";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { BrowserRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, it, expect, vi } from "vitest";
import Login from "../pages/Login";

// Mock useNavigate
const mockNavigate = vi.fn();
vi.mock("react-router-dom", async () => {
  const actual = await vi.importActual("react-router-dom");
  return {
    ...actual,
    useNavigate: () => mockNavigate,
  };
});

// 登录接口：写会话缓存的行为要被锁定（角色集合是后续判权的唯一来源）
const { loginMock } = vi.hoisted(() => ({ loginMock: vi.fn() }));
vi.mock("../api/client", () => ({ login: loginMock }));

function renderLogin() {
  return render(
    <BrowserRouter>
      <Login />
    </BrowserRouter>
  );
}

function submit(username, password) {
  fireEvent.change(screen.getByLabelText("用户名"), { target: { value: username } });
  fireEvent.change(screen.getByLabelText("密码"), { target: { value: password } });
  fireEvent.click(screen.getByRole("button", { name: "登录" }));
}

function storedUser() {
  return JSON.parse(window.localStorage.getItem("user") || "null");
}

beforeEach(() => {
  window.localStorage.clear();
  loginMock.mockReset();
  mockNavigate.mockClear();
});

afterEach(() => {
  window.localStorage.clear();
});

describe("Login Page", () => {
  it("renders login form correctly", () => {
    renderLogin();

    // Check if key elements are rendered
    expect(screen.getByText(/登录|login/i)).toBeTruthy();
  });

  it("has username and password fields", () => {
    renderLogin();

    // Check for input fields (by type or placeholder)
    const inputs = screen.getAllByRole("textbox");
    expect(inputs.length).toBeGreaterThanOrEqual(1);
  });
});

/**
 * C5 / R24：登录响应同时带 `role`（主角色，只展示）与 `roles`（集合，判权用）。
 * 会话缓存必须把集合一起写下来，否则刷新后导航/客户门只能靠主角色猜——
 * 那正是这次迁移要消灭的写法。
 */
describe("Login · 会话缓存写入角色集合", () => {
  it("后端下发 roles 时按集合原样缓存（双角色保留两者）", async () => {
    loginMock.mockResolvedValue({
      token: "t-1",
      user: { username: "admin", role: "ADMIN", roles: ["USER", "ADMIN"], displayName: "管理员" },
    });

    renderLogin();
    submit("admin", "password123");

    await waitFor(() => expect(storedUser()).toBeTruthy());
    expect(storedUser()).toMatchObject({
      username: "admin",
      role: "ADMIN",
      roles: ["USER", "ADMIN"],
      displayName: "管理员",
    });
    expect(mockNavigate).toHaveBeenCalled();
  });

  it("旧后端只回单值 role 时也落成集合（避免缓存成空集合）", async () => {
    loginMock.mockResolvedValue({
      token: "t-2",
      user: { username: "legacy", role: "ADMIN", displayName: "老账号" },
    });

    renderLogin();
    submit("legacy", "password123");

    await waitFor(() => expect(storedUser()).toBeTruthy());
    expect(storedUser().roles).toEqual(["ADMIN"]);
  });

  it("客户门户账号（CUSTOMER 且非 ADMIN）登录后跳到 /portal", async () => {
    loginMock.mockResolvedValue({
      token: "t-3",
      user: { username: "cust", role: "CUSTOMER", roles: ["CUSTOMER"], displayName: "客户员工" },
    });

    renderLogin();
    submit("cust", "password123");

    await waitFor(() => expect(mockNavigate).toHaveBeenCalledWith("/portal", { replace: true }));
    expect(storedUser().roles).toEqual(["CUSTOMER"]);
  });

  it("CUSTOMER+USER 双角色仍按门户账号跳转 /portal（与后端拦截器同口径）", async () => {
    loginMock.mockResolvedValue({
      token: "t-4",
      user: { username: "cust2", role: "CUSTOMER", roles: ["CUSTOMER", "USER"], displayName: "客户兼业务" },
    });

    renderLogin();
    submit("cust2", "password123");

    await waitFor(() => expect(mockNavigate).toHaveBeenCalledWith("/portal", { replace: true }));
  });
});
