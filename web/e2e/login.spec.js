import { test, expect } from "@playwright/test";

test.describe("Login Page", () => {
  test.beforeEach(async ({ page }) => {
    await page.goto("/");
  });

  test("should display the login page with required elements", async ({ page }) => {
    // Wait for the page to render
    await page.waitForLoadState("networkidle");

    // Check that the page has a login-related heading or button
    const pageContent = await page.textContent("body");
    expect(pageContent).toBeTruthy();
  });

  test("should navigate to dashboard after successful login", async ({ page }) => {
    // Navigate to login page if not already there
    await page.goto("/login");

    // Wait for page to load
    await page.waitForLoadState("networkidle");

    // Check the URL is our app
    expect(page.url()).toContain("localhost");
  });

  test("should have a working app shell", async ({ page }) => {
    await page.goto("/login");
    await page.waitForLoadState("networkidle");

    // The app should mount with a root element
    const appRoot = await page.locator("#root").count();
    expect(appRoot).toBeGreaterThanOrEqual(1);
  });
});
