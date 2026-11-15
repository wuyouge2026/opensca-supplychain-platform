/**
 * 快速验证：前端建议提问已切换到场景化提示词库（渲染条数 + 换一批轮换）。
 */
import { chromium } from 'playwright'
import { readFileSync } from 'node:fs'
import { resolve, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const env = {}
for (const line of readFileSync(resolve(root, '.env'), 'utf-8').split(/\r?\n/)) {
  const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*)\s*$/)
  if (m && !line.trim().startsWith('#')) env[m[1]] = m[2]
}
const browser = await chromium.launch({ headless: true })
const page = await browser.newPage()
await page.goto('http://127.0.0.1/login', { waitUntil: 'domcontentloaded', timeout: 60000 })
await page.waitForTimeout(3000)
await page.getByLabel('用户名').fill(env.OPENSCA_ADMIN_USERNAME || 'admin')
await page.getByLabel('密码').fill(env.OPENSCA_ADMIN_PASSWORD || '')
await page.getByRole('button', { name: '登录' }).click()
await page.waitForFunction(() => !!window.localStorage.getItem('token'), { timeout: 20000 })
await page.goto('http://127.0.0.1/', { waitUntil: 'domcontentloaded', timeout: 60000 })
await page.waitForTimeout(3000)
await page.locator('[aria-label="copilot-open"]').click()
const panel = page.locator('[aria-label="copilot-panel"]')
await panel.waitFor({ timeout: 8000 })
await page.waitForTimeout(1500)
const chips = panel.locator('.MuiChip-root')
const n = await chips.count()
console.log('建议提问条数:', n)
for (let i = 0; i < n; i++) {
  console.log('  ', i + 1 + '.', (await chips.nth(i).textContent()).trim())
}
await page.locator('[aria-label="copilot-prompts-refresh"]').click()
await page.waitForTimeout(600)
const firstAfter = (await chips.first().textContent()).trim()
console.log('换一批后第一条:', firstAfter)
await browser.close()
