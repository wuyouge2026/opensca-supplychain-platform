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
const errors = []
page.on('console', msg => { if (msg.type() === 'error') errors.push(msg.text().slice(0, 200)) })
page.on('pageerror', err => errors.push('PAGEERROR: ' + String(err).slice(0, 300)))
await page.goto('http://127.0.0.1/login')
await page.getByLabel('用户名').fill(env.OPENSCA_ADMIN_USERNAME || 'admin')
await page.getByLabel('密码').fill(env.OPENSCA_ADMIN_PASSWORD || '')
await page.getByRole('button', { name: '登录' }).click()
await page.waitForFunction(() => !!window.localStorage.getItem('token'), { timeout: 20000 })
await page.goto('http://127.0.0.1/')
await page.waitForLoadState('networkidle')
await page.locator('[aria-label="copilot-open"]').click()
const panel = page.locator('[aria-label="copilot-panel"]')
await panel.waitFor({ timeout: 5000 })
await page.waitForTimeout(2000)
const text = await panel.innerText()
console.log('panel text (前 400):')
console.log(text.slice(0, 400).replace(/\n/g, ' | '))
console.log('chip count:', await panel.locator('button.MuiChip-root').count())
console.log('console errors:', JSON.stringify(errors.slice(-4)))
await page.screenshot({ path: 'eval-out/diag-copilot.png' })
await browser.close()
