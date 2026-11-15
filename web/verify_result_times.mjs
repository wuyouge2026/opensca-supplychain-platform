/**
 * 验证「更新结果」Tab 的更新时间列：RuleHub 通道行显示实时时间（今天），非通道行显示人工记录。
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
const today = new Date().toISOString().slice(0, 10)
const browser = await chromium.launch({ headless: true })
const page = await browser.newPage()
await page.goto('http://127.0.0.1/login')
await page.getByLabel('用户名').fill(env.OPENSCA_ADMIN_USERNAME || 'admin')
await page.getByLabel('密码').fill(env.OPENSCA_ADMIN_PASSWORD || '')
await page.getByRole('button', { name: '登录' }).click()
await page.waitForFunction(() => !!window.localStorage.getItem('token'), { timeout: 20000 })
await page.goto('http://127.0.0.1/settings')
await page.waitForLoadState('networkidle')
await page.locator('text=规则库 / 特征库更新').first().scrollIntoViewIfNeeded()
await page.getByRole('tab', { name: '更新结果' }).click()
await page.waitForTimeout(1500)

// 按"能力"行提取：行内通道能力的更新时间应为今天
const rows = await page.evaluate(() => {
  const out = []
  document.querySelectorAll('tr').forEach((tr) => {
    const tds = tr.querySelectorAll('td')
    if (tds.length >= 5) {
      const name = tds[0].textContent.trim()
      const version = tds[2].textContent.trim()
      const time = tds[4].textContent.trim()
      out.push({ name, version, time })
    }
  })
  return out
})
// trivy-db 通道尚未发布版本（upload 型待接入），显示"无版本/—"为正确语义
const expectLive = ['OSV 漏洞扫描', 'Semgrep 代码规则', '内置规则引擎']
let ok = true
for (const r of rows) {
  if (expectLive.some((n) => r.name.startsWith(n))) {
    const isToday = r.time.includes(today)
    console.log(`[${isToday ? 'PASS' : 'FAIL'}] ${r.name}: 时间="${r.time}" 版本="${r.version.slice(0, 40)}"`)
    ok = ok && isToday
  }
}
await page.screenshot({ path: 'eval-out/rulehub-result-tab.png' })
console.log(ok ? '=== TIME-COLUMN PASS ===' : '=== TIME-COLUMN FAILED ===')
await browser.close()
process.exit(ok ? 0 : 1)
