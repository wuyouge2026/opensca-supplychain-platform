/**
 * 页面级提示词验证：访问不同功能页面打开 Copilot，建议提问应随页面变化。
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
const results = []
const step = (name, ok, detail = '') => {
  console.log(`[${ok ? 'PASS' : 'FAIL'}] ${name}${detail ? ' — ' + detail : ''}`)
  results.push(ok)
}

const browser = await chromium.launch({ headless: true })
const page = await browser.newPage()
await page.goto('http://127.0.0.1/login', { waitUntil: 'domcontentloaded', timeout: 60000 })
await page.waitForTimeout(2500)
await page.getByLabel('用户名').fill(env.OPENSCA_ADMIN_USERNAME || 'admin')
await page.getByLabel('密码').fill(env.OPENSCA_ADMIN_PASSWORD || '')
await page.getByRole('button', { name: '登录' }).click()
await page.waitForFunction(() => !!window.localStorage.getItem('token'), { timeout: 20000 })

const checkPage = async (path, expectKeywords, label) => {
  await page.goto(`http://127.0.0.1${path}`, { waitUntil: 'domcontentloaded', timeout: 60000 })
  await page.waitForTimeout(2500)
  const openBtn = page.locator('[aria-label="copilot-open"]')
  if (await openBtn.count() === 0) { step(`${label} 抽屉入口`, false, '无入口'); return }
  await openBtn.click()
  const panel = page.locator('[aria-label="copilot-panel"]')
  await panel.waitFor({ timeout: 8000 })
  await page.waitForTimeout(1200)
  const text = await panel.innerText()
  await page.locator('[aria-label="copilot-close"]').click().catch(() => {})
  const hit = expectKeywords.filter((k) => text.includes(k))
  step(`${label} 页面组提示词`, hit.length >= 1, `命中: ${hit.join('/')}`)
}

// 风险中心（页面组 risks）
await checkPage('/risks', ['KEV', 'EPSS', '确认、误报'], '风险中心')
// SBOM 中心
await checkPage('/sbom', ['CycloneDX', 'Dependency-Track'], 'SBOM 中心')
// 合规中心
await checkPage('/compliance', ['等保', '否决门'], '合规中心')
// 检查表评估
await checkPage('/checklist/assessments', ['机器判定', '覆盖率', '材料缺口'], '检查表评估')
// 报告中心
await checkPage('/reports', ['8 页', '执行摘要', '证据包'], '报告中心')
// 工具与引擎
await checkPage('/tools', ['内置规则引擎', '可达性', '恶意包检测'], '工具与引擎')

await browser.close()
const fails = results.filter(r => !r).length
console.log(fails === 0 ? '=== PAGE-PROMPTS PASS ===' : `=== PAGE-PROMPTS FAILED (${fails}) ===`)
process.exit(fails === 0 ? 0 : 1)
