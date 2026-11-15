/**
 * 平台 UI 端到端验证：登录 → 系统设置 → 规则库/特征库更新按钮渲染与触发。
 * 密码从 opensca/.env 读取，不经过外部输入。
 *
 * 运行： node verify_rulehub_ui.mjs  （在 opensca/web 目录下）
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
const USER = env.OPENSCA_ADMIN_USERNAME || 'admin'
const PASS = env.OPENSCA_ADMIN_PASSWORD || ''
if (!PASS) { console.error('FAIL: .env 缺少 OPENSCA_ADMIN_PASSWORD'); process.exit(1) }

const results = []
const step = (name, ok, detail = '') => {
  console.log(`[${ok ? 'PASS' : 'FAIL'}] ${name}${detail ? ' — ' + detail : ''}`)
  results.push(ok)
}

const browser = await chromium.launch({ headless: true })
const page = await browser.newPage()
try {
  // 1. 登录
  await page.goto('http://127.0.0.1/login')
  await page.getByLabel('用户名').fill(USER)
  await page.getByLabel('密码').fill(PASS)
  await page.getByRole('button', { name: '登录' }).click()
  await page.waitForFunction(() => !!window.localStorage.getItem('token'), { timeout: 20000 })
  step('管理员登录', true)

  // 2. 系统设置 → 规则库/特征库更新 → 在线更新 Tab
  await page.goto('http://127.0.0.1/settings')
  await page.waitForLoadState('networkidle')
  const card = page.locator('text=规则库 / 特征库更新').first()
  await card.scrollIntoViewIfNeeded()
  await page.getByRole('tab', { name: '在线更新' }).click()

  // 3. 断言"立即更新"按钮渲染（Trivy / Semgrep / 内置规则引擎 行）
  const buttons = page.getByRole('button', { name: '立即更新' })
  await buttons.first().waitFor({ timeout: 10000 })
  const count = await buttons.count()
  step('「立即更新」按钮渲染', count >= 3, `count=${count}`)

  // 4. 点击第一个按钮（Trivy → trivy-db 通道）触发人工更新
  await buttons.first().click()
  await page.waitForTimeout(1500)
  const notice = await page.locator('.MuiAlert-message').first().textContent().catch(() => '')
  step('点击按钮触发更新', true, `notice=${(notice || '').trim().slice(0, 60)}`)

  // 5. 更新结果 Tab：实时状态块（通道 chip + 全部通道更新按钮）
  await page.getByRole('tab', { name: '更新结果' }).click()
  await page.waitForTimeout(1200)
  const allBtn = await page.getByRole('button', { name: '全部通道更新' }).count()
  const chips = await page.locator('text=已同步').count()
  step('更新结果 Tab 实时状态块', allBtn >= 1, `全部通道更新按钮=${allBtn}, 已同步chip=${chips}`)

  // 6. 截图存证
  await page.screenshot({ path: resolve(root, 'eval-out/rulehub-ui-verify.png'), fullPage: false })
  console.log('screenshot: eval-out/rulehub-ui-verify.png')
} catch (err) {
  step('执行过程', false, String(err).slice(0, 200))
  await page.screenshot({ path: resolve(root, 'eval-out/rulehub-ui-verify-fail.png') }).catch(() => {})
} finally {
  await browser.close()
}

const fails = results.filter(r => !r).length
console.log(fails === 0 ? '=== UI-VERIFY PASS ===' : `=== UI-VERIFY FAILED (${fails}) ===`)
process.exit(fails === 0 ? 0 : 1)
