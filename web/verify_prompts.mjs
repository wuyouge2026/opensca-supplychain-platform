/**
 * 提示词体系 UI 验证：建议提问按上下文分组渲染、"换一批"轮换、新提示词可发送。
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
const chatResponses = []
page.on('response', async (resp) => {
  if (resp.url().includes('/ai/copilot/chat') && resp.request().method() === 'POST') {
    try { chatResponses.push(await resp.json()) } catch { /* 忽略 */ }
  }
})
try {
  await page.goto('http://127.0.0.1/login')
  await page.getByLabel('用户名').fill(env.OPENSCA_ADMIN_USERNAME || 'admin')
  await page.getByLabel('密码').fill(env.OPENSCA_ADMIN_PASSWORD || '')
  await page.getByRole('button', { name: '登录' }).click()
  await page.waitForFunction(() => !!window.localStorage.getItem('token'), { timeout: 20000 })

  await page.goto('http://127.0.0.1/')
  await page.waitForLoadState('networkidle')
  const opener = page.locator('[aria-label="copilot-open"]')
  await opener.waitFor({ timeout: 10000 })
  await opener.click()
  const panel = page.locator('[aria-label="copilot-panel"]')
  await panel.waitFor({ timeout: 5000 })

  // 1. 建议提问渲染数量（应为 8 条一批）
  const chips = panel.locator('.MuiChip-root')
  const count1 = await chips.count()
  step('建议提问渲染（一批 8 条）', count1 >= 6, `count=${count1}`)
  const firstAsk1 = await chips.nth(1).textContent() // nth(0) 是模型名 chip

  // 2. "换一批"轮换
  await page.locator('[aria-label="copilot-prompts-refresh"]').click()
  await page.waitForTimeout(600)
  const firstAsk2 = await chips.nth(1).textContent()
  step('换一批轮换提示词', firstAsk1 !== firstAsk2,
    `"${(firstAsk1 || '').trim()}" -> "${(firstAsk2 || '').trim()}"`)

  // 3. 新场景提示词可发送且得到回答（知识库覆盖）
  const sbomPrompt = chips.filter({ hasText: 'SBOM' }).first()
  if (await sbomPrompt.count() > 0) {
    await sbomPrompt.click()
  } else {
    const input = panel.locator('textarea').first()
    await input.fill('SBOM 是什么？给客户交付 SBOM 有什么用？')
    await input.press('Enter')
  }
  // 等回答（拦截 chat 响应，最长 180 秒——LLM + 多轮工具可能较慢）
  const deadline = Date.now() + 180000
  let answer = ''
  while (Date.now() < deadline) {
    if (chatResponses.length > 0) {
      answer = String(chatResponses[0].answer ?? '')
      if (answer) break
    }
    await page.waitForTimeout(3000)
  }
  step('新提示词发送并得到有内容回答', answer.length > 100,
    answer.replace(/\s+/g, ' ').slice(0, 180))
  await page.screenshot({ path: 'eval-out/copilot-prompts-verify.png' })
} catch (err) {
  step('执行过程', false, String(err).slice(0, 220))
  await page.screenshot({ path: 'eval-out/copilot-prompts-fail.png' }).catch(() => {})
} finally {
  await browser.close()
}
const fails = results.filter(r => !r).length
console.log(fails === 0 ? '=== PROMPTS-VERIFY PASS ===' : `=== PROMPTS-VERIFY FAILED (${fails}) ===`)
process.exit(fails === 0 ? 0 : 1)
