/**
 * Copilot 端到端验证 v2：拦截 /api/ai/copilot/chat 响应体，断言最终回答基于真实项目数据。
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
// 捕获 copilot chat 响应（服务端完成全部工具轮次后返回最终 answer）
const chatResponses = []
page.on('response', async (resp) => {
  if (resp.url().includes('/ai/copilot/chat') && resp.request().method() === 'POST') {
    try {
      chatResponses.push(await resp.json())
    } catch { /* 忽略解析失败 */ }
  }
})
try {
  await page.goto('http://127.0.0.1/login')
  await page.getByLabel('用户名').fill(env.OPENSCA_ADMIN_USERNAME || 'admin')
  await page.getByLabel('密码').fill(env.OPENSCA_ADMIN_PASSWORD || '')
  await page.getByRole('button', { name: '登录' }).click()
  await page.waitForFunction(() => !!window.localStorage.getItem('token'), { timeout: 20000 })
  step('管理员登录', true)

  await page.goto('http://127.0.0.1/')
  await page.waitForLoadState('networkidle')
  const opener = page.locator('[aria-label="copilot-open"]')
  await opener.waitFor({ timeout: 10000 })
  await opener.click()
  const panel = page.locator('[aria-label="copilot-panel"]')
  await panel.waitFor({ timeout: 5000 })
  step('打开 AI 助手抽屉', true)

  const input = panel.locator('textarea').first()
  await input.fill('解释：ft-01-React前端供应链')
  await input.press('Enter')
  step('发送问题（等待 LLM + 工具轮次完成）', true)

  // 等待 chat 响应（最长 150 秒）
  const deadline = Date.now() + 150000
  let answer = ''
  let trace = []
  while (Date.now() < deadline) {
    await page.waitForTimeout(3000)
    if (chatResponses.length > 0) {
      const body = chatResponses[0]
      answer = String(body.answer ?? body.data?.answer ?? '')
      trace = body.trace || body.data?.trace || []
      if (answer) break
    }
  }
  step('获得 Copilot 最终回答', Boolean(answer),
    `回答长度=${answer.length} 工具轨迹=${JSON.stringify(trace).slice(0, 150)}`)

  // 判定标准：回答主体必须引用真实数据（projectId / 编号 / 发现计数），
  // 允许 LLM 在结尾如实补充数据边界说明（那是设计要求，不算失败）
  const referencesProject = (answer.includes('ft-01') || answer.includes('React'))
    && (answer.includes('projectId') || answer.includes('发现') || answer.includes('编号'))
  const hasSubstance = answer.length > 200
  const onlyApology = !answer.includes('projectId') && !answer.includes('发现')
    && answer.includes('数据不足')
  step('回答基于真实项目数据（projectId/编号/风险计数）', hasSubstance && referencesProject
    && !onlyApology, `长度=${answer.length}`)
  step('回答引用了项目内容', referencesProject, answer.replace(/\s+/g, ' ').slice(0, 260))
  await page.screenshot({ path: 'eval-out/copilot-verify.png' })
} catch (err) {
  step('执行过程', false, String(err).slice(0, 220))
  await page.screenshot({ path: 'eval-out/copilot-verify-fail.png' }).catch(() => {})
} finally {
  await browser.close()
}
const fails = results.filter(r => !r).length
console.log(fails === 0 ? '=== COPILOT-VERIFY PASS ===' : `=== COPILOT-VERIFY FAILED (${fails}) ===`)
process.exit(fails === 0 ? 0 : 1)
