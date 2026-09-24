// 复现「引擎与工具总览」页的四处一致性检查结果（与页面同一份数据/同一函数）。
// 用法：node scripts/qa/inventory-issues.mjs  （在 opensca/ 下执行）
import {
  TOOL_INVENTORY, RESULT_PANELS, BACKEND_ENGINES, inventoryIssues,
} from '../../web/src/constants/toolInventory.js'

const issues = inventoryIssues()
const claimed = new Set(TOOL_INVENTORY.flatMap((i) => i.panels || []))
const panelSources = new Set(RESULT_PANELS.map((p) => p.source))

console.log(`工具条目=${TOOL_INVENTORY.length} 结果分块=${RESULT_PANELS.length} 后端引擎=${BACKEND_ENGINES.length}`)
console.log(`一致性条目：warn=${issues.filter((i) => i.level === 'warn').length} info=${issues.filter((i) => i.level === 'info').length}`)
console.log('\n=== 全部条目（页面上"对不上"的清单） ===')
issues.forEach((it, idx) => console.log(`${idx + 1}. [${it.level}] ${it.title}\n   ${it.detail}`))

console.log('\n=== 明细：被检查的四个来源 ===')
console.log('后端引擎 BACKEND_ENGINES:', BACKEND_ENGINES.join(', '))
console.log('分块来源 RESULT_PANELS:', RESULT_PANELS.map((p) => `${p.source}(${p.label})`).join(', '))
console.log('\n| 工具 | backendEngine | emits | panels | nav | status | docs |')
console.log('|---|---|---|---|---|---|---|')
for (const i of TOOL_INVENTORY) {
  console.log(`| ${i.name} | ${i.backendEngine ?? '-'} | ${(i.emits || []).join('/') || '-'} | ${(i.panels || []).join('/') || '-'} | ${i.nav || '-'} | ${i.status || '-'} | ${(i.docs || []).join('/') || '-'} |`)
}

console.log('\n=== 交叉核对（用于给修复建议定位） ===')
for (const e of BACKEND_ENGINES) {
  const owner = TOOL_INVENTORY.find((i) => i.backendEngine === e)
  console.log(`引擎 ${e}: 归属=${owner ? owner.name : '（无）'} 分块=${owner ? (owner.panels || []).join('/') || '（无）' : '-'}`)
}
for (const p of RESULT_PANELS) {
  const owners = TOOL_INVENTORY.filter((i) => (i.panels || []).includes(p.source)).map((i) => i.name)
  if (!owners.length) console.log(`分块 ${p.source}(${p.label}): 无人认领；claimed=${claimed.has(p.source)} panelSources命中=${panelSources.has(p.source)}`)
}
