import React from 'react'
import { MemoryRouter } from 'react-router-dom'
import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import ToolInventory from '../pages/ToolInventory'
import {
  BACKEND_ENGINES,
  RESULT_PANELS,
  TOOL_INVENTORY,
  inventoryIssues,
} from '../constants/toolInventory'

/**
 * 引擎与工具总览页。
 *
 * 两个要点：
 *   1. 四处清单的对照列真的渲染出来（后端引擎 / 结果分块 / 独立正文 / 导航）；
 *   2. **对不上的地方必须被列出来**——这类"四处各写一份"的问题最怕被静默吞掉，
 *      页面显式列出来，才会有人去修。
 */
describe('引擎与工具总览', () => {
  it('渲染清单表与四处对照列', () => {
    render(<MemoryRouter><ToolInventory /></MemoryRouter>)
    expect(screen.getByText('引擎与工具总览')).toBeTruthy()
    expect(screen.getByText(`清单（${TOOL_INVENTORY.length} 项）`)).toBeTruthy()
    expect(screen.getByText('后端引擎')).toBeTruthy()
    expect(screen.getByText('结果分块')).toBeTruthy()
    expect(screen.getByText('独立正文')).toBeTruthy()
    expect(screen.getByText('DepReach 可达性分析')).toBeTruthy()
    // L3：原「供应链安全工具」总览页已并入本页，闭环流程图也搬过来了
    expect(screen.getByText('供应链安全闭环')).toBeTruthy()
    expect(screen.getByText('SLSA 溯源留证')).toBeTruthy()
  })

  it('把四处对不上的地方列出来而不是静默吞掉', () => {
    const issues = inventoryIssues()
    // 待办数允许为 0（修完就是 0），但 warn 级必须为 0
    expect(issues.filter((issue) => issue.level === 'warn').length).toBe(0)
    render(<MemoryRouter><ToolInventory /></MemoryRouter>)
    // 0 条时页面展示成功提示，>0 时列清单：两种形态都要能验证
    if (issues.length === 0) {
      expect(screen.getByText('四处清单已完全对齐。')).toBeTruthy()
    } else {
      expect(screen.getByText(`四处对不上的地方（${issues.length} 条待办）`)).toBeTruthy()
    }
    // 本轮已把"产出串与分块 key 对不上"这类显示不一致全部修掉，这里锁住不许回退
    expect(issues.filter((issue) => issue.level === 'warn')).toEqual([])
    // 剩下的应该只是"待补导航入口"这类 info
    // 每条待办都要能落到“哪一处要改”
    issues.forEach((issue) => expect((issue.detail || '').length).toBeGreaterThan(0))
    // 已修：Pipeline 规则那条“声明了却从不出现”的假待办不应再回来
    expect(issues.some((issue) => issue.title.includes('Pipeline 规则'))).toBe(false)
  })

  it('清单自身自洽：key 不重复、后端引擎都有对应条目', () => {
    const keys = TOOL_INVENTORY.map((item) => item.key)
    expect(new Set(keys).size).toBe(keys.length)
    BACKEND_ENGINES.forEach((engine) => {
      expect(TOOL_INVENTORY.some((item) => item.backendEngine === engine)).toBe(true)
    })
    expect(RESULT_PANELS.length).toBe(20)
  })

  it('多引擎合并来源有分块且有人认领（防结果页裸块）', () => {
    // 去重会把多引擎命中的同一条 finding 合并成 A+B 形态 source：库里实测 56 条 osv-scanner+trivy，
    // 若分块清单没声明它，结果页会出现裸块（静态一致性检查也抓不到，因为它只看“声明的 emits”）。
    const sources = RESULT_PANELS.map((panel) => panel.source)
    expect(sources).toContain('osv-scanner+trivy')
    const claimers = TOOL_INVENTORY.filter((item) => (item.panels || []).includes('osv-scanner+trivy'))
    expect(claimers.length).toBeGreaterThan(0)
  })

  it('核心 SCA 不谎报 ready（运行时依赖真实 CLI）', () => {
    // 容器内 opensca-cli 目前是占位 shim，扫描会走 demo 数据并登记降级；
    // 因此页面状态不能写 ready，且必须给出补齐方式。
    const opensca = TOOL_INVENTORY.find((item) => item.key === 'opensca')
    expect(opensca.status).not.toBe('ready')
    expect(opensca.note).toContain('OPENSCA_CLI_PATH')
  })
})