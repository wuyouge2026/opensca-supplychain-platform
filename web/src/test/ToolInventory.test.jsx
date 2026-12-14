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
    expect(issues.length).toBeGreaterThan(0)
    render(<MemoryRouter><ToolInventory /></MemoryRouter>)
    expect(screen.getByText(`四处对不上的地方（${issues.length} 条待办）`)).toBeTruthy()
    // 产出串与分块 key 对不上的显示不一致已全部修掉。唯一允许的 warn 是 guarddog：
    // 它在 scanner 的 supported_engines 里声明、却从未接入编排（GuardDogEngine 没有调用方，
    // 实测 finding.source='guarddog' 为 0 条），所以在清单里 status=pending、panels=[]，
    // 总览页据此如实报「后端引擎 guarddog 没有结果分块」。这是**已知且真实**的差异，
    // 不是回退；将来真把它接上（或从 supported_engines 移除）时这条断言要一起更新。
    // 本轮已把"产出串与分块 key 对不上"这类显示不一致全部修掉，这里锁住不许回退
    expect(issues.filter((issue) => issue.level === 'warn')).toEqual([])
    // 剩下的应该只是"待补导航入口"这类 info
    expect(issues.some((issue) => issue.level === 'info')).toBe(true)
  })

  it('清单自身自洽：key 不重复、后端引擎都有对应条目', () => {
    const keys = TOOL_INVENTORY.map((item) => item.key)
    expect(new Set(keys).size).toBe(keys.length)
    BACKEND_ENGINES.forEach((engine) => {
      expect(TOOL_INVENTORY.some((item) => item.backendEngine === engine)).toBe(true)
    })
    expect(RESULT_PANELS.length).toBe(19)
  })
})