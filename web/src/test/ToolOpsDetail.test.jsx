import React from 'react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import ToolOpsDetail from '../pages/ToolOpsDetail'
import { TOOL_INVENTORY } from '../constants/toolInventory'
import { findToolOps } from '../constants/toolOps'

/**
 * 单工具运维正文页（来源 / 在线更新 / 离线包）。
 *
 * 重点：导航里给每个工具挂的入口，必须真能打开自己的正文——所以把清单里
 * 所有指向 /tools/<key> 的条目逐个走一遍路由，防止"点了却提示没有正文"。
 */
const renderAt = (path) => render(
  <MemoryRouter initialEntries={[path]}>
    <Routes>
      <Route path="/tools" element={<ToolOpsDetail />} />
      <Route path="/tools/:toolKey" element={<ToolOpsDetail />} />
    </Routes>
  </MemoryRouter>
)

describe('单工具正文', () => {
  it('渲染目标、当前状态、在线更新与离线包四段', () => {
    renderAt('/tools/trivy')
    expect(screen.getByText('Trivy 漏洞扫描')).toBeTruthy()
    expect(screen.getByText('目标')).toBeTruthy()
    expect(screen.getByText('当前状态')).toBeTruthy()
    expect(screen.getByText('在线更新')).toBeTruthy()
    expect(screen.getByText('离线包（断网环境）')).toBeTruthy()
    expect(screen.getByText('返回引擎与工具总览')).toBeTruthy()
  })

  it('导航里挂的每个工具入口都能打开自己的正文', () => {
    const navigable = TOOL_INVENTORY.filter((item) => (item.nav || '').startsWith('/tools/'))
    expect(navigable.length).toBeGreaterThan(0)
    navigable.forEach((item) => {
      const view = renderAt(item.nav)
      expect(screen.queryByText(/没有名为/)).toBeNull()
      view.unmount()
    })
  })

  it('未知 key 给可读提示而不是空白页', () => {
    renderAt('/tools/not-a-tool')
    expect(screen.getByText(/没有名为/)).toBeTruthy()
  })

  it('运维正文与清单的 key 能对上（含历史别名）', () => {
    // osv→osvscanner、slsa→provenance、builtin→builtin-rules 这三处差异靠别名解析
    expect(findToolOps('osvscanner')?.key).toBe('osv')
    expect(findToolOps('provenance')?.key).toBe('slsa')
    expect(findToolOps('builtin-rules')?.key).toBe('builtin')
    expect(findToolOps('trivy')?.key).toBe('trivy')
  })
})
