import React from 'react'
import { MemoryRouter } from 'react-router-dom'
import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import Layout from '../components/Layout'
import { TOOL_INVENTORY } from '../constants/toolInventory'

/**
 * 左侧导航：供应链分组下的工具入口。
 *
 * 原先分两组挂（「引擎与工具总览」7 项 + 「供应链安全工具」5 项），但两组工具零重叠、
 * 并集正好是"有正文"的那 12 个，已合并成一组「工具与引擎」——这两条断言就是守它。
 */
describe('左侧导航 · 供应链分组', () => {
  it('逐个列出 12 个有正文的工具（5 项平台能力 + 7 个引擎/检测）', () => {
    const navigable = TOOL_INVENTORY.filter((item) => (item.nav || '').startsWith('/tools/'))
    expect(navigable.length).toBe(12)
    render(
      <MemoryRouter initialEntries={['/tools']}>
        <Layout mode="light">内容</Layout>
      </MemoryRouter>
    )
    expect(screen.getAllByText('工具与引擎').length).toBeGreaterThan(0)
    // 清单里挂了 /tools/<key> 的，导航里必须都能看见（挂了却没渲染 = 白挂）
    navigable.forEach((item) => {
      expect(screen.getAllByText(item.navLabel).length).toBeGreaterThan(0)
    })
  })

  it('两个工具分组已合并，不留第二个父节点', () => {
    render(
      <MemoryRouter initialEntries={['/']}>
        <Layout mode="light">内容</Layout>
      </MemoryRouter>
    )
    expect(screen.queryByText('供应链安全工具')).toBeNull()
    expect(screen.queryByText('引擎与工具总览')).toBeNull()
    // 供应链分组本身还在（供应商中心等）
    expect(screen.getAllByText('供应商中心').length).toBeGreaterThan(0)
  })
})
