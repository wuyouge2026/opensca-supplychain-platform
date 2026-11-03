import React from 'react'
import { MemoryRouter } from 'react-router-dom'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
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
      <MemoryRouter initialEntries={['/tools']}>
        <Layout mode="light">内容</Layout>
      </MemoryRouter>
    )
    expect(screen.queryByText('供应链安全工具')).toBeNull()
    expect(screen.queryByText('引擎与工具总览')).toBeNull()
  })

  it('分组默认收起，点击组标题展开/收起下一级；当前路由所在组自动展开', async () => {
    render(
      <MemoryRouter initialEntries={['/']}>
        <Layout mode="light">内容</Layout>
      </MemoryRouter>
    )
    // 当前路由（/）所在组「总览」自动展开
    expect(screen.getAllByText('仪表板').length).toBeGreaterThan(0)
    // 非激活组默认收起：菜单项不在 DOM
    expect(screen.queryByText('供应商中心')).toBeNull()
    // 点击组标题 → 展开下一级
    fireEvent.click(screen.getByText('对象与资产'))
    expect(screen.getByText('供应商中心')).toBeTruthy()
    // 再次点击 → 收起（MUI Collapse 过渡结束后 unmountOnExit 卸载子项）
    fireEvent.click(screen.getByText('对象与资产'))
    await waitFor(() => expect(screen.queryByText('供应商中心')).toBeNull())
  })
})
