import React from 'react'
import { MemoryRouter } from 'react-router-dom'
import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import Layout from '../components/Layout'
import { SUPPLY_TOOLS } from '../constants/supplyTools'
import { TOOL_INVENTORY } from '../constants/toolInventory'

/**
 * 左侧导航：供应链分组下的 5 项供应链安全能力。
 *
 * 为什么要断言：这 5 项能力原先只藏在一个总览页后面，导航里看不见。
 * 现在要求"在导航里分别体现"，所以把清单逐个走一遍——加一项能力却忘了挂导航，这里会红。
 */
describe('左侧导航 · 供应链分组', () => {
  it('逐个列出 5 项供应链安全能力', () => {
    render(
      <MemoryRouter initialEntries={['/supply-tools']}>
        <Layout mode="light">内容</Layout>
      </MemoryRouter>
    )
    // 分组标题与总览入口
    expect(screen.getAllByText('供应链').length).toBeGreaterThan(0)
    expect(screen.getAllByText('供应链安全工具').length).toBeGreaterThan(0)
    // 5 项能力各自的导航项
    SUPPLY_TOOLS.forEach((tool) => {
      expect(screen.getAllByText(tool.navLabel).length).toBeGreaterThan(0)
    })
  })

  it('工具总览不再挂在"管理"分组下重复出现', () => {
    render(
      <MemoryRouter initialEntries={['/']}>
        <Layout mode="light">内容</Layout>
      </MemoryRouter>
    )
    // 只应有一处（供应链分组里的那个总览入口），管理分组下不再重复挂一遍
    expect(screen.getAllByText('供应链安全工具').length).toBe(1)
  })
})

describe('左侧导航 · 引擎与工具总览', () => {
  it('有运维正文的工具各自一个入口', async () => {
    const navigable = TOOL_INVENTORY.filter((item) => (item.nav || '').startsWith('/tools/'))
    expect(navigable.length).toBeGreaterThan(0)
    render(
      <MemoryRouter initialEntries={['/tools']}>
        <Layout mode="light">内容</Layout>
      </MemoryRouter>
    )
    // 清单里挂了 /tools/<key> 的，导航里必须都能看见（挂了却没渲染 = 白挂）
    navigable.forEach((item) => {
      expect(screen.getAllByText(item.navLabel).length).toBeGreaterThan(0)
    })
  })
})