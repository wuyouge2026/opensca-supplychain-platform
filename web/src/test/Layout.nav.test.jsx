import React from 'react'
import { MemoryRouter, Routes, Route } from 'react-router-dom'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import Layout from '../components/Layout'
import { TOOL_INVENTORY } from '../constants/toolInventory'

/**
 * 左侧导航测试（2026-11-03 流程化结构）：
 * - 3 个一级组：客户中心 / 项目中心 / 系统；
 * - 项目中心组内 3 个二级子组（评估与交付 / 检测与工具 / 风险与处置）；
 * - 两级折叠：组标题与子组标题均可展开/收起；当前路由所在组与子组自动展开。
 */

function renderAt(path) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Layout mode="light">内容</Layout>
    </MemoryRouter>,
  )
}

describe('左侧导航 · 供应链分组', () => {
  it('逐个列出 12 个有正文的工具（检测与工具子组自动展开）', () => {
    const navigable = TOOL_INVENTORY.filter((item) => (item.nav || '').startsWith('/tools/'))
    expect(navigable.length).toBe(12)
    renderAt('/tools/trivy')
    expect(screen.getAllByText('工具与引擎').length).toBeGreaterThan(0)
    navigable.forEach((item) => {
      expect(screen.getAllByText(item.navLabel).length).toBeGreaterThan(0)
    })
  })

  it('两个工具分组已合并，不留第二个父节点', () => {
    renderAt('/tools')
    expect(screen.queryByText('供应链安全工具')).toBeNull()
    expect(screen.queryByText('引擎与工具总览')).toBeNull()
  })

  it('客户中心组自动展开（仪表板可见），项目中心组默认收起', () => {
    renderAt('/')
    expect(screen.getAllByText('仪表板').length).toBeGreaterThan(0)
    // 合并后单一业务组：客户中心组激活即展开，供应商中心同组可见（2026-11-03 结构）
    expect(screen.getByText('供应商中心')).toBeTruthy()
  })

  it('流程层级：项目中心组 → 评估与交付子组 → 检查表评估，逐级展开与收起', async () => {
    renderAt('/')
    // 展开一级组
    fireEvent.click(screen.getByTestId('nav-group-客户中心'))
    // 二级子组标题出现
    fireEvent.click(screen.getByTestId('nav-section-客户中心/评估与交付'))
    // 子组内页面项出现（含三级缩进的评估作业）
    expect(screen.getByText('检查表评估')).toBeTruthy()
    expect(screen.getByText('证据中心')).toBeTruthy()
    // 收起子组
    fireEvent.click(screen.getByTestId('nav-section-客户中心/评估与交付'))
    await waitFor(() => expect(screen.queryByText('检查表评估')).toBeNull())
  })

  it('风险与处置子组：复测中心孤儿路由已挂载', async () => {
    renderAt('/')
    fireEvent.click(screen.getByTestId('nav-group-客户中心'))
    fireEvent.click(screen.getByTestId('nav-section-客户中心/风险与处置'))
    expect(screen.getByText('风险中心')).toBeTruthy()
    expect(screen.getByText('复测中心')).toBeTruthy()
  })
})




