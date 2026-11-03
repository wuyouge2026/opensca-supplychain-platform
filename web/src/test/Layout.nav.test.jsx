import React from 'react'
import { MemoryRouter } from 'react-router-dom'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import Layout from '../components/Layout'
import { TOOL_INVENTORY } from '../constants/toolInventory'

/**
 * 左侧导航测试（2026-11-03 三级嵌套流程结构）：
 * - 客户中心（唯一业务一级组）
 *   ├ 仪表板 / 企业仪表盘 / 项目中心
 *   └ ▸ 评估与交付（二级子组）
 *       ├ 检查表评估 / 合规中心 / 许可证策略 / 报告中心 / 证据中心
 *       └ ▸ 检测与工具（三级子组）：扫描中心（▸批量·历史）/ 工具与引擎（▸12）
 *       └ ▸ 风险与处置（三级子组）：风险中心 / 拓扑 / 复核复测（▸复测）/ 修复草稿
 * - 系统（AI 配置 / 审计中心 / 系统设置）
 * 两级以上折叠；当前路由所在整条链自动展开。
 */

function renderAt(path) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Layout mode="light">内容</Layout>
    </MemoryRouter>,
  )
}

describe('左侧导航 · 供应链分组', () => {
  it('逐个列出 12 个有正文的工具（检测与工具三级子组自动展开）', () => {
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

  it('客户中心组自动展开（仪表板可见），无独立的“项目中心”一级组', () => {
    renderAt('/')
    expect(screen.getAllByText('仪表板').length).toBeGreaterThan(0)
    expect(screen.queryByTestId('nav-group-项目中心')).toBeNull()
  })

  it('三级流程层级：评估与交付 → 检测与工具 → 扫描中心/工具与引擎，逐级展开与收起', async () => {
    renderAt('/')
    // 展开一级组 → 二级子组 → 三级子组
    fireEvent.click(screen.getByTestId('nav-group-客户中心'))
    fireEvent.click(screen.getByTestId('nav-section-客户中心/评估与交付'))
    expect(screen.getByText('检查表评估')).toBeTruthy()
    fireEvent.click(screen.getByTestId('nav-section-客户中心/评估与交付/检测与工具'))
    expect(screen.getByText('扫描中心')).toBeTruthy()
    expect(screen.getByText('工具与引擎')).toBeTruthy()
    // 收起三级子组
    fireEvent.click(screen.getByTestId('nav-section-客户中心/评估与交付/检测与工具'))
    await waitFor(() => expect(screen.queryByText('扫描中心')).toBeNull())
  })

  it('风险与处置三级子组：风险中心与复测中心（孤儿路由已挂载）', async () => {
    renderAt('/')
    fireEvent.click(screen.getByTestId('nav-group-客户中心'))
    fireEvent.click(screen.getByTestId('nav-section-客户中心/评估与交付'))
    fireEvent.click(screen.getByTestId('nav-section-客户中心/评估与交付/风险与处置'))
    expect(screen.getByText('风险中心')).toBeTruthy()
    expect(screen.getByText('复测中心')).toBeTruthy()
  })

  it('供应商/SBOM/二进制/资产 为客户中心组内对象页（评估与交付之外）', async () => {
    renderAt('/')
    fireEvent.click(screen.getByTestId('nav-group-客户中心'))
    expect(screen.getByText('供应商中心')).toBeTruthy()
    expect(screen.getByText('SBOM 中心')).toBeTruthy()
    expect(screen.getByText('二进制制品')).toBeTruthy()
    expect(screen.getByText('资产中心')).toBeTruthy()
    // 它们不属于评估与交付子组——子组未展开时也可见
    expect(screen.queryByTestId('nav-section-客户中心/评估与交付')).toBeTruthy()
  })
})
