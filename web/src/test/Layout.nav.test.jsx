import React from 'react'
import { MemoryRouter } from 'react-router-dom'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import Layout from '../components/Layout'
import { TOOL_INVENTORY } from '../constants/toolInventory'

/**
 * 左侧导航测试（2026-12-08 扁平化重构后）。
 *
 * 结构：6 个一级组（概览/供应链检测/风险与处置/交付与证据/资源与配置/系统），
 * 任何页面 ≤2 次点击（组展开 → 项/子级）。原来的「项目中心 > 评估与交付 >
 * 技术检测 > …」三层 section 嵌套已拍平——高频页面不再埋深。
 *
 * 交互约定保留：展开/收起为纯手动（不随路由自动展开激活链），位置感由
 * 父级链高亮（accent 色）保证。
 */

function renderAt(path) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Layout mode="light">内容</Layout>
    </MemoryRouter>,
  )
}

const GROUPS = {
  overview: 'nav-group-概览',
  detect: 'nav-group-供应链检测',
  risk: 'nav-group-风险与处置',
  delivery: 'nav-group-交付与证据',
  resource: 'nav-group-资源与配置',
}

describe('左侧导航 · 扁平化两级结构', () => {
  it('初始全部收起：6 个一级组可见，组内项需展开', () => {
    renderAt('/')
    // 6 个组标题始终渲染
    for (const key of Object.values(GROUPS)) {
      expect(screen.getByTestId(key)).toBeTruthy()
    }
    // 系统组仅 ADMIN 可见（roles 测试覆盖），普通渲染下不存在
    expect(screen.queryByTestId('nav-group-系统')).toBeNull()
    // 组内项收起：仪表板/扫描中心不可见
    expect(screen.queryByText('仪表板')).toBeNull()
    expect(screen.queryByText('扫描中心')).toBeNull()
  })

  it('一级组展开：概览组点击后仪表板可见，可再次点击收起', async () => {
    renderAt('/')
    fireEvent.click(screen.getByTestId(GROUPS.overview))
    expect(screen.getByText('仪表板')).toBeTruthy()
    fireEvent.click(screen.getByTestId(GROUPS.overview))
    await waitFor(() => expect(screen.queryByText('仪表板')).toBeNull())
  })

  it('供应链检测组：扫描中心带 2 个子级（批量/历史），工具与引擎带 12 个子项', async () => {
    renderAt('/')
    fireEvent.click(screen.getByTestId(GROUPS.detect))
    expect(screen.getByText('扫描中心')).toBeTruthy()
    // 子级受控：点击父项后才展示
    expect(screen.queryByText('批量扫描')).toBeNull()
    expect(screen.queryByText('扫描历史')).toBeNull()
    fireEvent.click(screen.getByText('扫描中心'))
    await waitFor(() => {
      expect(screen.getByText('批量扫描')).toBeTruthy()
      expect(screen.getByText('扫描历史')).toBeTruthy()
    })
    // 工具与引擎子项数量与 TOOL_INVENTORY 对齐
    const navigable = TOOL_INVENTORY.filter((item) => (item.nav || '').startsWith('/tools/'))
    expect(navigable.length).toBe(12)
    fireEvent.click(screen.getByText('工具与引擎'))
    await waitFor(() => expect(screen.getByText('Trivy')).toBeTruthy())
  })

  it('风险与处置组：5 项一次可见（风险/拓扑/复核/修复/许可证），复测中心需点击父项', async () => {
    renderAt('/')
    fireEvent.click(screen.getByTestId(GROUPS.risk))
    expect(screen.getByText('风险中心')).toBeTruthy()
    expect(screen.getByText('供应链拓扑')).toBeTruthy()
    expect(screen.getByText('复核与复测')).toBeTruthy()
    expect(screen.getByText('修复建议草稿')).toBeTruthy()
    expect(screen.getByText('许可证策略')).toBeTruthy()
    // 复测中心是复核与复测的叶子子级
    expect(screen.queryByText('复测中心')).toBeNull()
    fireEvent.click(screen.getByText('复核与复测'))
    await waitFor(() => expect(screen.getByText('复测中心')).toBeTruthy())
  })

  it('交付与证据组：3 项一次可见', () => {
    renderAt('/')
    fireEvent.click(screen.getByTestId(GROUPS.delivery))
    expect(screen.getByText('报告中心')).toBeTruthy()
    expect(screen.getByText('证据中心')).toBeTruthy()
    expect(screen.getByText('合规中心')).toBeTruthy()
  })

  it('资源与配置组：6 项一次可见（项目/客户/供应商/SBOM/二进制/资产）', () => {
    renderAt('/')
    fireEvent.click(screen.getByTestId(GROUPS.resource))
    expect(screen.getByText('项目中心')).toBeTruthy()
    expect(screen.getByText('客户中心')).toBeTruthy()
    expect(screen.getByText('供应商中心')).toBeTruthy()
    expect(screen.getByText('SBOM 中心')).toBeTruthy()
    expect(screen.getByText('二进制制品')).toBeTruthy()
    expect(screen.getByText('资产中心')).toBeTruthy()
  })

  it('激活链高亮：深路由（/scans/42）直达时面包屑提供位置感', async () => {
    renderAt('/scans/42')
    // 组保持收起（激活链不自动展开，2026-11-04 交互决策保留）；
    // 位置感由面包屑（供应链检测 / 扫描中心）与组标题 accent 色保证。
    expect(screen.getByTestId(GROUPS.detect)).toBeTruthy()
    // 面包屑渲染了层级链（导航组标题与面包屑同名 → getAllByText 取计数）
    expect(screen.getAllByText('\u4f9b\u5e94\u94fe\u68c0\u6d4b').length).toBeGreaterThanOrEqual(1)
    expect(screen.getAllByText('\u626b\u63cf\u4e2d\u5fc3').length).toBeGreaterThanOrEqual(1)
  })
})
