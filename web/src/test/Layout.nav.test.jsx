import React from 'react'
import { MemoryRouter } from 'react-router-dom'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import Layout from '../components/Layout'
import { TOOL_INVENTORY } from '../constants/toolInventory'

/**
 * 左侧导航测试（2026-12-08 按评估业务流重排）。
 *
 * 业务流：客户与项目（建档）→ 资产梳理 → 技术检测 → 管理检测 → 风险处置 →
 * 报告交付，外加常驻「总览」（仪表板）与「系统」（ADMIN）。8 个一级组、
 * 层级一律 2 层，任何页面 ≤2 次点击。
 *
 * 交互约定保留：展开/收起为纯手动（不随路由自动展开激活链），位置感由
 * 面包屑 + 组标题 accent 色保证。
 */

function renderAt(path) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Layout mode="light">内容</Layout>
    </MemoryRouter>,
  )
}

const GROUPS = {
  overview: 'nav-group-总览',
  customer: 'nav-group-客户与项目',
  asset: 'nav-group-资产梳理',
  detect: 'nav-group-技术检测',
  manage: 'nav-group-管理检测',
  risk: 'nav-group-风险处置',
  report: 'nav-group-报告交付',
}

describe('左侧导航 · 评估业务流分组', () => {
  it('初始全部收起：8 个一级组可见，组内项需展开', () => {
    renderAt('/')
    for (const key of Object.values(GROUPS)) {
      expect(screen.getByTestId(key)).toBeTruthy()
    }
    // 系统组仅 ADMIN 可见（roles 测试覆盖），普通渲染下不存在
    expect(screen.queryByTestId('nav-group-系统')).toBeNull()
    // 组内项收起
    expect(screen.queryByText('客户中心')).toBeNull()
    expect(screen.queryByText('扫描中心')).toBeNull()
  })

  it('客户与项目组（建档起点）：客户/项目/供应商 3 项', () => {
    renderAt('/')
    fireEvent.click(screen.getByTestId(GROUPS.customer))
    expect(screen.getByText('客户中心')).toBeTruthy()
    expect(screen.getByText('项目中心')).toBeTruthy()
    expect(screen.getByText('供应商中心')).toBeTruthy()
  })

  it('资产梳理组：资产中心/SBOM/二进制制品 3 项', () => {
    renderAt('/')
    fireEvent.click(screen.getByTestId(GROUPS.asset))
    expect(screen.getByText('资产中心')).toBeTruthy()
    expect(screen.getByText('SBOM 中心')).toBeTruthy()
    expect(screen.getByText('二进制制品')).toBeTruthy()
  })

  it('技术检测组：扫描中心带 2 子级（批量/历史），工具与引擎带 12 个子项', async () => {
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

  it('管理检测组：检查表评估(带评估作业)/许可证策略/合规中心', async () => {
    renderAt('/')
    fireEvent.click(screen.getByTestId(GROUPS.manage))
    expect(screen.getByText('检查表评估')).toBeTruthy()
    expect(screen.getByText('许可证策略')).toBeTruthy()
    expect(screen.getByText('合规中心')).toBeTruthy()
    fireEvent.click(screen.getByText('检查表评估'))
    await waitFor(() => expect(screen.getByText('评估作业')).toBeTruthy())
  })

  it('风险处置组：5 项一次可见，复测中心需点击父项', async () => {
    renderAt('/')
    fireEvent.click(screen.getByTestId(GROUPS.risk))
    expect(screen.getByText('风险中心')).toBeTruthy()
    expect(screen.getByText('供应链拓扑')).toBeTruthy()
    expect(screen.getByText('复核与复测')).toBeTruthy()
    expect(screen.getByText('修复建议草稿')).toBeTruthy()
    fireEvent.click(screen.getByText('复核与复测'))
    await waitFor(() => expect(screen.getByText('复测中心')).toBeTruthy())
  })

  it('报告交付组：报告中心/证据中心 2 项', () => {
    renderAt('/')
    fireEvent.click(screen.getByTestId(GROUPS.report))
    expect(screen.getByText('报告中心')).toBeTruthy()
    expect(screen.getByText('证据中心')).toBeTruthy()
  })

  it('总览组：仪表板 1 项', () => {
    renderAt('/')
    fireEvent.click(screen.getByTestId(GROUPS.overview))
    expect(screen.getByText('仪表板')).toBeTruthy()
  })

  it('组顺序：总览置顶，其后按 建档→资产→技术检测→管理检测→风险→报告，系统殿后', () => {
    renderAt('/')
    // DOM 顺序校验：组标题 data-testid 在文档中的出现次序即导航顺序。
    // 总览（仪表板=登录落地页）2026-12-09 起移到第一位（导航位置惯例）。
    const ids = Object.values(GROUPS).map((key) => screen.getByTestId(key))
    for (let i = 1; i < ids.length; i++) {
      // compareDocumentPosition: FOLLOWING(4) 表示后者在前者之后
      const before = ids[i - 1].compareDocumentPosition(ids[i])
      expect(before & window.Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    }
  })

  it('深路由直达：/scans/42 时面包屑提供位置感（技术检测 / 扫描中心）', async () => {
    renderAt('/scans/42')
    expect(screen.getByTestId(GROUPS.detect)).toBeTruthy()
    // 面包屑渲染层级链（getAllByText：导航组标题与面包屑同名 → 计数断言）
    expect(screen.getAllByText('\u6280\u672f\u68c0\u6d4b').length).toBeGreaterThanOrEqual(1)
    expect(screen.getAllByText('\u626b\u63cf\u4e2d\u5fc3').length).toBeGreaterThanOrEqual(1)
  })
})
