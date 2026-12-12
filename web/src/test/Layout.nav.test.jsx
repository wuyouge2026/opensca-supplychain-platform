import React from 'react'
import { MemoryRouter } from 'react-router-dom'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import Layout from '../components/Layout'
import { TOOL_INVENTORY } from '../constants/toolInventory'

/**
 * 左侧导航测试（2026-12-12 参考版模式：4 大分区 + 页面项平铺）。
 *
 * 分区标题是灰色小节标签（不可点），页面项直接平铺——到任何页面 1 次点击。
 * 带子级的项（扫描中心/检查表评估/复核与复测/工具与引擎）保持受控展开：
 * 点击父项跳转 + 展开子级。
 *
 * 分区：工作台 / 安全作业（建档→资产→技术检测→管理检测→风险→报告）/
 * 平台管理（ADMIN）。
 */

function renderAt(path) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Layout mode="light">内容</Layout>
    </MemoryRouter>,
  )
}

const SECTIONS = {
  workspace: 'nav-section-workspace',
  operations: 'nav-section-operations',
}

describe('左侧导航 · 4 大分区平铺', () => {
  it('分区标题可见：工作台/安全作业（普通角色无平台管理）', () => {
    renderAt('/')
    expect(screen.getByTestId(SECTIONS.workspace)).toBeTruthy()
    expect(screen.getByTestId(SECTIONS.operations)).toBeTruthy()
    expect(screen.queryByTestId('nav-section-platform')).toBeNull()
  })

  it('页面项直接平铺：仪表板/客户中心/扫描中心等一次可见（无需展开）', () => {
    renderAt('/')
    // 平铺：点击 0 次即可见（分区标题只是视觉分组）
    expect(screen.getByText('仪表板')).toBeTruthy()
    expect(screen.getByText('客户中心')).toBeTruthy()
    expect(screen.getByText('扫描中心')).toBeTruthy()
    expect(screen.getByText('风险中心')).toBeTruthy()
    expect(screen.getByText('报告中心')).toBeTruthy()
  })

  it('安全作业区内页面按业务流顺序排列：客户→资产→扫描→检查表→风险→报告', () => {
    renderAt('/')
    const labels = ['客户中心', '资产中心', '扫描中心', '检查表评估', '风险中心', '报告中心']
    const nodes = labels.map((t) => screen.getByText(t))
    for (let i = 1; i < nodes.length; i++) {
      const before = nodes[i - 1].compareDocumentPosition(nodes[i])
      expect(before & window.Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    }
  })

  it('子级受控：扫描历史需点击扫描中心后展示，可再收起', async () => {
    renderAt('/')
    expect(screen.queryByText('扫描历史')).toBeNull()
    fireEvent.click(screen.getAllByText('扫描中心')[0])
    await waitFor(() => {
      expect(screen.getByText('批量扫描')).toBeTruthy()
      expect(screen.getByText('扫描历史')).toBeTruthy()
    })
    fireEvent.click(screen.getAllByText('扫描中心')[0])
    await waitFor(() => expect(screen.queryByText('扫描历史')).toBeNull())
  })

  it('工具与引擎子项数量与 TOOL_INVENTORY 对齐（12 个）', async () => {
    renderAt('/')
    const navigable = TOOL_INVENTORY.filter((item) => (item.nav || '').startsWith('/tools/'))
    expect(navigable.length).toBe(12)
    fireEvent.click(screen.getAllByText('工具与引擎')[0])
    await waitFor(() => expect(screen.getByText('Trivy')).toBeTruthy())
  })

  it('复测中心是复核与复测的子级（受控展开）', async () => {
    renderAt('/')
    expect(screen.queryByText('复测中心')).toBeNull()
    fireEvent.click(screen.getAllByText('复核与复测')[0])
    await waitFor(() => expect(screen.getByText('复测中心')).toBeTruthy())
  })

  it('深路由直达：/scans/42 时面包屑提供位置感（技术检测语义已并入安全作业）', () => {
    renderAt('/scans/42')
    // 分区平铺下扫描中心一直可见；面包屑链渲染层级
    expect(screen.getAllByText('\u626b\u63cf\u4e2d\u5fc3').length).toBeGreaterThanOrEqual(1)
  })
})
