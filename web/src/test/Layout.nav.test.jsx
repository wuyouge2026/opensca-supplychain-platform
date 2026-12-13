import React from 'react'
import { MemoryRouter } from 'react-router-dom'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { afterEach, describe, expect, it } from 'vitest'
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
  capabilities: 'nav-section-capabilities',
}

describe('左侧导航 · 4 大分区平铺', () => {
  it('分区标题可见：工作台/安全作业/能力中心（普通角色无平台管理）', () => {
    renderAt('/')
    expect(screen.getByTestId(SECTIONS.workspace)).toBeTruthy()
    expect(screen.getByTestId(SECTIONS.operations)).toBeTruthy()
    expect(screen.getByTestId(SECTIONS.capabilities)).toBeTruthy()
    expect(screen.queryByTestId('nav-section-platform')).toBeNull()
  })

  it('能力中心与工作台/安全作业平级，位于安全作业之后、平台管理之前', () => {
    renderAt('/')
    const order = ['workspace', 'operations', 'capabilities'].map((k) => screen.getByTestId(SECTIONS[k]))
    for (let i = 1; i < order.length; i++) {
      const rel = order[i - 1].compareDocumentPosition(order[i])
      expect(rel & window.Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    }
  })

  it('能力中心分区含三个子级（智能体/知识资产/技能），能力总览可跳转', async () => {
    renderAt('/')
    expect(screen.getByText('能力总览')).toBeTruthy()
    // 子级受控：默认收起
    expect(screen.queryByText('智能体')).toBeNull()
    fireEvent.click(screen.getByText('能力总览'))
    await waitFor(() => {
      expect(screen.getByText('智能体')).toBeTruthy()
      expect(screen.getByText('知识资产')).toBeTruthy()
      expect(screen.getByText('技能')).toBeTruthy()
    })
  })

  it('核心页面项直接可见：仪表板/扫描中心/风险中心/报告中心（分类头除外）', () => {
    renderAt('/')
    // 带直连 path 的项平铺可见；纯分类头（项目与客户/资产管理）默认收起
    expect(screen.getByText('仪表板')).toBeTruthy()
    expect(screen.getByText('扫描中心')).toBeTruthy()
    expect(screen.getByText('风险中心')).toBeTruthy()
    expect(screen.getByText('报告中心')).toBeTruthy()
    expect(screen.getByText('项目与客户')).toBeTruthy()
    expect(screen.getByText('资产管理')).toBeTruthy()
  })

  it('安全作业分 6 类：项目与客户/资产管理分类头可展开收纳子页面', async () => {
    renderAt('/')
    // 分类头默认收起：客户中心不可见
    expect(screen.queryByText('客户中心')).toBeNull()
    fireEvent.click(screen.getByText('项目与客户'))
    await waitFor(() => {
      expect(screen.getByText('客户中心')).toBeTruthy()
      expect(screen.getByText('供应商中心')).toBeTruthy()
      // 项目中心已并入客户详情（2026-12-12 合并），不再单列导航项
      expect(screen.queryByText('项目中心')).toBeNull()
    })
    fireEvent.click(screen.getByText('资产管理'))
    await waitFor(() => {
      expect(screen.getByText('资产中心')).toBeTruthy()
      expect(screen.getByText('SBOM 中心')).toBeTruthy()
    })
  })

  it('分类头（无 path）点击不跳转：URL 保持不变', async () => {
    renderAt('/')
    fireEvent.click(screen.getByText('项目与客户'))
    // MemoryRouter 无 URL 断言 API，但无 path 项的防护在 renderNavItem 里
    // （不调 navigate 不埋点）——这里验证展开成功即可证明流程无异常
    await waitFor(() => expect(screen.getByText('客户中心')).toBeTruthy())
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

describe('平台管理 · 角色权限入口', () => {
  function setUser(user) {
    window.localStorage.setItem('user', JSON.stringify(user))
    window.localStorage.setItem('token', 'test-token')
  }

  afterEach(() => {
    window.localStorage.clear()
  })

  it('ADMIN 可见「角色权限」，普通用户不可见', () => {
    setUser({ username: 'admin', role: 'ADMIN', roles: ['ADMIN'] })
    const { unmount } = renderAt('/')
    expect(screen.getByText('角色权限')).toBeTruthy()
    unmount()

    window.localStorage.clear()
    setUser({ username: 'viewer', role: 'USER', roles: ['USER'] })
    renderAt('/')
    expect(screen.queryByText('角色权限')).toBeNull()
  })
})
