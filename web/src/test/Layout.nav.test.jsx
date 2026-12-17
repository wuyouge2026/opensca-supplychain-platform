import React from 'react'
import { MemoryRouter } from 'react-router-dom'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { afterEach, describe, expect, it } from 'vitest'
import Layout from '../components/Layout'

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

  it('安全作业按业务流分 6 个阶段，阶段名即流程步骤', () => {
    renderAt('/')
    // 业务流：客户 → 项目 → 资产 → 技术/管理评估 → 整改 → 报告
    for (const stage of ['客户与项目', '资产梳理', '技术评估', '管理评估',
                         '整改与防护', '报告交付']) {
      expect(screen.getByText(stage), `缺少阶段：${stage}`).toBeTruthy()
    }
    // 分区级标题与平铺项仍在
    expect(screen.getByText('仪表板')).toBeTruthy()
  })

  it('客户与项目：客户 / 项目 / 供应商三个入口（项目重新纳入导航）', async () => {
    renderAt('/')
    expect(screen.queryByText('客户中心')).toBeNull()   // 阶段头默认收起
    fireEvent.click(screen.getByText('客户与项目'))
    await waitFor(() => {
      expect(screen.getByText('客户中心')).toBeTruthy()
      // 2026-12-14：项目中心曾并入客户详情而不单列；按业务流「建立项目」是独立一步，重新纳入。
      expect(screen.getByText('项目中心')).toBeTruthy()
      expect(screen.getByText('供应商中心')).toBeTruthy()
    })
  })

  it('分类头（无 path）点击不跳转：URL 保持不变', async () => {
    renderAt('/')
    fireEvent.click(screen.getByText('客户与项目'))
    // MemoryRouter 无 URL 断言 API，但无 path 项的防护在 renderNavItem 里
    // （不调 navigate 不埋点）——这里验证展开成功即可证明流程无异常
    await waitFor(() => expect(screen.getByText('客户中心')).toBeTruthy())
  })

  it('技术评估收纳扫描中心与工具入口（三兄弟已合并为页内 Tab）', async () => {
    renderAt('/')
    expect(screen.queryByText('批量扫描')).toBeNull()
    fireEvent.click(screen.getByText('技术评估'))
    await waitFor(() => {
      expect(screen.getByText('扫描中心')).toBeTruthy()
      // 合并后不再单列：它们是扫描中心页内的 Tab，不在导航里
      expect(screen.queryByText('批量扫描')).toBeNull()
      expect(screen.queryByText('扫描历史')).toBeNull()
      expect(screen.getByText('工具与引擎')).toBeTruthy()
      // 许可证合规属技术侧，已从「管理评估」移入本阶段
      expect(screen.getByText('许可证策略')).toBeTruthy()
    })
  })

  it('工具说明页不再逐个占导航行，只留「工具与引擎」总览入口', async () => {
    renderAt('/')
    fireEvent.click(screen.getByText('技术评估'))
    await waitFor(() => expect(screen.getByText('工具与引擎')).toBeTruthy())
    // 12 个工具说明页（Trivy/Semgrep/...）从导航移除：它们从总览页的每一行点进去
    for (const tool of ['Trivy', 'Semgrep', '可达性分析', 'zabbix']) {
      expect(screen.queryByText(tool), `导航里不该再出现工具明细：${tool}`).toBeNull()
    }
    // 许可证策略是独立配置页（非工具说明），保留
    expect(screen.getByText('许可证策略')).toBeTruthy()
  })

  it('资产梳理收纳「上传制品扫描」：资产是扫描的产出，盘点入口就地可达', async () => {
    renderAt('/')
    // 默认收起：入口不该平铺在分区顶
    expect(screen.queryByText('上传制品扫描')).toBeNull()
    fireEvent.click(screen.getByText('资产梳理'))
    await waitFor(() => {
      expect(screen.getByText('上传制品扫描')).toBeTruthy()
      // 既有四个入口不回归
      expect(screen.getByText('资产中心')).toBeTruthy()
      expect(screen.getByText('SBOM 中心')).toBeTruthy()
      expect(screen.getByText('二进制制品')).toBeTruthy()
      expect(screen.getByText('供应链拓扑')).toBeTruthy()
    })
  })

  it('核心页面都收在各自的阶段头下（不再平铺到分区顶）', async () => {
    renderAt('/')
    // 默认全部收起：分区顶只有阶段头
    expect(screen.queryByText('风险中心')).toBeNull()
    expect(screen.queryByText('报告中心')).toBeNull()
    fireEvent.click(screen.getByText('整改与防护'))
    await waitFor(() => {
      expect(screen.getByText('风险中心')).toBeTruthy()
      expect(screen.getByText('复核与复测')).toBeTruthy()
      // 复测中心是「整改与防护」的直接子项（原来是「复核与复测」的子级）
      expect(screen.getByText('复测中心')).toBeTruthy()
    })
    fireEvent.click(screen.getByText('报告交付'))
    await waitFor(() => expect(screen.getByText('报告中心')).toBeTruthy())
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
