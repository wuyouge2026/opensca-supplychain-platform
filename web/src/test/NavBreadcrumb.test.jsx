import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import NavBreadcrumb, { resolveCrumbs } from '../components/NavBreadcrumb'

/**
 * 面包屑链测试（2026-12-12 与导航 4 大分区对齐）。
 *
 * 分组节点：工作台 / 安全作业 / 能力中心 / 平台管理——与侧栏分区标题
 * 一一对应。安全作业内的业务流（建档→资产→技术检测→管理检测→风险→报告）
 * 由链上的页面节点体现。
 *
 * 中文断言用 Unicode 转义写：控制台代码页 GBK，直接写中文会干扰失败排查。
 */
const L = {
  workspace: '\u5de5\u4f5c\u53f0',              // 工作台
  operations: '\u5b89\u5168\u4f5c\u4e1a',        // 安全作业
  capabilities: '\u80fd\u529b\u4e2d\u5fc3',      // 能力中心
  platform: '\u5e73\u53f0\u7ba1\u7406',          // 平台管理
  scanCenter: '\u626b\u63cf\u4e2d\u5fc3',        // 扫描中心
  customerCenter: '\u5ba2\u6237\u4e2d\u5fc3',    // 客户中心
  reportCenter: '\u62a5\u544a\u4e2d\u5fc3',      // 报告中心
  capOverview: '\u80fd\u529b\u603b\u89c8',       // 能力总览
  agent: '\u667a\u80fd\u4f53',                   // 智能体
}

function renderAt(path) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <NavBreadcrumb />
    </MemoryRouter>,
  )
}

describe('resolveCrumbs（纯函数）', () => {
  it('最长前缀匹配：/checklist/assessments/:id 命中「评估作业」链', () => {
    const crumbs = resolveCrumbs('/checklist/assessments/12')
    expect(crumbs.map((c) => c.label)).toEqual([
      L.operations,
      '\u68c0\u67e5\u8868\u8bc4\u4f30',   // 检查表评估
      '\u8bc4\u4f30\u4f5c\u4e1a',         // 评估作业（trail 表末位节点）
    ])
  })

  it('未知路径返回空链', () => {
    expect(resolveCrumbs('/nonexistent')).toEqual([])
  })

  it('/ 精确命中工作台组', () => {
    expect(resolveCrumbs('/')).toEqual([{ label: L.workspace, path: '/' }])
  })

  it('分组节点对齐 4 大分区', () => {
    expect(resolveCrumbs('/customers')[0].label).toBe(L.operations)
    expect(resolveCrumbs('/assets')[0].label).toBe(L.operations)
    expect(resolveCrumbs('/scans')[0].label).toBe(L.operations)
    expect(resolveCrumbs('/reports')[0].label).toBe(L.operations)
    expect(resolveCrumbs('/capabilities')[0].label).toBe(L.capabilities)
    expect(resolveCrumbs('/capabilities/agent')[0].label).toBe(L.capabilities)
    expect(resolveCrumbs('/settings')[0].label).toBe(L.platform)
  })

  it('能力中心子页链：能力中心 / 能力总览 / 智能体', () => {
    expect(resolveCrumbs('/capabilities/agent').map((c) => c.label)).toEqual([
      L.capabilities, L.capOverview, L.agent,
    ])
  })

  it('动态段（/scans/12）末位保持列表页节点', () => {
    expect(resolveCrumbs('/scans/12').map((c) => c.label)).toEqual([L.operations, L.scanCenter])
  })
})

describe('NavBreadcrumb 渲染', () => {
  it('/scans/12 渲染「安全作业 / 扫描中心」', () => {
    renderAt('/scans/12')
    expect(screen.getByText(L.operations)).toBeTruthy()
    expect(screen.getByText(L.scanCenter)).toBeTruthy()
  })

  it('/customers/1 渲染「安全作业 / 客户中心」', () => {
    renderAt('/customers/1')
    expect(screen.getByText(L.operations)).toBeTruthy()
    expect(screen.getByText(L.customerCenter)).toBeTruthy()
  })

  it('/ 仪表板不渲染面包屑（浅层无回跳）', () => {
    const { container } = renderAt('/')
    expect(container.querySelector('[data-testid="nav-breadcrumb"]')).toBeNull()
  })

  it('/reports/9/preview 归入「安全作业 / 报告中心」链', () => {
    renderAt('/reports/9/preview')
    expect(screen.getByText(L.operations)).toBeTruthy()
    expect(screen.getByText(L.reportCenter)).toBeTruthy()
  })

  it('/capabilities/agent 渲染「能力中心 / 能力总览 / 智能体」', () => {
    renderAt('/capabilities/agent')
    expect(screen.getByText(L.capabilities)).toBeTruthy()
    expect(screen.getByText(L.capOverview)).toBeTruthy()
    expect(screen.getByText(L.agent)).toBeTruthy()
  })
})
