import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import NavBreadcrumb, { resolveCrumbs } from '../components/NavBreadcrumb'

/**
 * 面包屑链测试（2026-12-08 与评估业务流分组同步）。
 *
 * 分组节点对齐 navGroups.jsx 的 8 个组：总览/客户与项目/资产梳理/技术检测/
 * 管理检测/风险处置/报告交付/系统。业务流顺序：建档→资产→技术检测→管理检测
 * →报告交付，风险处置承接前两者的产出。
 *
 * 中文断言用 Unicode 转义写：控制台代码页 GBK，直接写中文会干扰失败排查。
 */
const L = {
  overview: '\u603b\u89c8',              // 总览
  customer: '\u5ba2\u6237\u4e0e\u9879\u76ee',  // 客户与项目
  asset: '\u8d44\u4ea7\u68b3\u7406',          // 资产梳理
  detect: '\u6280\u672f\u68c0\u6d4b',        // 技术检测
  manage: '\u7ba1\u7406\u68c0\u6d4b',        // 管理检测
  risk: '\u98ce\u9669\u5904\u7f6e',          // 风险处置
  report: '\u62a5\u544a\u4ea4\u4ed8',        // 报告交付
  system: '\u7cfb\u7edf',                    // 系统
  scanCenter: '\u626b\u63cf\u4e2d\u5fc3',    // 扫描中心
  customerCenter: '\u5ba2\u6237\u4e2d\u5fc3', // 客户中心
  reportCenter: '\u62a5\u544a\u4e2d\u5fc3',  // 报告中心
}

function renderAt(path) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <NavBreadcrumb />
    </MemoryRouter>,
  )
}

describe('resolveCrumbs（纯函数）', () => {
  it('最长前缀匹配：/checklist/assessments/:id 命中「评估作业」链（管理检测）', () => {
    const crumbs = resolveCrumbs('/checklist/assessments/12')
    expect(crumbs.map((c) => c.label)).toEqual([
      L.manage,
      '\u68c0\u67e5\u8868\u8bc4\u4f30',   // 检查表评估
      '\u8bc4\u4f30\u4f5c\u4e1a',         // 评估作业（trail 表末位节点）
    ])
  })

  it('未知路径返回空链', () => {
    expect(resolveCrumbs('/nonexistent')).toEqual([])
  })

  it('/ 精确命中总览组', () => {
    expect(resolveCrumbs('/')).toEqual([{ label: L.overview, path: '/' }])
  })

  it('分组节点对齐业务流 8 组', () => {
    expect(resolveCrumbs('/customers')[0].label).toBe(L.customer)   // 建档
    expect(resolveCrumbs('/assets')[0].label).toBe(L.asset)         // 资产梳理
    expect(resolveCrumbs('/scans')[0].label).toBe(L.detect)         // 技术检测
    expect(resolveCrumbs('/compliance')[0].label).toBe(L.manage)    // 管理检测
    expect(resolveCrumbs('/risks')[0].label).toBe(L.risk)           // 风险处置
    expect(resolveCrumbs('/reports')[0].label).toBe(L.report)       // 报告交付
    expect(resolveCrumbs('/settings')[0].label).toBe(L.system)      // 系统
  })

  it('动态段（/scans/12）末位保持列表页节点', () => {
    expect(resolveCrumbs('/scans/12').map((c) => c.label)).toEqual([L.detect, L.scanCenter])
  })
})

describe('NavBreadcrumb 渲染', () => {
  it('/scans/12 渲染「技术检测 / 扫描中心」', () => {
    renderAt('/scans/12')
    expect(screen.getByText(L.detect)).toBeTruthy()
    expect(screen.getByText(L.scanCenter)).toBeTruthy()
  })

  it('/customers/1 渲染「客户与项目 / 客户中心」，客户中心可点击回列表', () => {
    renderAt('/customers/1')
    expect(screen.getByText(L.customer)).toBeTruthy()
    expect(screen.getByText(L.customerCenter)).toBeTruthy()
  })

  it('/ 仪表板不渲染面包屑（浅层无回跳）', () => {
    const { container } = renderAt('/')
    expect(container.querySelector('[data-testid="nav-breadcrumb"]')).toBeNull()
  })

  it('/reports/9/preview 归入「报告交付 / 报告中心」链', () => {
    renderAt('/reports/9/preview')
    expect(screen.getByText(L.report)).toBeTruthy()
    expect(screen.getByText(L.reportCenter)).toBeTruthy()
  })
})
