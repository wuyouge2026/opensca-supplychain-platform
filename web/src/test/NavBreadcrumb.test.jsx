import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import NavBreadcrumb, { resolveCrumbs } from '../components/NavBreadcrumb'

/**
 * 面包屑链测试（2026-12-08 与导航扁平化重构同步更新）。
 *
 * 分组节点对齐 navGroups.jsx 的 6 个一级组；旧「项目中心 > 评估与交付 > 技术检测」
 * 三层链已移除。动态段（/scans/12）不渲染 detail 名——末位保持列表页节点，
 * 详情页自身有标题（实现见 resolveCrumbs 的注释）。
 *
 * 中文断言用 Unicode 转义写：控制台代码页 GBK，直接写中文会干扰失败排查。
 */
const L = {
  detect: '\u4f9b\u5e94\u94fe\u68c0\u6d4b',      // 供应链检测
  risk: '\u98ce\u9669\u4e0e\u5904\u7f6e',        // 风险与处置
  delivery: '\u4ea4\u4ed8\u4e0e\u8bc1\u636e',    // 交付与证据
  resource: '\u8d44\u6e90\u4e0e\u914d\u7f6e',    // 资源与配置
  system: '\u7cfb\u7edf',                        // 系统
  overview: '\u6982\u89c8',                      // 概览
  scanCenter: '\u626b\u63cf\u4e2d\u5fc3',        // 扫描中心
  customerCenter: '\u5ba2\u6237\u4e2d\u5fc3',    // 客户中心
  reportCenter: '\u62a5\u544a\u4e2d\u5fc3',      // 报告中心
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
      L.detect,
      '\u68c0\u67e5\u8868\u8bc4\u4f30',   // 检查表评估
      '\u8bc4\u4f30\u4f5c\u4e1a',         // 评估作业（trail 表末位节点）
    ])
  })

  it('未知路径返回空链', () => {
    expect(resolveCrumbs('/nonexistent')).toEqual([])
  })

  it('/ 精确命中概览组', () => {
    expect(resolveCrumbs('/')).toEqual([{ label: L.overview, path: '/' }])
  })

  it('分组节点对齐新 6 组', () => {
    expect(resolveCrumbs('/scans')[0].label).toBe(L.detect)
    expect(resolveCrumbs('/risks')[0].label).toBe(L.risk)
    expect(resolveCrumbs('/reports')[0].label).toBe(L.delivery)
    expect(resolveCrumbs('/customers')[0].label).toBe(L.resource)
    expect(resolveCrumbs('/settings')[0].label).toBe(L.system)
  })

  it('动态段不渲染 detail 名：末位保持列表页节点', () => {
    const crumbs = resolveCrumbs('/scans/12')
    expect(crumbs.map((c) => c.label)).toEqual([L.detect, L.scanCenter])
    const cust = resolveCrumbs('/customers/1')
    expect(cust.map((c) => c.label)).toEqual([L.resource, L.customerCenter])
  })
})

describe('NavBreadcrumb 渲染', () => {
  it('/scans/12 渲染「供应链检测 / 扫描中心」', () => {
    renderAt('/scans/12')
    expect(screen.getByText(L.detect)).toBeTruthy()
    expect(screen.getByText(L.scanCenter)).toBeTruthy()
  })

  it('/customers/1 渲染「资源与配置 / 客户中心」，客户中心可点击回列表', () => {
    renderAt('/customers/1')
    expect(screen.getByText(L.resource)).toBeTruthy()
    const link = screen.getByText(L.customerCenter)
    expect(link).toBeTruthy()
  })

  it('/ 仪表板不渲染面包屑（浅层无回跳）', () => {
    const { container } = renderAt('/')
    expect(container.querySelector('[data-testid="nav-breadcrumb"]')).toBeNull()
  })

  it('/reports/9/preview 归入「交付与证据 / 报告中心」链', () => {
    renderAt('/reports/9/preview')
    expect(screen.getByText(L.delivery)).toBeTruthy()
    expect(screen.getByText(L.reportCenter)).toBeTruthy()
  })
})
