import React from 'react'
import { MemoryRouter } from 'react-router-dom'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import Layout from '../components/Layout'
import { TOOL_INVENTORY } from '../constants/toolInventory'

/**
 * 左侧导航测试（2026-11-03 v4 四级流程结构）：
 * 客户中心（一级组）
 *   ├ 仪表板 / 企业仪表盘
 *   └ ▸ 项目中心（二级子组，行尾入口按钮跳 /projects）
 *       ├ ▸ 评估与交付（三级子组）：检查表评估（▸评估作业）/合规/许可证/报告/证据
 *       │   └ ▸ 技术检测（四级子组）：扫描中心（▸批量·历史）/ 工具与引擎（▸12）
 *       │   └ ▸ 风险与处置（四级子组）：风险中心/拓扑/复核复测（▸复测）/修复草稿
 *       └ 供应商中心 / SBOM 中心 / 二进制制品 / 资产中心
 * 系统（AI 配置 / 审计中心 / 系统设置）
 * 激活链自动展开：路由所在整条祖先链（组+各级子组）一次展开。
 */

const SEC = {
  proj: 'nav-section-客户中心/项目中心',
  eval: 'nav-section-客户中心/项目中心/评估与交付',
  detect: 'nav-section-客户中心/项目中心/评估与交付/技术检测',
  risk: 'nav-section-客户中心/项目中心/评估与交付/风险与处置',
}

function renderAt(path) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Layout mode="light">内容</Layout>
    </MemoryRouter>,
  )
}

describe('左侧导航 · 客户维度四级流程结构', () => {
  it('下一级目录只随点击展示：深路由激活链不自动展开，逐级点击后才可见', async () => {
    const navigable = TOOL_INVENTORY.filter((item) => (item.nav || '').startsWith('/tools/'))
    expect(navigable.length).toBe(12)
    // 深层路由直接进入：导航保持全部收起（2026-11-04 纯手动展开）；面包屑里的同名文本不算
    renderAt('/tools/trivy')
    expect(screen.queryByTestId(SEC.proj)).toBeNull()
    expect(screen.queryByTestId(SEC.eval)).toBeNull()
    // 逐级点击：客户中心 → 项目中心 → 评估与交付 → 技术检测
    fireEvent.click(screen.getByTestId('nav-group-客户中心'))
    fireEvent.click(screen.getByTestId(SEC.proj))
    await waitFor(() => expect(screen.getByTestId(SEC.eval)).toBeTruthy())
    fireEvent.click(screen.getByTestId(SEC.eval))
    await waitFor(() => expect(screen.getByTestId(SEC.detect)).toBeTruthy())
    fireEvent.click(screen.getByTestId(SEC.detect))
    await waitFor(() => expect(screen.getAllByText('工具与引擎').length).toBeGreaterThan(0))
    // 叶子项子级同样受控：未点击工具与引擎时 Trivy 等子项不可见
    expect(screen.queryByText('Trivy')).toBeNull()
    fireEvent.click(screen.getAllByText('工具与引擎')[0])
    await waitFor(() => expect(screen.getAllByText('Trivy').length).toBeGreaterThan(0))
    navigable.forEach((item) => {
      expect(screen.getAllByText(item.navLabel).length).toBeGreaterThan(0)
    })
  })

  it('叶子项子级受控：点击检查表评估后展示评估作业，再点收起', async () => {
    renderAt('/')
    fireEvent.click(screen.getByTestId('nav-group-客户中心'))
    fireEvent.click(screen.getByTestId(SEC.proj))
    await waitFor(() => expect(screen.getByTestId(SEC.eval)).toBeTruthy())
    fireEvent.click(screen.getByTestId(SEC.eval))
    await waitFor(() => expect(screen.getByText('检查表评估')).toBeTruthy())
    // 未点击检查表评估：评估作业不展示（导航项与面包屑同名，取第一个=导航项）
    expect(screen.queryByText('评估作业')).toBeNull()
    fireEvent.click(screen.getAllByText('检查表评估')[0])
    await waitFor(() => expect(screen.getByText('评估作业')).toBeTruthy())
    // 再点：收起
    fireEvent.click(screen.getAllByText('检查表评估')[0])
    await waitFor(() => expect(screen.queryByText('评估作业')).toBeNull())
  })

  it('初始全部收起：仪表板不可见；点击客户中心后可见，项目中心子组仍收起', () => {
    renderAt('/')
    // 2026-11-04 纯手动展开：初始一级组也收起
    expect(screen.queryByText('仪表板')).toBeNull()
    fireEvent.click(screen.getByTestId('nav-group-客户中心'))
    expect(screen.getAllByText('仪表板').length).toBeGreaterThan(0)
    expect(screen.queryByTestId(SEC.eval)).toBeNull()
  })

  it('项目中心子组：行尾入口按钮跳转 /projects，展开后 5 项下级可见', async () => {
    renderAt('/')
    fireEvent.click(screen.getByTestId('nav-group-客户中心'))
    fireEvent.click(screen.getByTestId(SEC.proj))
    // 行尾入口按钮（进入项目中心页面）
    fireEvent.click(screen.getByLabelText('进入项目中心'))
    await waitFor(() => expect(screen.getByTestId(SEC.eval)).toBeTruthy())
    expect(screen.getByText('供应商中心')).toBeTruthy()
    expect(screen.getByText('SBOM 中心')).toBeTruthy()
    expect(screen.getByText('二进制制品')).toBeTruthy()
    expect(screen.getByText('资产中心')).toBeTruthy()
  })

  it('三级层级：评估与交付展开后，技术检测/风险与处置四级子组再展开', async () => {
    renderAt('/')
    fireEvent.click(screen.getByTestId('nav-group-客户中心'))
    fireEvent.click(screen.getByTestId(SEC.proj))
    fireEvent.click(screen.getByTestId(SEC.eval))
    expect(screen.getByText('检查表评估')).toBeTruthy()
    expect(screen.getByText('证据中心')).toBeTruthy()
    fireEvent.click(screen.getByTestId(SEC.detect))
    expect(screen.getByText('扫描中心')).toBeTruthy()
    expect(screen.getByText('工具与引擎')).toBeTruthy()
    fireEvent.click(screen.getByTestId(SEC.risk))
    expect(screen.getByText('风险中心')).toBeTruthy()
    // 复测中心是复核与复测的叶子子级：点击父项后才展示
    expect(screen.queryByText('复测中心')).toBeNull()
    fireEvent.click(screen.getByText('复核与复测'))
    await waitFor(() => expect(screen.getByText('复测中心')).toBeTruthy())
  })

  it('评估与交付收起时，其下级（技术检测/风险与处置）一并卸载', async () => {
    renderAt('/')
    fireEvent.click(screen.getByTestId('nav-group-客户中心'))
    fireEvent.click(screen.getByTestId(SEC.proj))
    fireEvent.click(screen.getByTestId(SEC.eval))
    fireEvent.click(screen.getByTestId(SEC.detect))
    fireEvent.click(screen.getByTestId(SEC.risk))
    fireEvent.click(screen.getByTestId(SEC.eval))
    await waitFor(() => expect(screen.queryByText('检查表评估')).toBeNull())
    expect(screen.queryByText('扫描中心')).toBeNull()
    expect(screen.queryByText('风险中心')).toBeNull()
  })
})
