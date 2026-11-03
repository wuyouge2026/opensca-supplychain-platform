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
 *       │   └ ▸ 检测与工具（四级子组）：扫描中心（▸批量·历史）/ 工具与引擎（▸12）
 *       │   └ ▸ 风险与处置（四级子组）：风险中心/拓扑/复核复测（▸复测）/修复草稿
 *       └ 供应商中心 / SBOM 中心 / 二进制制品 / 资产中心
 * 系统（AI 配置 / 审计中心 / 系统设置）
 * 激活链自动展开：路由所在整条祖先链（组+各级子组）一次展开。
 */

const SEC = {
  proj: 'nav-section-客户中心/项目中心',
  eval: 'nav-section-客户中心/项目中心/评估与交付',
  detect: 'nav-section-客户中心/项目中心/评估与交付/检测与工具',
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
  it('12 个工具在四级子组下自动展开（激活链：/tools/trivy 全链展开）', () => {
    const navigable = TOOL_INVENTORY.filter((item) => (item.nav || '').startsWith('/tools/'))
    expect(navigable.length).toBe(12)
    renderAt('/tools/trivy')
    expect(screen.getAllByText('工具与引擎').length).toBeGreaterThan(0)
    navigable.forEach((item) => {
      expect(screen.getAllByText(item.navLabel).length).toBeGreaterThan(0)
    })
  })

  it('默认仅激活链展开：仪表板可见，项目中心子组收起', () => {
    renderAt('/')
    expect(screen.getAllByText('仪表板').length).toBeGreaterThan(0)
    expect(screen.queryByTestId(SEC.eval)).toBeNull()
  })

  it('项目中心子组：行尾入口按钮跳转 /projects，展开后 5 项下级可见', async () => {
    renderAt('/')
    fireEvent.click(screen.getByTestId(SEC.proj))
    // 行尾入口按钮（进入项目中心页面）
    fireEvent.click(screen.getByLabelText('进入项目中心'))
    await waitFor(() => expect(screen.getByTestId(SEC.eval)).toBeTruthy())
    expect(screen.getByText('供应商中心')).toBeTruthy()
    expect(screen.getByText('SBOM 中心')).toBeTruthy()
    expect(screen.getByText('二进制制品')).toBeTruthy()
    expect(screen.getByText('资产中心')).toBeTruthy()
  })

  it('三级层级：评估与交付展开后，检测与工具/风险与处置四级子组再展开', async () => {
    renderAt('/')
    fireEvent.click(screen.getByTestId(SEC.proj))
    fireEvent.click(screen.getByTestId(SEC.eval))
    expect(screen.getByText('检查表评估')).toBeTruthy()
    expect(screen.getByText('证据中心')).toBeTruthy()
    fireEvent.click(screen.getByTestId(SEC.detect))
    expect(screen.getByText('扫描中心')).toBeTruthy()
    expect(screen.getByText('工具与引擎')).toBeTruthy()
    fireEvent.click(screen.getByTestId(SEC.risk))
    expect(screen.getByText('风险中心')).toBeTruthy()
    expect(screen.getByText('复测中心')).toBeTruthy()
  })

  it('评估与交付收起时，其下级（检测与工具/风险与处置）一并卸载', async () => {
    renderAt('/')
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
