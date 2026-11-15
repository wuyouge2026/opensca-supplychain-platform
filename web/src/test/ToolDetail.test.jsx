import React from 'react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import ToolDetail from '../pages/ToolDetail'
import { TOOL_INVENTORY } from '../constants/toolInventory'
import { CAPABILITY_TOOLS } from '../constants/toolCapabilities'

/**
 * 单工具页：身份 / 能力 / 运维三段，有哪段显示哪段。
 *
 * 合并前是两页（/supply-tools/<key> 只有能力、/tools/<key> 只有运维），
 * 这里重点守两件事：三段按需渲染不出现空标题；导航里挂的入口都能打开。
 */
const renderAt = (path) => render(
  <MemoryRouter initialEntries={[path]}>
    <Routes>
      <Route path="/tools/:toolKey" element={<ToolDetail />} />
    </Routes>
  </MemoryRouter>
)

describe('单工具页', () => {
  it('同时有能力和运维的工具：两段都渲染', () => {
    renderAt('/tools/depreach')
    expect(screen.getByText('DepReach 可达性分析')).toBeTruthy()
    expect(screen.getByText('能力')).toBeTruthy()
    expect(screen.getByText('运维 · 目标')).toBeTruthy()
    expect(screen.getByText('运维 · 离线包（断网环境）')).toBeTruthy()
  })

  it('只有运维正文的工具：不渲染空的能力段', () => {
    renderAt('/tools/trivy')
    expect(screen.getByText('Trivy 漏洞扫描')).toBeTruthy()
    expect(screen.getByText('运维 · 在线更新')).toBeTruthy()
    expect(screen.queryByText('能力')).toBeNull()
  })

  it('别名（slsa ↔ provenance）两个入口都能打开', () => {
    renderAt('/tools/provenance')
    expect(screen.queryByText(/没有名为/)).toBeNull()
    expect(screen.getByText('SLSA 构建溯源')).toBeTruthy()
  })

  it('导航里挂的 12 个入口都能打开自己的正文', () => {
    const navigable = TOOL_INVENTORY.filter((item) => (item.nav || '').startsWith('/tools/'))
    // 5 项平台能力 + 7 个引擎/检测 = 12，正好是"有正文"的工具数
    expect(navigable.length).toBe(12)
    navigable.forEach((item) => {
      const view = renderAt(item.nav)
      expect(screen.queryByText(/没有名为/)).toBeNull()
      view.unmount()
    })
  })

  it('未知 key 给可读提示而不是空白页', () => {
    renderAt('/tools/not-a-tool')
    expect(screen.getByText(/没有名为/)).toBeTruthy()
  })
  it('待配置的工具渲染配置说明（还差什么 + 步骤 + 命令）', () => {
    renderAt('/tools/renovate')
    // 按钮与卡片同名：确认两者都在（点按钮滞到卡片）
    expect(screen.getAllByText('配置说明').length).toBeGreaterThan(0)
    expect(screen.getByText(/还差：RENOVATE_TOKEN/)).toBeTruthy()
    expect(screen.getByText(/set-renovate-token.ps1 -DryRun/)).toBeTruthy()
  })

  it('能力卡的入口都指向真实去处，不再弹“演示占位”', async () => {
    // 站内路由类：工具 → 该引擎的检出（风险中心按 ?source= 筛）
    const depreach = renderAt('/tools/depreach')
    expect(screen.getByRole('button', { name: /在风险中心看本引擎检出/ })).toBeTruthy()
    depreach.unmount()

    // 命令类：弹出的是真命令（等弹窗挂上再断言），且不再出现“演示/文档占位”文案
    renderAt('/tools/dtrack')
    screen.getByRole('button', { name: /SBOM 上传命令/ }).click()
    expect(await screen.findByText(/bash scripts\/dtrack-sbom-demo\.sh/)).toBeTruthy()
    expect(screen.queryByText(/演示\/文档占位/)).toBeNull()
  })

  it('外链未配置地址时不跳转，并明确提示缺配置', () => {
    const opened = vi.spyOn(window, 'open').mockImplementation(() => null)
    try {
      renderAt('/tools/dtrack')
      fireEvent.click(screen.getByText('打开控制台'))
      expect(opened).not.toHaveBeenCalled()
      expect(screen.getByText(/未配置外部地址/)).toBeTruthy()
    } finally {
      opened.mockRestore()
    }
  })

  it('能力页外链不再硬编码开发机地址', () => {
    // 曾经 href 写死 http://localhost:8083，生产包点开必然失效。
    const externals = CAPABILITY_TOOLS.flatMap((tool) =>
      tool.actions.filter((action) => action.external),
    )
    expect(externals.length).toBeGreaterThan(0)
    for (const action of externals) {
      expect(action.href || '').not.toMatch(/localhost|127\.0\.0\.1/)
    }
  })
})