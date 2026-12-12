import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { cleanup, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import CapabilityCenter from '../pages/CapabilityCenter'

/**
 * 能力中心（参考版 capabilities 分区按本平台数据源落地）行为锁定。
 * 数据源：TOOL_INVENTORY（声明式引擎清单）+ getRulehubStatus/getAiConfig。
 */

vi.mock('../api/client', () => ({
  getRulehubStatus: vi.fn().mockResolvedValue({
    channels: [
      { name: 'trivy-db', localVersion: '0.76.0', hubVersion: '0.76.0', upToDate: true },
      { name: 'models', localVersion: 'ft_1', hubVersion: 'ft_1', upToDate: true },
      { name: 'platform', localVersion: '', hubVersion: '', upToDate: false },
    ],
  }),
  getAiConfig: vi.fn().mockResolvedValue({
    ai_enabled: true,
    ai_threshold: 0.5,
    ai_model_path: '/app/data/models/ft_1',
    llm_enabled: true,
    llm_model: 'Qwen3.8-27B',
    hasLlmApiKey: true,
  }),
}))

function renderPage() {
  return render(
    <MemoryRouter initialEntries={['/capabilities']}>
      <CapabilityCenter />
    </MemoryRouter>,
  )
}

beforeEach(() => { localStorage.clear() })
afterEach(() => { cleanup(); localStorage.clear() })

describe('能力中心', () => {
  it('引擎能力清单渲染 TOOL_INVENTORY 的 engines/rules 项', async () => {
    renderPage()
    await waitFor(() => expect(screen.getByText('Trivy 漏洞扫描')).toBeTruthy())
    expect(screen.getAllByText(/21 项/).length).toBeGreaterThan(0)
  })

  it('RuleHub 通道状态渲染（已同步/待更新标签）', async () => {
    renderPage()
    await waitFor(() => expect(screen.getByText('trivy-db')).toBeTruthy())
    expect(screen.getAllByText('已同步').length).toBeGreaterThan(0)
    expect(screen.getAllByText('待更新').length).toBeGreaterThan(0)
  })

  it('AI 模型状态卡片：阈值/模型/Key 状态', async () => {
    renderPage()
    await waitFor(() => expect(screen.getByText('Qwen3.8-27B')).toBeTruthy())
    expect(screen.getByText('0.5')).toBeTruthy()
    expect(screen.getByText('已配置')).toBeTruthy()
  })

  it('通道版本映射：trivy 卡片显示 trivy-db 通道版本', async () => {
    renderPage()
    await waitFor(() => expect(screen.getByText(/通道 trivy-db · 0\.76\.0/)).toBeTruthy())
  })
})
