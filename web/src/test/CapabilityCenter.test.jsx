import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { cleanup, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import CapabilityCenter from '../pages/CapabilityCenter'

/**
 * 能力中心（参考版 capabilities 分区按本平台数据源落地）行为锁定。
 * 数据源：TOOL_INVENTORY（声明式引擎清单）+ getRulehubStatus/getAiConfig。
 */

vi.mock('../api/client', () => ({
  getCapabilities: vi.fn().mockResolvedValue({
    agent: { available: true, enabled: true, model: 'Qwen3.8-27B', historyEnabled: true,
      knowledgeVersion: '2026-11-05b',
      tools: ['findings.stats', 'checklist.summary', 'scans.recent', 'projects.search'] },
    knowledge: { copilotKnowledgeVersion: '2026-11-05b',
      intelLastCollect: '2026-12-12T08:00:00Z', intelVulnCount: 1200,
      licensePolicyCount: 15, checklistTemplateCount: 1 },
    skills: { copilotToolCount: 4,
      copilotTools: ['findings.stats', 'checklist.summary', 'scans.recent', 'projects.search'] },
  }),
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
    await waitFor(() => expect(screen.getAllByText('Qwen3.8-27B').length).toBeGreaterThan(0))
    expect(screen.getByText('0.5')).toBeTruthy()
    expect(screen.getByText('已配置')).toBeTruthy()
  })

  it('通道版本映射：trivy 卡片显示 trivy-db 通道版本', async () => {
    renderPage()
    await waitFor(() => expect(screen.getByText(/通道 trivy-db · 0\.76\.0/)).toBeTruthy())
  })
})

describe('能力中心 · 三域卡片（参考版 capabilities 对应物）', () => {
  beforeEach(() => { localStorage.clear() })
  afterEach(() => { cleanup(); localStorage.clear() })

  it('智能体卡片：Copilot 可用/模型/知识库版本', async () => {
    renderPage()
    await waitFor(() => expect(screen.getByText('智能体')).toBeTruthy())
    expect(screen.getAllByText('Qwen3.8-27B').length).toBeGreaterThan(0)
    expect(screen.getByText('2026-11-05b')).toBeTruthy()
  })

  it('知识资产卡片：最后采集 + 跳转详情（许可策略数在二级页）', async () => {
    renderPage()
    await waitFor(() => expect(screen.getByText('知识资产')).toBeTruthy())
    // 总览卡片只显示最后采集时间；许可策略数已移到二级页
    expect(screen.getByText('查看知识资产 →')).toBeTruthy()
  })

  it('技能卡片：Copilot 内置工具 4 个芯片', async () => {
    renderPage()
    await waitFor(() => expect(screen.getAllByText(/内置工具/).length).toBeGreaterThan(0))
    expect(screen.getByText('findings.stats')).toBeTruthy()
    expect(screen.getByText('projects.search')).toBeTruthy()
  })
})
