import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { cleanup, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import AgentPage from '../pages/capability/AgentPage'
import KnowledgePage from '../pages/capability/KnowledgePage'
import SkillsPage from '../pages/capability/SkillsPage'

vi.mock('../api/client', () => ({
  getCapabilities: vi.fn().mockResolvedValue({
    agent: { available: true, enabled: true, model: 'Qwen3.8-27B', historyEnabled: true, knowledgeVersion: '2026-11-05b', tools: ['findings.stats'] },
    knowledge: { copilotKnowledgeVersion: '2026-11-05b', intelLastCollect: '2026-12-12T08:00:00Z', intelVulnCount: 1200, licensePolicyCount: 15, checklistTemplateCount: 1 },
    skills: { copilotToolCount: 1, copilotTools: ['findings.stats'] },
  }),
  getRulehubStatus: vi.fn().mockResolvedValue({ channels: [] }),
  getAiConfig: vi.fn().mockResolvedValue({}),
}))

function renderAt(path, comp) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      {comp}
    </MemoryRouter>,
  )
}

beforeEach(() => { localStorage.clear() })
afterEach(() => { cleanup(); localStorage.clear() })

describe('能力中心二级页面', () => {
  it('智能体页：状态/模型/知识库/工具', async () => {
    renderAt('/capabilities/agent', <AgentPage />)
    await waitFor(() => expect(screen.getByText('运行状态')).toBeTruthy())
    expect(screen.getAllByText('Qwen3.8-27B').length).toBeGreaterThan(0)
    expect(screen.getByText(/平台口径文档/)).toBeTruthy()
    expect(screen.getByText('findings.stats')).toBeTruthy()
  })

  it('知识资产页：StatGrid 四项统计 + 合规知识跳转', async () => {
    renderAt('/capabilities/knowledge', <KnowledgePage />)
    await waitFor(() => expect(screen.getAllByText('1200').length).toBeGreaterThan(0))
    expect(screen.getByText('15')).toBeTruthy()
    expect(screen.getByText('2026-11-05b')).toBeTruthy()
    expect(screen.getByText('许可证策略 →')).toBeTruthy()
  })

  it('技能页：工具芯片 + 引擎清单', async () => {
    renderAt('/capabilities/skills', <SkillsPage />)
    await waitFor(() => expect(screen.getByText('findings.stats')).toBeTruthy())
    expect(screen.getByText('Trivy 漏洞扫描')).toBeTruthy()
    expect(screen.getByText('工具与引擎总览 →')).toBeTruthy()
  })
})