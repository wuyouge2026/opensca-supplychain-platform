import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { cleanup, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import AgentPage from '../pages/capability/AgentPage'
import KnowledgePage from '../pages/capability/KnowledgePage'
import SkillsPage from '../pages/capability/SkillsPage'

vi.mock('../api/client', () => ({
  getCapabilities: vi.fn().mockResolvedValue({
    agent: { available: true, enabled: true, model: 'Qwen3.8-27B', historyEnabled: true, knowledgeVersion: '2026-11-05b', tools: ['findings.stats'], defaultAgent: 'risk', groups: { analysis: '分析类', remediation: '处置类' }, agents: [{ id: 'risk', name: '风险评估助手', description: '查看风险分布', group: 'analysis', tools: ['findings.stats'] }, { id: 'compliance', name: '合规评估助手', description: '解释检查表评分', group: 'analysis', tools: ['checklist.summary'] }] },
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
  it('智能体页：运行状态/模型/知识库版本/内置工具（知识库正文在知识资产页）', async () => {
    renderAt('/capabilities/agent', <AgentPage />)
    await waitFor(() => expect(screen.getByText('运行状态')).toBeTruthy())
    expect(screen.getAllByText('Qwen3.8-27B').length).toBeGreaterThan(0)
    // 知识库版本仍在此页状态卡（口径归因需要），但正文区块已移到知识资产页
    expect(screen.getByText('知识库版本')).toBeTruthy()
    expect(screen.queryByText(/平台口径文档/)).toBeNull()
    // findings.stats 在「智能体清单」与「内置工具」各出现一次
    expect(screen.getAllByText('findings.stats').length).toBeGreaterThan(0)
  })

  it('知识资产页：StatGrid 四项统计 + 知识库区块 + 合规知识跳转', async () => {
    renderAt('/capabilities/knowledge', <KnowledgePage />)
    await waitFor(() => expect(screen.getAllByText('1200').length).toBeGreaterThan(0))
    expect(screen.getByText('15')).toBeTruthy()
    // 版本号在统计卡与知识库区块各出现一次
    expect(screen.getAllByText('2026-11-05b').length).toBeGreaterThan(1)
    expect(screen.getByText(/平台口径文档/)).toBeTruthy()
    expect(screen.getByText('许可证策略 →')).toBeTruthy()
  })

  it('技能页：工具芯片 + 引擎清单', async () => {
    renderAt('/capabilities/skills', <SkillsPage />)
    await waitFor(() => expect(screen.getByText('findings.stats')).toBeTruthy())
    expect(screen.getByText('Trivy 漏洞扫描')).toBeTruthy()
    expect(screen.getByText('工具与引擎总览 →')).toBeTruthy()
  })
})

describe('智能体清单（多智能体）', () => {
  beforeEach(() => { localStorage.clear() })
  afterEach(() => { cleanup(); localStorage.clear() })

  it('智能体页展示预置角色与各自工具', async () => {
    renderAt('/capabilities/agent', <AgentPage />)
    // 标题带数量（参考版排版：智能体（N））
    await waitFor(() => expect(screen.getByText(/智能体（2）/)).toBeTruthy())
    expect(screen.getByText('风险评估助手')).toBeTruthy()
    expect(screen.getByText('合规评估助手')).toBeTruthy()
    expect(screen.getByText('默认')).toBeTruthy()
    expect(screen.getByTestId('agent-row-risk')).toBeTruthy()
    expect(screen.getByTestId('agent-row-compliance')).toBeTruthy()
    // 表格列头（参考版排版：名称/类型/描述）
    expect(screen.getByText('类型')).toBeTruthy()
    expect(screen.getByText('分组')).toBeTruthy()
    expect(screen.getByText('工具')).toBeTruthy()
    expect(screen.getByText('描述')).toBeTruthy()
    // 分组列显示后端下发的中文分组名
    expect(screen.getAllByText('分析类').length).toBeGreaterThan(0)
  })
})