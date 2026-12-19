import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { cleanup, render, screen, waitFor, fireEvent } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import AgentPage from '../pages/capability/AgentPage'
import KnowledgePage from '../pages/capability/KnowledgePage'
import SkillsPage from '../pages/capability/SkillsPage'
import {
  collectIntel, collectIntelStatus, getIntelSources,
  getCopilotKnowledge, updateCopilotKnowledge, restoreCopilotKnowledge,
} from '../api/client'

vi.mock('../api/client', () => ({
  getCapabilities: vi.fn().mockResolvedValue({
    agent: { available: true, enabled: true, model: 'Qwen3.8-27B', historyEnabled: true, knowledgeVersion: '2026-11-05b', tools: ['findings.stats'], defaultAgent: 'risk', groups: { analysis: '分析类', remediation: '处置类' }, agents: [{ id: 'risk', name: '风险评估助手', description: '查看风险分布', group: 'analysis', tools: ['findings.stats'] }, { id: 'compliance', name: '合规评估助手', description: '解释检查表评分', group: 'analysis', tools: ['checklist.summary'] }] },
    knowledge: { copilotKnowledgeVersion: '2026-11-05b', copilotKnowledgeSource: 'packaged', intelLastCollect: '2026-12-12T08:00:00Z', intelVulnCount: 1200, licensePolicyCount: 15, checklistTemplateCount: 1 },
    skills: { copilotToolCount: 1, copilotTools: ['findings.stats'] },
  }),
  getIntelSources: vi.fn().mockResolvedValue({ sources: [] }),
  collectIntel: vi.fn(),
  collectIntelStatus: vi.fn(),
  getCopilotKnowledge: vi.fn().mockResolvedValue({
    content: 'version: 2026-12-13a\n\n# 平台口径\n- 规则',
    version: '2026-12-13a',
    source: 'packaged',
    updatedAt: '',
    maxChars: 12000,
  }),
  updateCopilotKnowledge: vi.fn(),
  restoreCopilotKnowledge: vi.fn(),
  getRulehubStatus: vi.fn().mockResolvedValue({ channels: [] }),
  getAiConfig: vi.fn().mockResolvedValue({}),
  fetchCurrentUser: vi.fn().mockResolvedValue({ roles: ['ADMIN'], permissions: [] }),
}))

// 技能包管理 API（2026-12-19）：SkillsPage 新接的 CRUD 模块
vi.mock('../api/skills', () => ({
  fetchCopilotSkills: vi.fn().mockResolvedValue({
    items: [
      { name: 'platform-operations', description: '平台操作地图', valid: true, fileCount: 0, scriptCount: 0, updatedAt: '2026-12-19T00:00:00Z' },
      { name: 'dengbao-baseline-guide', description: '等保基线口径', valid: true, fileCount: 1, scriptCount: 0, updatedAt: '2026-12-19T00:00:00Z' },
    ],
  }),
  fetchCopilotSkill: vi.fn().mockResolvedValue({ name: 'platform-operations', skillMd: '---\nname: platform-operations\ndescription: x\n---\n# 标题', files: [] }),
  createCopilotSkill: vi.fn().mockResolvedValue({ name: 'new-skill' }),
  updateCopilotSkill: vi.fn().mockResolvedValue({ name: 'platform-operations' }),
  deleteCopilotSkill: vi.fn().mockResolvedValue({ deleted: true }),
  uploadCopilotSkill: vi.fn().mockResolvedValue({ name: 'uploaded-skill' }),
  SKILL_MD_TEMPLATE: '---\nname: my-skill\ndescription: x\n---\n',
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

describe('知识资产 · 知识库在线编辑', () => {
  beforeEach(() => { localStorage.clear(); vi.clearAllMocks() })
  afterEach(() => { cleanup(); localStorage.clear() })

  it('知识库卡片显示内容来源与编辑入口', async () => {
    renderAt('/capabilities/knowledge', <KnowledgePage />)
    await waitFor(() => expect(screen.getByText('知识库')).toBeTruthy())
    expect(screen.getByText('内容来源')).toBeTruthy()
    expect(screen.getByText('内置默认版')).toBeTruthy()
    expect(screen.getByText('编辑')).toBeTruthy()
  })

  it('点编辑读取正文并填入编辑器', async () => {
    renderAt('/capabilities/knowledge', <KnowledgePage />)
    await waitFor(() => expect(screen.getByText('编辑')).toBeTruthy())
    fireEvent.click(screen.getByText('编辑'))
    await waitFor(() => expect(getCopilotKnowledge).toHaveBeenCalled())
    const area = await screen.findByLabelText('knowledge-content')
    expect(area.value).toContain('version: 2026-12-13a')
  })

  it('保存成功显示新版本与即时生效提示', async () => {
    updateCopilotKnowledge.mockResolvedValue({ version: '2026-12-13b', source: 'db' })
    renderAt('/capabilities/knowledge', <KnowledgePage />)
    await waitFor(() => expect(screen.getByText('编辑')).toBeTruthy())
    fireEvent.click(screen.getByText('编辑'))
    const area = await screen.findByLabelText('knowledge-content')
    fireEvent.change(area, { target: { value: 'version: 2026-12-13b\n\n新口径' } })
    fireEvent.click(screen.getByText('保存'))
    await waitFor(() => expect(updateCopilotKnowledge).toHaveBeenCalled())
    expect(updateCopilotKnowledge.mock.calls[0][0]).toContain('2026-12-13b')
    await waitFor(() => expect(screen.getByText(/已保存，版本 2026-12-13b/)).toBeTruthy())
  })

  it('后端校验失败（改内容没改版本）时展示原因', async () => {
    updateCopilotKnowledge.mockRejectedValue(
      new Error('内容已修改但版本号未变（仍为 2026-12-13a）。请同时更新 version: 行'))
    renderAt('/capabilities/knowledge', <KnowledgePage />)
    await waitFor(() => expect(screen.getByText('编辑')).toBeTruthy())
    fireEvent.click(screen.getByText('编辑'))
    const area = await screen.findByLabelText('knowledge-content')
    fireEvent.change(area, { target: { value: 'version: 2026-12-13a\n\n改过但没改版本' } })
    fireEvent.click(screen.getByText('保存'))
    await waitFor(() => expect(screen.getByText(/版本号未变/)).toBeTruthy())
  })


  it('恢复内置默认：调用恢复接口并刷新正文', async () => {
    restoreCopilotKnowledge.mockResolvedValue({ version: '2026-11-05b', source: 'packaged' })
    getCopilotKnowledge
      .mockResolvedValueOnce({
        content: 'version: 2026-12-13a\n\n在线版',
        version: '2026-12-13a',
        source: 'db',
        updatedAt: '2026-12-13 08:00:00',
        maxChars: 12000,
      })
      .mockResolvedValueOnce({
        content: 'version: 2026-11-05b\n\n内置默认',
        version: '2026-11-05b',
        source: 'packaged',
        updatedAt: '',
        maxChars: 12000,
      })

    renderAt('/capabilities/knowledge', <KnowledgePage />)
    await waitFor(() => expect(screen.getByText('编辑')).toBeTruthy())
    fireEvent.click(screen.getByText('编辑'))
    await screen.findByLabelText('knowledge-content')

    fireEvent.click(screen.getByText('恢复内置默认'))
    await waitFor(() => expect(restoreCopilotKnowledge).toHaveBeenCalled())
    await waitFor(() => expect(screen.getByText(/已恢复内置默认版/)).toBeTruthy())
    // 正文同步回内置默认
    const area = screen.getByLabelText('knowledge-content')
    expect(area.value).toContain('内置默认')
  })


})
describe('知识资产 · 情报库手动采集', () => {
  beforeEach(() => { localStorage.clear(); vi.clearAllMocks() })
  afterEach(() => { cleanup(); localStorage.clear() })

  it('情报库卡片有「立即采集」入口', async () => {
    renderAt('/capabilities/knowledge', <KnowledgePage />)
    await waitFor(() => expect(screen.getByText('漏洞情报库')).toBeTruthy())
    expect(screen.getByText('立即采集')).toBeTruthy()
  })

  it('点立即采集触发接口并显示等待提示', async () => {
    collectIntel.mockResolvedValue({ triggered: true, startedAt: '2026-12-13T08:00:00Z' })
    collectIntelStatus.mockResolvedValue({ running: true })
    renderAt('/capabilities/knowledge', <KnowledgePage />)
    await waitFor(() => expect(screen.getByText('立即采集')).toBeTruthy())
    fireEvent.click(screen.getByText('立即采集'))
    await waitFor(() => expect(collectIntel).toHaveBeenCalledTimes(1))
    await waitFor(() => expect(screen.getByText(/已触发采集/)).toBeTruthy())
    // 采集中按钮变文案且禁用
    expect(screen.getByText('采集中…')).toBeTruthy()
  })

  it('已在采集时触发返回 409 原因原样展示', async () => {
    collectIntel.mockRejectedValue(new Error('已有情报采集任务在进行中，请等待本次完成后再触发'))
    renderAt('/capabilities/knowledge', <KnowledgePage />)
    await waitFor(() => expect(screen.getByText('立即采集')).toBeTruthy())
    fireEvent.click(screen.getByText('立即采集'))
    await waitFor(() => expect(screen.getByText(/已有情报采集任务在进行中/)).toBeTruthy())
    // 失败后不进入采集态
    expect(screen.getByText('立即采集')).toBeTruthy()
  })


})
describe('知识资产 · 情报源清单', () => {
  beforeEach(() => { localStorage.clear(); vi.clearAllMocks() })
  afterEach(() => { cleanup(); localStorage.clear() })

  it('展示全部源并把未启用的国内源标注出来', async () => {
    getIntelSources.mockResolvedValue({
      sources: [
        { id: 'nvd', name: 'NVD', enabled: true, role: 'collect', configured: false, base_url: 'https://nvd', note: '' },
        { id: 'epss', name: 'EPSS (FIRST)', enabled: true, role: 'enrich', configured: false, base_url: 'https://epss', note: '' },
        { id: 'cnnvd', name: 'CNNVD（中国国家信息安全漏洞库）', enabled: false, role: 'collect', configured: false,
          url_env: 'CNNVD_API_URL', base_url: 'https://www.cnnvd.org.cn/',
          note: '官网未开放免费公开 API；配置 CNNVD_API_URL 后启用' },
      ],
    })

    renderAt('/capabilities/knowledge', <KnowledgePage />)

    await waitFor(() => expect(screen.getByTestId('intel-source-nvd')).toBeTruthy())
    // 采集型源直接显示名字
    expect(screen.getByTestId('intel-source-nvd').textContent).toContain('NVD')
    // 富化型源标注「仅富化」——解释它为什么不产生新增
    expect(screen.getByTestId('intel-source-epss').textContent).toContain('仅富化')
    // 未启用的国内源带提示后缀，用户能看懂「为什么没有国内情报」
    expect(screen.getByTestId('intel-source-cnnvd').textContent).toContain('未启用')
    // 计数只算「启用的采集型」源
    expect(screen.getByText(/采集型 1 个 \/ 共 3 个/)).toBeTruthy()
  })

  it('非管理员拿不到源清单时不渲染该区块且不报错', async () => {
    getIntelSources.mockRejectedValue(new Error('403'))
    renderAt('/capabilities/knowledge', <KnowledgePage />)
    await waitFor(() => expect(screen.getByText('漏洞情报库')).toBeTruthy())
    expect(screen.queryByTestId('intel-source-nvd')).toBeNull()
  })
})

