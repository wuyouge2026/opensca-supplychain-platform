import React from 'react'
import { render, screen, fireEvent } from '@testing-library/react'
import { describe, it, expect, vi } from 'vitest'
import CopilotToolbar, {
  ORCHESTRATION_OPTIONS,
  HITL_OFF_WARNING,
} from '../components/CopilotToolbar'

/**
 * V36 工具栏（CopilotToolbar）的渲染契约：
 * - 五个字段齐全且 testid 遵循 copilot-* 约定；
 * - 编排模式对非白名单角色禁用（deep 菜单项 disabled + tooltip）；
 * - 工作区含「不绑定」与项目清单；
 * - HITL 开关关闭时出现警示色提示；
 * - 全部取值经受控回调上抛（组件不持状态）。
 */
const AGENTS = [
  { id: 'risk', name: '风险评估助手', description: '查风险', group: 'analysis' },
  { id: 'compliance', name: '合规评估助手', description: '查合规', group: 'analysis' },
  { id: 'scan', name: '扫描诊断助手', description: '查故障', group: 'operations' },
]
const GROUPS = { analysis: '分析类', operations: '运维类' }
const DEEP_AGENTS = ['risk', 'scan']
const PROJECTS = [
  { id: 3, name: '支付平台' },
  { id: 9, name: '供应链门户' },
]
const CHANNELS = [
  { id: 'qwen', name: '通义千问', model: 'qwen-max' },
]

function renderToolbar(overrides = {}) {
  const props = {
    agents: AGENTS,
    agentGroups: GROUPS,
    agentId: 'risk',
    onAgentChange: vi.fn(),
    mode: 'single',
    onModeChange: vi.fn(),
    deepAgents: DEEP_AGENTS,
    workspaces: PROJECTS,
    workspaceValue: '',
    onWorkspaceChange: vi.fn(),
    hitl: true,
    onHitlChange: vi.fn(),
    channels: CHANNELS,
    channelId: '',
    onChannelChange: vi.fn(),
    ...overrides,
  }
  render(<CopilotToolbar {...props} />)
  return props
}

describe('CopilotToolbar · 五字段渲染', () => {
  it('渲染全部五个字段且 testid 遵循 copilot-* 约定', () => {
    renderToolbar()

    expect(screen.getByTestId('copilot-toolbar')).toBeTruthy()
    expect(screen.getByTestId('copilot-mode-select')).toBeTruthy()
    expect(screen.getByTestId('copilot-workspace-select')).toBeTruthy()
    expect(screen.getByTestId('copilot-hitl-toggle')).toBeTruthy()
    expect(screen.getByTestId('copilot-agent-select')).toBeTruthy()
    expect(screen.getByTestId('copilot-channel-select')).toBeTruthy()
  })

  it('编排模式含单代理与深度委派两个选项', () => {
    renderToolbar()
    expect(ORCHESTRATION_OPTIONS.map((option) => option.value)).toEqual(['single', 'deep'])
  })
})

describe('CopilotToolbar · 编排模式白名单', () => {
  it('白名单角色（risk）可以选深度委派并上抛 onModeChange', () => {
    const props = renderToolbar()
    const select = screen.getByTestId('copilot-mode-select')
    fireEvent.mouseDown(select.querySelector('[role="combobox"]'))
    fireEvent.click(screen.getByTestId('copilot-mode-deep'))
    expect(props.onModeChange).toHaveBeenCalledWith('deep')
  })

  it('非白名单角色（compliance）时编排模式选择器禁用', () => {
    renderToolbar({ agentId: 'compliance' })
    const select = screen.getByTestId('copilot-mode-select')
    const field = select.querySelector('.MuiOutlinedInput-root') || select
    expect(field.className).toContain('Mui-disabled')
  })
})

describe('CopilotToolbar · 工作区', () => {
  it('含「不绑定」选项且项目按 id 渲染（展开下拉后可见）', () => {
    renderToolbar()
    const select = screen.getByTestId('copilot-workspace-select')
    fireEvent.mouseDown(select.querySelector('[role="combobox"]'))
    expect(screen.getByTestId('copilot-workspace-none')).toBeTruthy()
    expect(screen.getByTestId('copilot-workspace-3')).toBeTruthy()
    expect(screen.getByTestId('copilot-workspace-9')).toBeTruthy()
  })

  it('选择项目后上抛项目 id 字符串', () => {
    const props = renderToolbar()
    const select = screen.getByTestId('copilot-workspace-select')
    fireEvent.mouseDown(select.querySelector('[role="combobox"]'))
    fireEvent.click(screen.getByTestId('copilot-workspace-3'))
    expect(props.onWorkspaceChange).toHaveBeenCalledWith('3')
  })
})

describe('CopilotToolbar · 人机协同', () => {
  it('默认开启且切换上抛布尔值', () => {
    const props = renderToolbar()
    const toggle = screen.getByTestId('copilot-hitl-toggle').querySelector('input')
    expect(toggle.checked).toBe(true)
    fireEvent.click(toggle)
    expect(props.onHitlChange).toHaveBeenCalledWith(false)
  })

  it('关闭时显示警示色提示文案', () => {
    renderToolbar({ hitl: false })
    expect(screen.getByTestId('copilot-hitl-warning').textContent).toContain(HITL_OFF_WARNING)
  })

  it('开启时不显示警示行', () => {
    renderToolbar({ hitl: true })
    expect(screen.queryByTestId('copilot-hitl-warning')).toBeNull()
  })
})

describe('CopilotToolbar · 模型通道', () => {
  it('含「默认通道」与启用通道清单（展开下拉后可见）', () => {
    renderToolbar()
    const select = screen.getByTestId('copilot-channel-select')
    fireEvent.mouseDown(select.querySelector('[role="combobox"]'))
    expect(screen.getByTestId('copilot-channel-default')).toBeTruthy()
    expect(screen.getByTestId('copilot-channel-qwen')).toBeTruthy()
  })

  it('选择通道后上抛通道 id', () => {
    const props = renderToolbar()
    const select = screen.getByTestId('copilot-channel-select')
    fireEvent.mouseDown(select.querySelector('[role="combobox"]'))
    fireEvent.click(screen.getByTestId('copilot-channel-qwen'))
    expect(props.onChannelChange).toHaveBeenCalledWith('qwen')
  })
})

describe('CopilotToolbar · 角色分组', () => {
  it('按后端分组渲染小节标题（展开下拉后可见）', () => {
    renderToolbar()
    const select = screen.getByTestId('copilot-agent-select')
    fireEvent.mouseDown(select.querySelector('[role="combobox"]'))
    expect(screen.getByTestId('copilot-agent-group-analysis')).toBeTruthy()
    expect(screen.getByTestId('copilot-agent-risk')).toBeTruthy()
    expect(screen.getByTestId('copilot-agent-compliance')).toBeTruthy()
    expect(screen.getByTestId('copilot-agent-scan')).toBeTruthy()
  })

  it('切换角色上抛角色 id', () => {
    const props = renderToolbar()
    const select = screen.getByTestId('copilot-agent-select')
    fireEvent.mouseDown(select.querySelector('[role="combobox"]'))
    fireEvent.click(screen.getByTestId('copilot-agent-compliance'))
    expect(props.onAgentChange).toHaveBeenCalledWith('compliance')
  })
})
