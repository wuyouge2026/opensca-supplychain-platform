import React from 'react'
import { render, screen, waitFor, fireEvent, within } from '@testing-library/react'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import AiDetection from '../pages/AiDetection'
import { getAiConfig, updateAiConfig, listAiModels } from '../api/client'

vi.mock('../api/client', () => ({
  getAiConfig: vi.fn(),
  updateAiConfig: vi.fn(),
  listAiModels: vi.fn(),
  listDatasets: vi.fn(),
  listTrainingJobs: vi.fn(),
  listModelArtifacts: vi.fn(),
  submitTrainingJob: vi.fn(),
  uploadDataset: vi.fn(),
  activateModelArtifact: vi.fn(),
  exportModelOnnx: vi.fn(),
}))

/**
 * 「AI 大模型配置」页面测试。
 *
 * 锁死三件事：服务端配置能正确回填、403 时给出"需要管理员权限"、以及
 * **未输入密钥时不得把密钥字段下发给后端**（密钥只写不回显的写入侧约束）。
 */
describe('AI config page', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  it('回填服务端配置，并只显示密钥"已配置"而不显示明文', async () => {
    getAiConfig.mockResolvedValue({
      ai_enabled: true,
      ai_model_path: '/models/chinese-roberta-wwm-ext',
      ai_threshold: 0.9,
      llm_enabled: false,
      llm_endpoint: 'https://llm.example.com/v1/chat/completions',
      hasLlmApiKey: true,
    })

    render(<AiDetection />)

    await waitFor(() => {
      expect(screen.getByDisplayValue('/models/chinese-roberta-wwm-ext')).toBeTruthy()
    })
    expect(screen.getByDisplayValue('https://llm.example.com/v1/chat/completions')).toBeTruthy()
    expect(screen.getByText('已配置密钥')).toBeTruthy()
  })

  it('403 时提示需要管理员权限', async () => {
    getAiConfig.mockRejectedValue(Object.assign(new Error('forbidden'), { status: 403 }))

    render(<AiDetection />)

    await waitFor(() => {
      expect(screen.getByText('需要管理员权限')).toBeTruthy()
    })
  })

  it('保存时不下发未输入的密钥字段', async () => {
    getAiConfig.mockResolvedValue({ ai_threshold: 0.8, hasLlmApiKey: false })
    updateAiConfig.mockResolvedValue({ ai_threshold: 0.8, hasLlmApiKey: false })

    render(<AiDetection />)
    await waitFor(() => expect(getAiConfig).toHaveBeenCalled())

    fireEvent.click(screen.getByRole('button', { name: '保存' }))

    await waitFor(() => expect(updateAiConfig).toHaveBeenCalled())
    const payload = updateAiConfig.mock.calls[0][0]
    expect('llm_api_key' in payload).toBe(false)
  })

  it('输入新密钥后保存会下发该密钥', async () => {
    getAiConfig.mockResolvedValue({ ai_threshold: 0.8, hasLlmApiKey: false })
    updateAiConfig.mockResolvedValue({ ai_threshold: 0.8, hasLlmApiKey: true })

    render(<AiDetection />)
    await waitFor(() => expect(getAiConfig).toHaveBeenCalled())

    fireEvent.change(screen.getByLabelText('输入新密钥'), { target: { value: 'sk-test-key' } })
    fireEvent.click(screen.getByRole('button', { name: '保存' }))

    await waitFor(() => expect(updateAiConfig).toHaveBeenCalled())
    expect(updateAiConfig.mock.calls[0][0].llm_api_key).toBe('sk-test-key')
  })
})

describe('AI config page · 模型通道（V36）', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  it('掩码视图渲染：apiKey 显示为 *** 而不是明文（服务端恒掩码）', async () => {
    // 注（P0 修复 2026-12-17）：此测试此前只断言 *** 被原样下发，恰好钉死了错误行为——
    // 后端 normalizeChannels 曾把掩码当新密钥落库，导致通道编辑覆盖真实密钥。
    // 修复后 *** 的语义是「保持已存密钥」（由后端 round-trip 测试锁死，
    // 见 AiConfigModelChannelsTest.updateWithMaskedApiKeyKeepsStoredKeyForExistingChannel）；
    // 本测试只负责锁视图侧契约：明文绝不渲染，掩码文案如实展示。
    getAiConfig.mockResolvedValue({
      ai_threshold: 0.8,
      model_channels: [
        { id: 'qwen', name: '通义', endpoint: 'https://q.example.com/v1', model: 'qwen-max', apiKey: '***', enabled: true },
      ],
    })

    render(<AiDetection />)

    await waitFor(() => expect(screen.getByTestId('copilot-channels-card')).toBeTruthy())
    const json = screen.getByTestId('copilot-channels-json').querySelector('textarea')
    expect(json.value).toContain('***')
    expect(json.value).not.toContain('sk-real')
    expect(json.value).toContain('"qwen"')
  })

  it('保存通道时把 model_channels 下发给 updateAiConfig', async () => {
    getAiConfig.mockResolvedValue({ ai_threshold: 0.8, model_channels: [] })
    updateAiConfig.mockResolvedValue({
      model_channels: [
        { id: 'qwen', name: '通义', endpoint: 'https://q.example.com/v1', model: 'qwen-max', apiKey: '***', enabled: true },
      ],
    })

    render(<AiDetection />)
    await waitFor(() => expect(getAiConfig).toHaveBeenCalled())

    const valid = JSON.stringify([
      { id: 'qwen', name: '通义', endpoint: 'https://q.example.com/v1', model: 'qwen-max', apiKey: '***', enabled: true },
    ])
    fireEvent.change(screen.getByTestId('copilot-channels-json').querySelector('textarea'), {
      target: { value: valid },
    })
    fireEvent.click(screen.getByTestId('copilot-channels-save'))

    await waitFor(() => expect(updateAiConfig).toHaveBeenCalled())
    const payload = updateAiConfig.mock.calls[0][0]
    expect(payload.model_channels).toBeTruthy()
    expect(JSON.parse(payload.model_channels)[0].id).toBe('qwen')
    await waitFor(() => expect(screen.getByText(/模型通道已保存/)).toBeTruthy())
  })

  it('通道按 hasKey 显示 已配置/未配置密钥（P0 修复：掩码不再伪装成已配置）', async () => {
    getAiConfig.mockResolvedValue({
      ai_threshold: 0.8,
      model_channels: [
        { id: 'qwen', name: '通义', endpoint: 'https://q.example.com/v1', model: 'qwen-max', apiKey: '***', hasKey: true, enabled: true },
        { id: 'fresh', name: '新通道', endpoint: 'https://f.example.com/v1', model: 'm', apiKey: '', hasKey: false, enabled: false },
      ],
    })

    render(<AiDetection />)

    await waitFor(() => expect(screen.getByTestId('copilot-channels-card')).toBeTruthy())
    expect(screen.getByText('qwen：已配置密钥')).toBeTruthy()
    expect(screen.getByText('fresh：未配置密钥')).toBeTruthy()
  })

  it('客户端预检：重复 id 或非 JSON 直接拒绝而不发请求', async () => {
    getAiConfig.mockResolvedValue({ ai_threshold: 0.8, model_channels: [] })

    render(<AiDetection />)
    await waitFor(() => expect(getAiConfig).toHaveBeenCalled())

    const textarea = screen.getByTestId('copilot-channels-json').querySelector('textarea')
    // 非 JSON
    fireEvent.change(textarea, { target: { value: '{broken' } })
    fireEvent.click(screen.getByTestId('copilot-channels-save'))
    await waitFor(() => expect(screen.getByText(/不是合法的 JSON 数组/)).toBeTruthy())
    expect(updateAiConfig).not.toHaveBeenCalled()

    // 重复 id
    fireEvent.change(textarea, {
      target: {
        value: JSON.stringify([
          { id: 'a', name: 'A', endpoint: 'https://a.example.com/v1', model: 'm' },
          { id: 'a', name: 'B', endpoint: 'https://b.example.com/v1', model: 'm' },
        ]),
      },
    })
    fireEvent.click(screen.getByTestId('copilot-channels-save'))
    await waitFor(() => expect(screen.getByText(/通道 id 重复/)).toBeTruthy())
    expect(updateAiConfig).not.toHaveBeenCalled()
  })
})

describe('AI config page · 拉取模型列表', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    getAiConfig.mockResolvedValue({
      ai_threshold: 0.8,
      llm_endpoint: 'https://api.example.com/v1/chat/completions',
      hasLlmApiKey: true,
    })
  })

  it('点击按钮用当前表单值调用 listAiModels（输入了新密钥则一并下发）', async () => {
    listAiModels.mockResolvedValue({ ok: true, models: ['deepseek-chat', 'deepseek-reasoner'], count: 2 })

    render(<AiDetection />)
    await waitFor(() => expect(getAiConfig).toHaveBeenCalled())

    fireEvent.change(screen.getByLabelText('接口地址（Endpoint）'), {
      target: { value: 'https://gateway.example.com/v1' },
    })
    fireEvent.change(screen.getByLabelText('输入新密钥'), { target: { value: 'sk-new-key' } })
    fireEvent.click(screen.getByTestId('ai-config-list-models'))

    await waitFor(() => expect(listAiModels).toHaveBeenCalled())
    const payload = listAiModels.mock.calls[0][0]
    expect(payload.llm_endpoint).toBe('https://gateway.example.com/v1')
    expect(payload.llm_api_key).toBe('sk-new-key')
    expect(payload.llm_timeout_seconds).toBe(60)
    expect('channelId' in payload).toBe(false)
  })

  it('成功后模型名称变为可下拉选择，并提示共 N 个模型', async () => {
    listAiModels.mockResolvedValue({
      ok: true,
      models: ['deepseek-chat', 'deepseek-reasoner', 'deepseek-vision'],
      count: 3,
    })

    render(<AiDetection />)
    await waitFor(() => expect(getAiConfig).toHaveBeenCalled())
    fireEvent.click(screen.getByTestId('ai-config-list-models'))

    await waitFor(() => expect(screen.getByText(/共 3 个模型/)).toBeTruthy())
    // 模型名称输入框仍然可用（freeSolo：可下拉也可手输）
    expect(screen.getByLabelText('模型名称')).toBeTruthy()
    // 下拉包含返回的模型 id（scope 到 LLM 卡片：页面上现有两个 combobox，模型路径也是一个）
    const llmCard = screen.getByText('LLM 大模型（AI 修复建议 / 智能分析）').closest('.MuiPaper-root')
    fireEvent.mouseDown(within(llmCard).getByLabelText('模型名称'))
    expect(await screen.findByText('deepseek-reasoner')).toBeTruthy()
  })

  it('失败时在提示区展示可读错误（404 → 手动填写指引）', async () => {
    listAiModels.mockResolvedValue({ ok: false, message: '该网关不支持 /models 模型列表端点（HTTP 404），请手动填写模型名' })

    render(<AiDetection />)
    await waitFor(() => expect(getAiConfig).toHaveBeenCalled())
    fireEvent.click(screen.getByTestId('ai-config-list-models'))

    await waitFor(() => expect(screen.getByText(/该网关不支持 \/models 模型列表端点/)).toBeTruthy())
  })

  it('从列表选中模型后，模型名称字段落入所选值（不自动选第一个）', async () => {
    listAiModels.mockResolvedValue({
      ok: true,
      models: ['alpha-model', 'beta-model'],
      count: 2,
    })

    render(<AiDetection />)
    await waitFor(() => expect(getAiConfig).toHaveBeenCalled())
    fireEvent.click(screen.getByTestId('ai-config-list-models'))
    await waitFor(() => expect(screen.getByText(/共 2 个模型/)).toBeTruthy())

    // 拉取成功但未主动选择时，模型名称仍为空（不自动选中第一项）
    expect(screen.getByLabelText('模型名称').value).toBe('')

    // scope 到 LLM 卡片（页面现有两个 combobox：模型路径 2026-12-17 起也是）
    const llmCard = screen.getByText('LLM 大模型（AI 修复建议 / 智能分析）').closest('.MuiPaper-root')
    fireEvent.mouseDown(within(llmCard).getByLabelText('模型名称'))
    fireEvent.click(await screen.findByText('beta-model'))

    await waitFor(() => expect(screen.getByLabelText('模型名称').value).toBe('beta-model'))
  })

  it('拉取进行中按钮显示「获取中…」并禁用', async () => {
    let resolveModels
    listAiModels.mockImplementation(() => new Promise((resolve) => { resolveModels = resolve }))

    render(<AiDetection />)
    await waitFor(() => expect(getAiConfig).toHaveBeenCalled())
    fireEvent.click(screen.getByTestId('ai-config-list-models'))

    await waitFor(() => expect(screen.getByTestId('ai-config-list-models').disabled).toBe(true))
    expect(screen.getByText('获取中…')).toBeTruthy()

    resolveModels({ ok: true, models: ['m'], count: 1 })
    await waitFor(() => expect(screen.getByText('获取模型列表')).toBeTruthy())
  })

  it('请求异常时也展示可读错误', async () => {
    listAiModels.mockRejectedValue(new Error('网络中断'))

    render(<AiDetection />)
    await waitFor(() => expect(getAiConfig).toHaveBeenCalled())
    fireEvent.click(screen.getByTestId('ai-config-list-models'))

    await waitFor(() => expect(screen.getByText(/网络中断/)).toBeTruthy())
    expect(screen.getByText('获取模型列表失败')).toBeTruthy()
  })
})