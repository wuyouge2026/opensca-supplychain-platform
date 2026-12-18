import React from 'react'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import AiDetection from '../pages/AiDetection'
import { getAiConfig, listAiModels } from '../api/client'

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
 * 复现用户报告：点选下拉项后「模型不能选择」。
 * 模拟：获取模型列表成功 → mouseDown 打开下拉 → 点击选项 → 断言输入框值已变为该模型。
 */
describe('复现：模型下拉无法选择', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    getAiConfig.mockResolvedValue({
      ai_threshold: 0.8,
      llm_endpoint: 'http://10.110.64.242:3425/v1',
      llm_model: '',
      hasLlmApiKey: true,
    })
  })

  it('点选下拉项后模型名称应更新为所选模型', async () => {
    listAiModels.mockResolvedValue({
      ok: true,
      models: ['qagentwork/qax-codegen/deepseek-flash', 'qax/Qwen4-35B-A3B'],
      count: 2,
    })

    render(<AiDetection />)
    await waitFor(() => expect(getAiConfig).toHaveBeenCalled())

    fireEvent.click(screen.getByTestId('ai-config-list-models'))
    await waitFor(() => expect(screen.getByText(/共 2 个模型/)).toBeTruthy())

    const input = screen.getByLabelText('模型名称')
    fireEvent.mouseDown(input)
    // 点选第一项
    const option = await screen.findByText('qagentwork/qax-codegen/deepseek-flash')
    fireEvent.click(option)

    // 断言输入框值变成所选模型
    expect(screen.getByLabelText('模型名称').value).toBe('qagentwork/qax-codegen/deepseek-flash')
  })
})
