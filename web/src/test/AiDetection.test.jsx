import React from 'react'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import AiDetection from '../pages/AiDetection'
import { getAiConfig, updateAiConfig } from '../api/client'

vi.mock('../api/client', () => ({
  getAiConfig: vi.fn(),
  updateAiConfig: vi.fn(),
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

    fireEvent.click(screen.getByRole('button', { name: /保存/ }))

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
    fireEvent.click(screen.getByRole('button', { name: /保存/ }))

    await waitFor(() => expect(updateAiConfig).toHaveBeenCalled())
    expect(updateAiConfig.mock.calls[0][0].llm_api_key).toBe('sk-test-key')
  })
})