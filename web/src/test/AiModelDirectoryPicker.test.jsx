import React from 'react'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import AiDetection from '../pages/AiDetection'
import { getAiConfig, updateAiConfig, listAiModelDirectories } from '../api/client'

vi.mock('../api/client', () => ({
  getAiConfig: vi.fn(),
  updateAiConfig: vi.fn(),
  listAiModels: vi.fn(),
  listAiModelDirectories: vi.fn(),
  listDatasets: vi.fn(),
  listTrainingJobs: vi.fn(),
  listModelArtifacts: vi.fn(),
  submitTrainingJob: vi.fn(),
  uploadDataset: vi.fn(),
  activateModelArtifact: vi.fn(),
  exportModelOnnx: vi.fn(),
}))

/**
 * 「AI 大模型配置」页 · AI 模型路径可选清单（2026-12-17）。
 *
 * 背景：ai_model_path 一直是手打的容器内绝对路径，管理员看不到容器里挂载了哪些模型。
 * 后端新增 GET /api/system/ai-models（扫 OPENSCA_AI_MODELS_ROOT 下含 config.json 的
 * 子目录）；前端把 TextField 换成 freeSolo Autocomplete：既可下拉选已发现的目录，
 * 也保留手动输入新路径的能力（freeSolo = 手动添加，正是需求原文）。
 */
describe('AI config page · AI 模型路径可选清单', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    getAiConfig.mockResolvedValue({
      ai_enabled: true,
      ai_model_path: '/models/chinese-roberta-wwm-ext',
      ai_threshold: 0.8,
    })
  })

  it('挂载后拉取模型目录清单并渲染下拉选项', async () => {
    listAiModelDirectories.mockResolvedValue({
      root: '/models',
      items: [
        { name: 'chinese-roberta-wwm-ext', path: '/models/chinese-roberta-wwm-ext', hasConfig: true, sizeBytes: 123 },
        { name: 'fine-tuned', path: '/models/fine-tuned', hasConfig: true, sizeBytes: 456 },
      ],
    })

    render(<AiDetection />)

    await waitFor(() => expect(listAiModelDirectories).toHaveBeenCalled())
    // 选项按 path 下发：freeSolo 的候选就是完整容器路径
    fireEvent.mouseDown(screen.getByLabelText('模型路径（容器内绝对路径）'))
    expect(await screen.findByText('/models/fine-tuned')).toBeTruthy()
    expect(screen.getByText('/models/chinese-roberta-wwm-ext')).toBeTruthy()
  })

  it('提示已发现 N 个模型目录；可手动输入新路径', async () => {
    listAiModelDirectories.mockResolvedValue({
      root: '/models',
      items: [
        { name: 'fine-tuned', path: '/models/fine-tuned', hasConfig: true },
        { name: 'chinese-roberta-wwm-ext', path: '/models/chinese-roberta-wwm-ext', hasConfig: true },
      ],
    })

    render(<AiDetection />)

    await waitFor(() => expect(screen.getByText('已发现 2 个模型目录；可手动输入新路径')).toBeTruthy())
  })

  it('拉取失败不阻塞页面：提示 0 个目录，手输路径照常', async () => {
    listAiModelDirectories.mockRejectedValue(new Error('网络错误'))

    render(<AiDetection />)

    await waitFor(() => expect(screen.getByText('已发现 0 个模型目录；可手动输入新路径')).toBeTruthy())
    // 原有保存流程不受影响：保存时 ai_model_path 照常下发
    updateAiConfig.mockResolvedValue({ ai_model_path: '/models/chinese-roberta-wwm-ext' })
    fireEvent.click(screen.getByRole('button', { name: '保存' }))
    await waitFor(() => expect(updateAiConfig).toHaveBeenCalled())
    expect(updateAiConfig.mock.calls[0][0].ai_model_path).toBe('/models/chinese-roberta-wwm-ext')
  })

  it('手动输入新路径（freeSolo）后保存，值原样进 ai_model_path', async () => {
    listAiModelDirectories.mockResolvedValue({ root: '/models', items: [] })

    render(<AiDetection />)
    await waitFor(() => expect(getAiConfig).toHaveBeenCalled())

    const input = screen.getByLabelText('模型路径（容器内绝对路径）')
    fireEvent.change(input, { target: { value: '/models/my-custom-model' } })
    updateAiConfig.mockResolvedValue({ ai_model_path: '/models/my-custom-model' })
    fireEvent.click(screen.getByRole('button', { name: '保存' }))

    await waitFor(() => expect(updateAiConfig).toHaveBeenCalled())
    expect(updateAiConfig.mock.calls[0][0].ai_model_path).toBe('/models/my-custom-model')
  })

  it('点击刷新按钮重新拉取模型目录清单', async () => {
    listAiModelDirectories.mockResolvedValue({ root: '/models', items: [] })

    render(<AiDetection />)
    await waitFor(() => expect(listAiModelDirectories).toHaveBeenCalledTimes(1))

    fireEvent.click(screen.getByTestId('ai-models-refresh'))
    await waitFor(() => expect(listAiModelDirectories).toHaveBeenCalledTimes(2))
  })

  it('从下拉选中目录后，值落入模型路径输入框', async () => {
    listAiModelDirectories.mockResolvedValue({
      root: '/models',
      items: [
        { name: 'fine-tuned', path: '/models/fine-tuned', hasConfig: true },
        { name: 'chinese-roberta-wwm-ext', path: '/models/chinese-roberta-wwm-ext', hasConfig: true },
      ],
    })

    render(<AiDetection />)
    await waitFor(() => expect(listAiModelDirectories).toHaveBeenCalled())

    const input = screen.getByLabelText('模型路径（容器内绝对路径）')
    fireEvent.change(input, { target: { value: 'fine' } })
    fireEvent.click(await screen.findByText('/models/fine-tuned'))

    await waitFor(() => expect(screen.getByLabelText('模型路径（容器内绝对路径）').value).toBe('/models/fine-tuned'))
  })
})
