import React from 'react'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import ModelManagement from '../components/ModelManagement'
import {
  activateModelArtifact,
  exportModelOnnx,
  getAiConfig,
  listDatasets,
  listModelArtifacts,
  listTrainingJobs,
  submitTrainingJob,
  updateAiConfig,
  getOnnxDownloadUrl,
  downloadWithAuth,
} from '../api/client'

vi.mock('../api/client', () => ({
  getAiConfig: vi.fn(),
  listDatasets: vi.fn(),
  listTrainingJobs: vi.fn(),
  listModelArtifacts: vi.fn(),
  submitTrainingJob: vi.fn(),
  uploadDataset: vi.fn(),
  activateModelArtifact: vi.fn(),
  exportModelOnnx: vi.fn(),
  updateAiConfig: vi.fn(),
  getOnnxDownloadUrl: vi.fn(
    (version, quantize) =>
      `/api/system/models/artifacts/${version}/onnx/download${quantize ? `?quantize=${quantize}` : ''}`,
  ),
  downloadWithAuth: vi.fn(),
}))

const DATASET = {
  dataset_id: 'ds_1', filename: 'dataset.json', sha256: 'abcdef1234567890',
  created_by: 'admin', created_at: '2026-09-17 03:30:47',
  stats: { valid: 24, positive: 12, negative: 12, invalid: 0 },
}
const JOB = {
  job_id: 'job_1', dataset_id: 'ds_1', status: 'succeeded', progress: 100,
  message: '训练完成', created_by: 'admin', created_at: '2026-09-17 03:45:00',
}
const ARTIFACT = {
  version: 'ft_1', path: '/app/data/models/ft_1', created_by: 'admin', created_at: '2026-09-17 03:45:16',
  dataset_id: 'ds_1', dataset_sha256: 'abcdef1234567890',
  params: { num_epochs: 1, batch_size: 4 },
  metrics: { f1: 0.9, accuracy: 0.92, precision: 0.88, recall: 0.93 },
  fingerprint: { file_count: 3, total_bytes: 409600 },
  inference_only: true,
}

const ARTIFACT2 = {
  ...ARTIFACT,
  version: 'ft_2',
  path: '/app/data/models/ft_2',
  metrics: { f1: 0.8, accuracy: 0.85, precision: 0.82, recall: 0.79 },
  onnx: { exported_at: '2026-09-17 04:00:00', files: ['model.onnx', 'tokenizer.json'] },
}

function mockOk(overrides = {}) {
  listDatasets.mockResolvedValue(overrides.datasets ?? [DATASET])
  listTrainingJobs.mockResolvedValue(overrides.jobs ?? [JOB])
  listModelArtifacts.mockResolvedValue(overrides.artifacts ?? [ARTIFACT])
  getAiConfig.mockResolvedValue({ ai_model_path: overrides.modelPath ?? '/models/chinese-roberta-wwm-ext' })
}

describe('Model management page', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  it('展示数据集、训练作业与模型产物', async () => {
    mockOk({ modelPath: '/app/data/models/ft_1' })

    render(<ModelManagement />)

    await waitFor(() => expect(screen.getAllByText('ds_1').length).toBeGreaterThan(0))
    expect(screen.getByText('job_1')).toBeTruthy()
    expect(screen.getByText('ft_1')).toBeTruthy()
    expect(screen.getByText('在用')).toBeTruthy()               // 当前启用版本标记
    expect(screen.getByText(/f1 0.900/)).toBeTruthy()            // 指标展示
    expect(screen.getByText(/400\.0 KB/)).toBeTruthy()           // 体积格式化（仅推理文件后很小）
  })

  it('样本量不足时提示真实效果所需规模', async () => {
    mockOk()

    render(<ModelManagement />)

    await waitFor(() => expect(screen.getByText(/样本偏少/)).toBeTruthy())
  })

  it('403 时降级为“需要管理员权限”', async () => {
    const forbidden = Object.assign(new Error('forbidden'), { status: 403 })
    listDatasets.mockRejectedValue(forbidden)
    listTrainingJobs.mockResolvedValue([])
    listModelArtifacts.mockResolvedValue([])
    getAiConfig.mockResolvedValue({})

    render(<ModelManagement />)

    await waitFor(() => expect(screen.getByText('需要管理员权限')).toBeTruthy())
  })

  it('启用产物、切回预训练模型、导出 ONNX 各自调用对应接口', async () => {
    // 当前在用 ft_1 → “切回预训练模型”可用；ft_2 未启用但已导出过 ONNX → 按钮为“重新导出 ONNX”
    mockOk({ modelPath: '/app/data/models/ft_1', artifacts: [ARTIFACT, ARTIFACT2] })
    activateModelArtifact.mockResolvedValue({ ai_model_path: '/app/data/models/ft_2' })
    exportModelOnnx.mockResolvedValue({ status: 'ok', artifact: { onnx: { files: ['model.onnx'] } } })
    updateAiConfig.mockResolvedValue({ ai_model_path: '/models/chinese-roberta-wwm-ext' })

    render(<ModelManagement />)
    await waitFor(() => expect(screen.getByText('ft_1')).toBeTruthy())

    fireEvent.click(screen.getByRole('button', { name: '启用' }))
    await waitFor(() => expect(activateModelArtifact).toHaveBeenCalledWith('ft_2'))

    // 两个产物都有“导出并下载”按钮：取第一行（ft_1）
    // 关键契约：导出必须**同时**触发附件下载（产物目录在服务端，只导出等于用户拿不到文件）
    fireEvent.click(screen.getAllByRole('button', { name: /导出并下载/ })[0])
    await waitFor(() => expect(exportModelOnnx).toHaveBeenCalledWith('ft_1', ''))
    await waitFor(() => expect(downloadWithAuth).toHaveBeenCalledTimes(1))
    expect(downloadWithAuth.mock.calls[0][0]).toBe('/api/system/models/artifacts/ft_1/onnx/download')

    fireEvent.click(screen.getByRole('button', { name: /切回预训练模型/ }))
    await waitFor(() =>
      expect(updateAiConfig).toHaveBeenCalledWith({ ai_model_path: '/models/chinese-roberta-wwm-ext' })
    )
  })

  it('提交训练时只发送白名单参数', async () => {
    mockOk()
    submitTrainingJob.mockResolvedValue({ job_id: 'job_2', status: 'queued' })

    render(<ModelManagement />)
    await waitFor(() => expect(screen.getByText('ft_1')).toBeTruthy())

    fireEvent.click(screen.getByRole('button', { name: /提交训练/ }))

    await waitFor(() => expect(submitTrainingJob).toHaveBeenCalled())
    const payload = submitTrainingJob.mock.calls[0][0]
    expect(payload.dataset_id).toBe('ds_1')
    expect(Object.keys(payload.params).sort()).toEqual(
      ['batch_size', 'learning_rate', 'max_length', 'num_epochs']
    )
  })
})