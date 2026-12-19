import { beforeEach, describe, expect, it, vi } from 'vitest'
import request from '../sdk/request'
import { changeProjectStatus, PROJECT_STATUS_LABELS, PROJECT_STATUS_TRANSITIONS } from '../api/projects'
import { advanceProjectStage } from '../api/stages'

vi.mock('../sdk/request', () => ({ default: vi.fn() }))

beforeEach(() => {
  vi.clearAllMocks()
  request.mockResolvedValue({ data: {} })
})

describe('项目状态六态 API 模块（P1）', () => {
  it('changeProjectStatus 用 POST /projects/:id/status 发送 status 与 reason', async () => {
    request.mockResolvedValue({ data: { projectId: 7, from: 'ACTIVE', to: 'PENDING_FIX' } })

    const result = await changeProjectStatus(7, { status: 'PENDING_FIX', reason: '发现高危未处置' })

    expect(request).toHaveBeenCalledWith({
      method: 'post',
      url: '/projects/7/status',
      data: { status: 'PENDING_FIX', reason: '发现高危未处置' },
    })
    expect(result).toEqual({ projectId: 7, from: 'ACTIVE', to: 'PENDING_FIX' })
  })

  it('changeProjectStatus 对 id 做 URL 编码并允许省略 reason', async () => {
    await changeProjectStatus('a b', { status: 'ACTIVE' })

    expect(request).toHaveBeenCalledWith({
      method: 'post',
      url: '/projects/a%20b/status',
      data: { status: 'ACTIVE' },
    })
  })

  it('409 非法跃迁时把服务端中文 message 提到 err.message 并保留 status', async () => {
    request.mockRejectedValue({
      response: { status: 409, data: { message: '项目状态不允许从 ACTIVE 变更为 CLOSED_LOOP（允许: PENDING_FIX/PENDING_VERIFY）' } },
    })

    await expect(changeProjectStatus(7, { status: 'CLOSED_LOOP' })).rejects.toMatchObject({
      message: '项目状态不允许从 ACTIVE 变更为 CLOSED_LOOP（允许: PENDING_FIX/PENDING_VERIFY）',
      status: 409,
    })
  })

  it('六态中文标签与流转矩阵覆盖全部状态', () => {
    expect(PROJECT_STATUS_LABELS).toEqual({
      DRAFT: '草稿',
      ACTIVE: '进行中',
      PENDING_FIX: '待整改',
      PENDING_VERIFY: '待验证',
      CLOSED_LOOP: '已闭环',
      ARCHIVED: '已归档',
    })
    expect(PROJECT_STATUS_TRANSITIONS).toEqual({
      DRAFT: ['ACTIVE'],
      ACTIVE: ['PENDING_FIX', 'PENDING_VERIFY'],
      PENDING_FIX: ['ACTIVE', 'PENDING_VERIFY'],
      PENDING_VERIFY: ['CLOSED_LOOP'],
      CLOSED_LOOP: ['ARCHIVED'],
      ARCHIVED: ['ACTIVE'],
    })
  })
})

describe('阶段 API 门禁透传（P1）', () => {
  it('advanceProjectStage 的 409 把 body.gate 提到 err.gate', async () => {
    const gate = {
      passed: false,
      failures: [
        { rule: 'auto_scan_no_completed_scan', message: '自动化检测未完成：尚无已完成的扫描任务' },
        { rule: 'trusted_verify_no_artifact_hash', message: '制品哈希未留档，请重新上传制品或等待补算' },
      ],
    }
    request.mockRejectedValue({
      response: { status: 409, data: { message: '阶段 2 准出条件未通过', gate } },
    })

    await expect(advanceProjectStage(7, 2, { status: 'COMPLETED' })).rejects.toMatchObject({
      message: '阶段 2 准出条件未通过',
      status: 409,
      gate,
    })
  })

  it('非门禁错误（普通 409/网络错误）时 err.gate 为 null', async () => {
    request.mockRejectedValue({
      response: { status: 409, data: { message: '阶段 2 已是 COMPLETED（终态）' } },
    })

    await expect(advanceProjectStage(7, 2, { status: 'IN_PROGRESS' })).rejects.toMatchObject({
      status: 409,
      gate: null,
    })
  })
})
