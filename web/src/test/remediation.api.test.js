import { beforeEach, describe, expect, it, vi } from 'vitest'
import request from '../sdk/request'
import {
  changeRemediationPlanStatus,
  createRemediationPlan,
  listRemediationPlans,
  updateRemediationPlan,
} from '../api/remediation'

vi.mock('../sdk/request', () => ({ default: vi.fn() }))

beforeEach(() => {
  vi.clearAllMocks()
  request.mockResolvedValue({ data: {} })
})

describe('remediation API module', () => {
  it('listRemediationPlans 把 projectId/status/overdue=true 交给服务端并归一化响应', async () => {
    request.mockResolvedValue({
      data: {
        items: [{ id: 1 }],
        total: 1,
        byStatus: { OPEN: 1 },
        overdue: 2,
        matched: 1,
      },
    })

    const result = await listRemediationPlans({
      projectId: '7',
      status: 'OPEN',
      overdue: true,
      ignored: 'x',
    })

    expect(request).toHaveBeenCalledWith({
      method: 'get',
      url: '/remediation-plans',
      params: { projectId: '7', status: 'OPEN', overdue: true },
    })
    expect(result).toEqual({
      items: [{ id: 1 }],
      total: 1,
      byStatus: { OPEN: 1 },
      overdue: 2,
      matched: 1,
    })
  })

  it('listRemediationPlans 不发送空过滤参数，缺失响应字段兜底归一化', async () => {
    request.mockResolvedValue({ data: { items: null, total: 'bad' } })

    const result = await listRemediationPlans()

    expect(request).toHaveBeenCalledWith({
      method: 'get',
      url: '/remediation-plans',
      params: {},
    })
    expect(result).toEqual({
      items: [],
      total: 0,
      byStatus: {},
      overdue: 0,
      matched: 0,
    })
  })

  it('create/update/status 使用正确的 method、路径与 JSON body', async () => {
    const createBody = { projectId: 7, title: '升级 lodash', strategy: 'MITIGATE' }
    const updateBody = {
      title: '升级 lodash 到 4.17.21',
      strategy: 'MITIGATE',
      owner: '张三',
      dueDate: '2027-01-15',
      measures: '升级并复测',
    }
    const statusBody = { status: 'DONE', verificationNote: '复测通过' }

    await createRemediationPlan(createBody)
    expect(request).toHaveBeenLastCalledWith({
      method: 'post',
      url: '/remediation-plans',
      data: createBody,
    })

    await updateRemediationPlan(42, updateBody)
    expect(request).toHaveBeenLastCalledWith({
      method: 'put',
      url: '/remediation-plans/42',
      data: updateBody,
    })

    await changeRemediationPlanStatus(42, statusBody)
    expect(request).toHaveBeenLastCalledWith({
      method: 'post',
      url: '/remediation-plans/42/status',
      data: statusBody,
    })
  })

  it('后端 409/400 的中文 message 提到 err.message 并保留 status', async () => {
    request.mockRejectedValue(
      Object.assign(new Error('Request failed'), {
        response: { status: 409, data: { message: '整改计划状态不允许从 OPEN 变为 DONE' } },
      }),
    )

    await expect(changeRemediationPlanStatus(42, { status: 'DONE' })).rejects.toMatchObject({
      message: '整改计划状态不允许从 OPEN 变为 DONE',
      status: 409,
    })
  })
})
