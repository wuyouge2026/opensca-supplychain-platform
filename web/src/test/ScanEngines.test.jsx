import React from 'react'
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { cleanup, render, screen, fireEvent, waitFor, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import Scan from '../pages/Scan'
import {
  fetchCurrentUser,
  submitScan,
  checkBackendStatus,
  uploadFileDirect,
  createObjectScan,
  fetchProjects,
} from '../api/client'

/**
 * 「扫描引擎」勾选区（per-engine selection，2026-12-14）。
 *
 * 契约见 docs/superpowers/specs/2026-12-14-per-engine-selection-design.md：
 * - 默认全勾（8 项）→ 与改造前行为一致；
 * - 勾选结果必须真的进入提交载荷（否则界面勾了不生效 = 欺骗）；
 * - 全部取消时前端先拦下并给可读原因，**不调后端**（后端 `[]` 是 400）。
 *
 * 这里只 mock 网络函数，`buildScanRequest` 走真实实现：断言的是"发出去的字段"，
 * 而不是"某个中间函数被调用过"。
 */

vi.mock('../api/client', async (importOriginal) => {
  const actual = await importOriginal()
  return {
    ...actual,
    fetchCurrentUser: vi.fn(),
    submitScan: vi.fn(),
    checkBackendStatus: vi.fn(),
    uploadFileDirect: vi.fn(),
    createObjectScan: vi.fn(),
    fetchProjects: vi.fn(() => Promise.resolve([])),
  }
})

vi.mock('../hooks/useActiveCustomer', () => ({ useActiveCustomer: () => null }))

const ENGINE_PAYLOAD_DEFAULT = [
  'trivy',
  'semgrep',
  'depreach',
  'osvscanner',
  'provenance',
  'code_clone',
  'dast',
  'zizmor',
]

function renderPage() {
  return render(
    <MemoryRouter initialEntries={['/scan/create']}>
      <Scan />
    </MemoryRouter>,
  )
}

function engineCheckboxes() {
  return within(screen.getByTestId('scan-engine-picker')).getAllByRole('checkbox')
}

function engineCheckbox(name) {
  return within(screen.getByTestId('scan-engine-picker')).getByRole('checkbox', { name: new RegExp(name) })
}

async function renderAuthorized() {
  fetchCurrentUser.mockResolvedValue({ permissions: ['scan:create'] })
  const view = renderPage()
  await screen.findByRole('button', { name: /开始扫描/ })
  return view
}

async function fillProjectPath(value = '/path/to/project') {
  fireEvent.change(screen.getByLabelText('项目路径'), { target: { value } })
}

async function attachFile(container, name = 'app.zip') {
  const input = container.querySelector('input[type="file"]')
  const file = new File(['zip-content'], name, { type: 'application/zip' })
  fireEvent.change(input, { target: { files: [file] } })
  return file
}

beforeEach(() => {
  vi.clearAllMocks()
  checkBackendStatus.mockResolvedValue({ online: true })
  submitScan.mockResolvedValue({ scan_id: 42, id: 42 })
  createObjectScan.mockResolvedValue({ id: 7 })
  uploadFileDirect.mockResolvedValue('object-key-1')
  fetchProjects.mockResolvedValue([])
})

afterEach(() => {
  cleanup()
})

describe('新建扫描 · 扫描引擎勾选', () => {
  it('未选择制品时提交按钮禁用，避免无文件提交卡死', async () => {
    await renderAuthorized()
    expect(screen.getByRole('button', { name: /开始扫描/ }).disabled).toBe(true)
  })

  it('默认勾选全部 8 个引擎，并显示已选数量', async () => {
    await renderAuthorized()

    const boxes = engineCheckboxes()
    expect(boxes).toHaveLength(8)
    expect(boxes.every((box) => box.checked)).toBe(true)

    // 8 个界面文案来自 scanner 的 stage 注册表（键名与文案一一对应）
    for (const name of ['Trivy', 'Semgrep', 'DepReach', 'OSV', '构建溯源', '代码克隆', 'DAST', 'zizmor']) {
      expect(engineCheckbox(name)).toBeTruthy()
    }
    // 不在 8 项之内的东西不得出现（guarddog 未接入编排，靠「恶意包检测」开关）
    expect(within(screen.getByTestId('scan-engine-picker')).queryByText(/guarddog/i)).toBeNull()
    expect(within(screen.getByTestId('scan-engine-picker')).queryByText(/恶意包检测/)).toBeNull()

    expect(screen.getByText('已选 8/8')).toBeTruthy()
  })

  it('取消一个引擎后，提交载荷里只剩其余 7 个', async () => {
    const { container } = await renderAuthorized()
    await attachFile(container)

    fireEvent.click(engineCheckbox('Trivy'))
    expect(screen.getByText('已选 7/8')).toBeTruthy()

    fireEvent.click(screen.getByRole('button', { name: /开始扫描/ }))

    await waitFor(() => expect(createObjectScan).toHaveBeenCalled())
    const payload = createObjectScan.mock.calls[0][0]
    expect(payload.enabledEngines).toEqual(ENGINE_PAYLOAD_DEFAULT.filter((k) => k !== 'trivy'))
    expect(payload.enabledEngines).toHaveLength(7)
  })

  it('直传通道（JSON 体）把勾选放在 enabledEngines 里', async () => {
    const { container } = await renderAuthorized()
    await attachFile(container)

    fireEvent.click(engineCheckbox('DAST'))
    fireEvent.click(screen.getByRole('button', { name: /开始扫描/ }))

    await waitFor(() => expect(createObjectScan).toHaveBeenCalled())
    const payload = createObjectScan.mock.calls[0][0]
    expect(payload.enabledEngines).toEqual(ENGINE_PAYLOAD_DEFAULT.filter((k) => k !== 'dast'))
    expect(uploadFileDirect).toHaveBeenCalled()
    // 上传成功后不应再走 multipart 兜底
    expect(submitScan).not.toHaveBeenCalled()
  })

  it('直传失败回退 multipart 时，引擎以重复参数提交（后端规范形态）', async () => {
    uploadFileDirect.mockRejectedValue(new Error('直传中断'))
    const { container } = await renderAuthorized()
    await attachFile(container)

    fireEvent.click(engineCheckbox('zizmor'))
    fireEvent.click(screen.getByRole('button', { name: /开始扫描/ }))

    await waitFor(() => expect(submitScan).toHaveBeenCalled())
    const body = submitScan.mock.calls[0][0]
    expect(body instanceof FormData).toBe(true)
    expect(body.getAll('enabledEngines')).toEqual(ENGINE_PAYLOAD_DEFAULT.filter((k) => k !== 'zizmor'))
  })

  it('全部取消勾选时拦下提交：给可读原因，且不调用任何后端接口', async () => {
    const { container } = await renderAuthorized()
    await attachFile(container)

    for (const box of engineCheckboxes()) fireEvent.click(box)
    expect(screen.getByText('已选 0/8')).toBeTruthy()
    expect(screen.getByTestId('scan-engines-empty')).toBeTruthy()

    fireEvent.click(screen.getByRole('button', { name: /开始扫描/ }))

    const error = await screen.findByTestId('scan-submit-error')
    expect(error.textContent).toContain('至少选择一个扫描引擎')
    // 前端拦下：不探活、不提交、不建任务（后端 [] 是 400，不能靠它兜底）
    expect(checkBackendStatus).not.toHaveBeenCalled()
    expect(submitScan).not.toHaveBeenCalled()
    expect(createObjectScan).not.toHaveBeenCalled()
    expect(uploadFileDirect).not.toHaveBeenCalled()
  })

  it('既有 13 个检测开关仍然原样进入提交载荷', async () => {
    const { container } = await renderAuthorized()
    await attachFile(container)

    // 检测开关是 MUI Switch（DOM 上仍是 role=checkbox）；引擎级开关自带 aria-label 前缀
    fireEvent.click(screen.getByRole('checkbox', { name: '恶意包检测' }))
    fireEvent.click(screen.getByRole('checkbox', { name: /engine-secretScan/ }))
    fireEvent.click(screen.getByRole('button', { name: /开始扫描/ }))

    await waitFor(() => expect(createObjectScan).toHaveBeenCalled())
    const { flags, enabledEngines } = createObjectScan.mock.calls[0][0]
    expect(flags).toMatchObject({
      cnVuln: true,
      malicious: false,
      sourceRisk: true,
      versionPolicy: true,
      licenseCheck: true,
      secretScan: true,
      provenanceCheck: false,
      codeClone: false,
      containerCheck: false,
      lifecycleCheck: false,
      activityCheck: false,
      cicdCheck: false,
      misconfig: false,
    })
    expect(enabledEngines).toEqual(ENGINE_PAYLOAD_DEFAULT)
  })
})
