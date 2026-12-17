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
  listCustomRuleDirectories,
  addCustomRuleDirectory,
  removeCustomRuleDirectory,
} from '../api/client'

/**
 * 「自定义规则目录」可选清单 + 持久化管理（2026-12-17 断链修复配套）。
 *
 * - 高级配置的「自定义规则目录」是 freeSolo Autocomplete：选项来自
 *   GET /api/system/custom-rule-dirs（注册表 ∪ 自动发现），也可手输新路径；
 * - 「管理规则目录」对话框：列注册表（source 徽标）、手动添加（POST）、移除（DELETE）——
 *   ADMIN-only（usePermissions().isAdmin，与系统设置页同一判定入口）；
 * - 提交链路：JSON 体带 customRulesPath（CreateObjectScanRequest 字段），multipart 回退
 *   FormData 带 customRulesPath 参数（后端 @RequestParam 同名）——断链修复后值真正到达扫描器。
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
    listCustomRuleDirectories: vi.fn(),
    addCustomRuleDirectory: vi.fn(),
    removeCustomRuleDirectory: vi.fn(),
  }
})

vi.mock('../hooks/useActiveCustomer', () => ({ useActiveCustomer: () => null }))

const RULE_DIRS = {
  root: '/app/data/custom-rules',
  items: [
    { name: 'team-java', path: '/app/data/custom-rules/team-java', ruleFiles: 3, source: 'auto' },
    { name: 'manual-dir', path: '/app/data/custom-rules/manual-dir', ruleFiles: 1, source: 'registry' },
  ],
}

function renderPage() {
  return render(
    <MemoryRouter initialEntries={['/scan/create']}>
      <Scan />
    </MemoryRouter>,
  )
}

async function renderAuthorized() {
  fetchCurrentUser.mockResolvedValue({ permissions: ['scan:create'], roles: ['ADMIN'] })
  const view = renderPage()
  await screen.findByRole('button', { name: /开始扫描/ })
  return view
}

beforeEach(() => {
  vi.clearAllMocks()
  checkBackendStatus.mockResolvedValue({ online: true })
  submitScan.mockResolvedValue({ scan_id: 42, id: 42 })
  createObjectScan.mockResolvedValue({ id: 7 })
  uploadFileDirect.mockResolvedValue('object-key-1')
  fetchProjects.mockResolvedValue([])
  listCustomRuleDirectories.mockResolvedValue(RULE_DIRS)
  addCustomRuleDirectory.mockResolvedValue({ added: true })
  removeCustomRuleDirectory.mockResolvedValue({ removed: true })
})

afterEach(() => {
  cleanup()
})

describe('新建扫描 · 自定义规则目录可选清单', () => {
  it('下拉候选来自 custom-rule-dirs（含规则文件数），并可选中填入输入框', async () => {
    await renderAuthorized()

    await waitFor(() => expect(listCustomRuleDirectories).toHaveBeenCalled())

    const input = screen.getByTestId('custom-rules-input')
    fireEvent.change(input, { target: { value: 'team' } })
    const option = await screen.findByText('team-java (3 个规则文件)')
    fireEvent.click(option)

    await waitFor(() => expect(screen.getByTestId('custom-rules-input').value).toBe('/app/data/custom-rules/team-java'))
  })

  it('留空提示：仅使用内置规则与 RuleHub 分发的规则库', async () => {
    await renderAuthorized()

    expect(screen.getByTestId('custom-rules-hint').textContent).toContain('留空=仅使用内置规则与 RuleHub 分发的规则库')
  })

  it('手动输入新路径（freeSolo）进入提交载荷的 customRulesPath（JSON 直传通道）', async () => {
    const { container } = await renderAuthorized()
    const input = screen.getByTestId('custom-rules-input')
    fireEvent.change(input, { target: { value: '/app/data/custom-rules/my-own' } })

    const file = new File(['zip-content'], 'app.zip', { type: 'application/zip' })
    fireEvent.change(container.querySelector('input[type="file"]'), { target: { files: [file] } })
    fireEvent.click(screen.getByRole('button', { name: /开始扫描/ }))

    await waitFor(() => expect(createObjectScan).toHaveBeenCalled())
    expect(createObjectScan.mock.calls[0][0].customRulesPath).toBe('/app/data/custom-rules/my-own')
  })

  it('multipart 回退通道：FormData 带 customRulesPath 参数（后端 @RequestParam 同名）', async () => {
    const { container } = await renderAuthorized()
    uploadFileDirect.mockRejectedValue(new Error('直传中断'))
    const input = screen.getByTestId('custom-rules-input')
    fireEvent.change(input, { target: { value: '/app/data/custom-rules/my-own' } })

    const file = new File(['zip-content'], 'app.zip', { type: 'application/zip' })
    fireEvent.change(container.querySelector('input[type="file"]'), { target: { files: [file] } })
    fireEvent.click(screen.getByRole('button', { name: /开始扫描/ }))

    await waitFor(() => expect(submitScan).toHaveBeenCalled())
    const body = submitScan.mock.calls[0][0]
    expect(body instanceof FormData).toBe(true)
    expect(body.get('customRulesPath')).toBe('/app/data/custom-rules/my-own')
  })
})

describe('新建扫描 · 管理规则目录对话框（ADMIN-only）', () => {
  it('管理员可打开对话框，列表带 source 徽标，可添加与移除', async () => {
    await renderAuthorized()

    fireEvent.click(screen.getByTestId('manage-rule-dirs-open'))
    const dialog = await screen.findByTestId('manage-rule-dirs-dialog')
    // 注册表/自动发现都列出，且带来源徽标
    await waitFor(() => {
      expect(within(dialog).getByText('manual-dir').textContent).toBeTruthy()
    })
    expect(within(dialog).getAllByText(/registry|auto/).length).toBeGreaterThan(0)
    expect(within(dialog).getByText('team-java')).toBeTruthy()

    // 手动添加：填路径 → POST → 列表刷新
    const pathInput = within(dialog).getByTestId('manage-rule-dirs-input')
    fireEvent.change(pathInput, { target: { value: '/app/data/custom-rules/new-one' } })
    fireEvent.click(within(dialog).getByTestId('manage-rule-dirs-add'))
    await waitFor(() => expect(addCustomRuleDirectory).toHaveBeenCalledWith('/app/data/custom-rules/new-one'))
    // 移除注册表项：DELETE
    fireEvent.click(within(dialog).getAllByTestId('manage-rule-dirs-remove')[0])
    await waitFor(() => expect(removeCustomRuleDirectory).toHaveBeenCalled())
  })

  it('非管理员不渲染「管理规则目录」入口（fail-closed）', async () => {
    fetchCurrentUser.mockResolvedValue({ permissions: ['scan:create'], roles: ['USER'] })
    renderPage()
    await screen.findByRole('button', { name: /开始扫描/ })

    expect(screen.queryByTestId('manage-rule-dirs-open')).toBeNull()
  })
})
