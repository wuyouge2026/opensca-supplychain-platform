import React from 'react'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import SkillsPage from '../pages/capability/SkillsPage'
import {
  fetchCopilotSkills,
  fetchCopilotSkill,
  createCopilotSkill,
  updateCopilotSkill,
  deleteCopilotSkill,
  uploadCopilotSkill,
} from '../api/skills'

vi.mock('../api/client', () => ({
  getCapabilities: vi.fn().mockResolvedValue({
    skills: { copilotToolCount: 1, copilotTools: ['findings.stats'] },
  }),
}))
vi.mock('../api/skills', () => ({
  fetchCopilotSkills: vi.fn(),
  fetchCopilotSkill: vi.fn(),
  createCopilotSkill: vi.fn(),
  updateCopilotSkill: vi.fn(),
  deleteCopilotSkill: vi.fn(),
  uploadCopilotSkill: vi.fn(),
  SKILL_MD_TEMPLATE: '---\nname: my-skill\ndescription: x\n---\n# 模板',
}))

let admin = true
vi.mock('../hooks/usePermissions', () => ({
  usePermissions: () => ({ permissions: [], roles: admin ? ['ADMIN'] : [], isAdmin: admin, loading: false, has: () => false }),
}))

const ITEMS = [
  { name: 'platform-operations', description: '平台操作地图', valid: true, fileCount: 0, scriptCount: 0, updatedAt: '2026-12-19T00:00:00Z' },
  { name: 'dengbao-baseline-guide', description: '等保口径', valid: false, fileCount: 2, scriptCount: 1, updatedAt: '2026-12-19T00:00:00Z' },
]

function renderPage() {
  return render(
    <MemoryRouter>
      <SkillsPage />
    </MemoryRouter>,
  )
}

describe('技能页 · Copilot 技能包管理（2026-12-19）', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    admin = true
    localStorage.clear()
    fetchCopilotSkills.mockResolvedValue({ items: ITEMS })
    fetchCopilotSkill.mockResolvedValue({
      name: 'platform-operations',
      skillMd: '---\nname: platform-operations\ndescription: x\n---\n# 标题',
      files: [],
    })
    createCopilotSkill.mockResolvedValue({ name: 'my-skill' })
    updateCopilotSkill.mockResolvedValue({ name: 'platform-operations' })
    deleteCopilotSkill.mockResolvedValue({ deleted: true, name: 'platform-operations' })
    uploadCopilotSkill.mockResolvedValue({ name: 'uploaded-skill' })
  })

  it('管理员：列表渲染 + valid 标记 + 新建/编辑/删除按钮可见', async () => {
    renderPage()
    await waitFor(() => expect(screen.getByTestId('skills-list')).toBeTruthy())
    expect(screen.getByText('platform-operations')).toBeTruthy()
    expect(screen.getByText('平台操作地图')).toBeTruthy()
    expect(screen.getByText('包不合法')).toBeTruthy()
    expect(screen.getByTestId('skills-create')).toBeTruthy()
    expect(screen.getByTestId('skill-edit-platform-operations')).toBeTruthy()
    expect(screen.getByTestId('skill-delete-platform-operations')).toBeTruthy()
  })

  it('非管理员：只见列表，无新建/编辑/删除/上传按钮', async () => {
    admin = false
    renderPage()
    await waitFor(() => expect(screen.getByTestId('skills-list')).toBeTruthy())
    expect(screen.queryByTestId('skills-create')).toBeNull()
    expect(screen.queryByTestId('skills-upload')).toBeNull()
    expect(screen.queryByTestId('skill-edit-platform-operations')).toBeNull()
    expect(screen.queryByTestId('skill-delete-platform-operations')).toBeNull()
  })

  it('新建技能：填名与 SKILL.md 后调用 createCopilotSkill 并刷新列表', async () => {
    renderPage()
    await waitFor(() => expect(screen.getByTestId('skills-create')).toBeTruthy())
    fireEvent.click(screen.getByTestId('skills-create'))
    fireEvent.change(screen.getByTestId('skill-editor-name'), { target: { value: 'my-skill' } })
    fireEvent.change(screen.getByTestId('skill-editor-md'), {
      target: { value: '---\nname: my-skill\ndescription: 测试技能\n---\n# 正文' },
    })
    fireEvent.click(screen.getByTestId('skill-editor-save'))
    await waitFor(() => expect(createCopilotSkill).toHaveBeenCalledTimes(1))
    const arg = createCopilotSkill.mock.calls[0][0]
    expect(arg.name).toBe('my-skill')
    expect(arg.skillMd).toContain('name: my-skill')
    await waitFor(() => expect(fetchCopilotSkills).toHaveBeenCalledTimes(2))
  })

  it('编辑技能：读取详情回填 SKILL.md，保存调用 updateCopilotSkill', async () => {
    renderPage()
    await waitFor(() => expect(screen.getByTestId('skills-list')).toBeTruthy())
    fireEvent.click(screen.getByTestId('skill-edit-platform-operations'))
    await waitFor(() => expect(fetchCopilotSkill).toHaveBeenCalledWith('platform-operations'))
    await waitFor(() => {
      const md = screen.getByTestId('skill-editor-md')
      expect(md.value).toContain('# 标题')
    })
    fireEvent.click(screen.getByTestId('skill-editor-save'))
    await waitFor(() => expect(updateCopilotSkill).toHaveBeenCalledTimes(1))
    expect(updateCopilotSkill.mock.calls[0][0]).toBe('platform-operations')
  })

  it('删除技能：点击删除调用 deleteCopilotSkill 并刷新', async () => {
    renderPage()
    await waitFor(() => expect(screen.getByTestId('skill-delete-platform-operations')).toBeTruthy())
    fireEvent.click(screen.getByTestId('skill-delete-platform-operations'))
    await waitFor(() => expect(deleteCopilotSkill).toHaveBeenCalledWith('platform-operations'))
    await waitFor(() => expect(fetchCopilotSkills).toHaveBeenCalledTimes(2))
  })

  it('上传技能包：缺 SKILL.md 时给出可读提示且不调上传 API', async () => {
    renderPage()
    await waitFor(() => expect(screen.getByTestId('skills-upload-input')).toBeTruthy())
    const input = screen.getByTestId('skills-upload-input')
    const badFile = new File(['x'], 'readme.txt', { type: 'text/plain' })
    fireEvent.change(input, { target: { files: [badFile] } })
    await waitFor(() => expect(screen.getByTestId('skills-notice').textContent).toContain('SKILL.md'))
    expect(uploadCopilotSkill).not.toHaveBeenCalled()

    const skillMd = new File(['---\nname: up-skill\ndescription: x\n---\n# 正文'], 'SKILL.md', { type: 'text/markdown' })
    fireEvent.change(input, { target: { files: [skillMd] } })
    await waitFor(() => expect(uploadCopilotSkill).toHaveBeenCalledTimes(1))
    const form = uploadCopilotSkill.mock.calls[0][0]
    expect(form.get('SKILL.md')).toBeTruthy()
  })
})
