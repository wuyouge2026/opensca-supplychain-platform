import React from 'react'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import SBOMCenter, { readSbomFile } from '../pages/SBOMCenter'
import { fetchSbomProjects, uploadSbom, fetchProjects } from '../api/client'

vi.mock('../api/client', () => ({
  getActiveCustomerId: () => '',
  setActiveCustomerId: vi.fn(),
  ACTIVE_CUSTOMER_EVENT: 'activecustomerchanged',
  ACTIVE_CUSTOMER_KEY: 'activeCustomerId',
  fetchSbomProjects: vi.fn(),
  uploadSbom: vi.fn(),
  fetchProjects: vi.fn(),
  downloadWithAuth: vi.fn(),
}))

// 「生成 SBOM」原本是个没有 onClick 的死按钮。契约：选择扫描产出的 CycloneDX JSON，
// 前端先做格式校验，再按后端 POST /api/sbom 的字段（projectId/format/sbom）登记，
// 成功后刷新列表；文件不合法时给出可读提示且不发请求。

const SBOM_ROW = { id: 3, project: 'spring-boot-app', version: 'v1.2.0', generated: '2026-06-13T14:30:00Z', components: 156, level: 'medium' }

function jsonFile(name, content) {
  const text = typeof content === 'string' ? content : JSON.stringify(content)
  return new File([text], name, { type: 'application/json' })
}

function renderPage() {
  return render(
    <MemoryRouter>
      <SBOMCenter />
    </MemoryRouter>,
  )
}

describe('SBOM 中心 · 生成 SBOM', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    fetchSbomProjects.mockResolvedValue([SBOM_ROW])
    fetchProjects.mockResolvedValue([{ id: 7, name: '新项目A' }])
  })

  it('readSbomFile_合法CycloneDX_返回文档', async () => {
    const doc = { bomFormat: 'CycloneDX', components: [{ name: 'lodash', version: '4.17.21' }] }

    await expect(readSbomFile(jsonFile('a.json', doc))).resolves.toEqual(doc)
  })

  it('readSbomFile_非JSON_抛出可读错误', async () => {
    await expect(readSbomFile(jsonFile('a.json', 'not json'))).rejects.toThrow(/不是合法的 JSON/)
  })

  it('readSbomFile_无components_抛出可读错误', async () => {
    await expect(readSbomFile(jsonFile('a.json', { bomFormat: 'CycloneDX' }))).rejects.toThrow(/components/)
  })

  it('readSbomFile_未选文件_抛出可读错误', async () => {
    await expect(readSbomFile(null)).rejects.toThrow(/请先选择 SBOM 文件/)
  })

  it('点击"生成 SBOM"打开弹窗并加载项目下拉', async () => {
    renderPage()
    await waitFor(() => expect(fetchSbomProjects).toHaveBeenCalled())

    fireEvent.click(screen.getByLabelText('sbom-create-open'))

    expect(screen.getByRole('dialog')).toBeTruthy()
    await waitFor(() => expect(fetchProjects).toHaveBeenCalled())
  })

  it('未选文件就提交时给出可读提示，不发请求', async () => {
    renderPage()
    await waitFor(() => expect(fetchSbomProjects).toHaveBeenCalled())
    fireEvent.click(screen.getByLabelText('sbom-create-open'))

    fireEvent.click(screen.getByLabelText('sbom-create-submit'))

    await waitFor(() => expect(screen.getByText(/请先选择 SBOM 文件/)).toBeTruthy())
    expect(uploadSbom).not.toHaveBeenCalled()
  })

  it('文件合法但未选项目时拦下，不发请求（后端会写出孤立记录）', async () => {
    renderPage()
    await waitFor(() => expect(fetchSbomProjects).toHaveBeenCalled())
    fireEvent.click(screen.getByLabelText('sbom-create-open'))
    await waitFor(() => expect(fetchProjects).toHaveBeenCalled())

    fireEvent.change(screen.getByLabelText('sbom-file'), {
      target: { files: [jsonFile('sbom.json', { components: [{ name: 'a' }] })] },
    })
    fireEvent.click(screen.getByLabelText('sbom-create-submit'))

    await waitFor(() => expect(screen.getByText(/请选择关联项目/)).toBeTruthy())
    expect(uploadSbom).not.toHaveBeenCalled()
  })

  it('选择合法文件后提交，只发送后端定义字段并刷新列表', async () => {
    uploadSbom.mockResolvedValue({ id: 9, components: 2 })
    renderPage()
    await waitFor(() => expect(fetchSbomProjects).toHaveBeenCalled())
    fireEvent.click(screen.getByLabelText('sbom-create-open'))
    await waitFor(() => expect(fetchProjects).toHaveBeenCalled())

    const doc = { bomFormat: 'CycloneDX', components: [{ name: 'a' }, { name: 'b' }] }
    fireEvent.mouseDown(screen.getByLabelText('关联项目'))
    fireEvent.click(await screen.findByText('新项目A'))
    fireEvent.change(screen.getByLabelText('sbom-file'), { target: { files: [jsonFile('sbom.json', doc)] } })
    fireEvent.click(screen.getByLabelText('sbom-create-submit'))

    await waitFor(() => expect(uploadSbom).toHaveBeenCalledTimes(1))
    expect(uploadSbom.mock.calls[0][0]).toEqual({ projectId: 7, format: 'cyclonedx', sbom: doc })
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    await waitFor(() => expect(fetchSbomProjects).toHaveBeenCalledTimes(2))
    expect(screen.getByText(/SBOM 已登记（2 个组件）/)).toBeTruthy()
  })

  it('登记失败时展示可读错误且不关闭弹窗', async () => {
    uploadSbom.mockRejectedValue(new Error('项目不属于当前租户，拒绝上传 SBOM: 7'))
    renderPage()
    await waitFor(() => expect(fetchSbomProjects).toHaveBeenCalled())
    fireEvent.click(screen.getByLabelText('sbom-create-open'))
    await waitFor(() => expect(fetchProjects).toHaveBeenCalled())

    fireEvent.mouseDown(screen.getByLabelText('关联项目'))
    fireEvent.click(await screen.findByText('新项目A'))
    fireEvent.change(screen.getByLabelText('sbom-file'), {
      target: { files: [jsonFile('sbom.json', { components: [{ name: 'a' }] })] },
    })
    fireEvent.click(screen.getByLabelText('sbom-create-submit'))

    await waitFor(() => expect(screen.getByText(/拒绝上传 SBOM/)).toBeTruthy())
    expect(screen.getByRole('dialog')).toBeTruthy()
  })
})