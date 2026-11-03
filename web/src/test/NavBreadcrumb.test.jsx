import React from 'react'
import { MemoryRouter } from 'react-router-dom'
import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import NavBreadcrumb, { resolveCrumbs } from '../components/NavBreadcrumb'
import Layout from '../components/Layout'

/**
 * 全局面包屑（plan.md R3）：
 * 1. 深层页面显示与左侧导航一致的层级链；
 * 2. 上级节点可点击回列表（渲染为真实链接）；
 * 3. 分组标题（评估与交付/检测与工具/风险与处置）无页面，不可点；
 * 4. 浅层页面（仪表板）不渲染。
 */

function renderAt(path) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <NavBreadcrumb />
    </MemoryRouter>,
  )
}

describe('NavBreadcrumb · 路径映射', () => {
  it('最长前缀匹配：/checklist/assessments/:id 命中「评估作业」而非「检查表评估」', () => {
    const labels = resolveCrumbs('/checklist/assessments/42').map((c) => c.label)
    expect(labels).toEqual(['项目中心', '评估与交付', '检查表评估', '评估作业', '评估作业详情'])
  })

  it('未知路径 / 仪表板返回空链（不渲染面包屑）', () => {
    expect(resolveCrumbs('/')).toEqual([])
    expect(resolveCrumbs('/enterprise')).toEqual([])
  })
})

describe('NavBreadcrumb · 渲染', () => {
  it('/customers/1 渲染「客户中心 / 客户详情」，客户中心可点击回列表', () => {
    renderAt('/customers/1')

    const link = screen.getByRole('link', { name: '客户中心' })
    expect(link).toHaveAttribute('href', '/customers')
    expect(screen.getByText('客户详情')).toHaveAttribute('aria-current', 'page')
  })

  it('/scans/12 渲染「项目中心 / 检测与工具 / 扫描中心 / 扫描详情」', () => {
    renderAt('/scans/12')

    expect(screen.getByRole('link', { name: '项目中心' })).toHaveAttribute('href', '/projects')
    expect(screen.getByRole('link', { name: '扫描中心' })).toHaveAttribute('href', '/scans')
    // 分组标题没有对应页面：只作文字，不是链接
    expect(screen.getByText('检测与工具')).toBeTruthy()
    expect(screen.queryByRole('link', { name: '检测与工具' })).toBeNull()
    expect(screen.getByText('扫描详情')).toHaveAttribute('aria-current', 'page')
  })

  it('/reports/9/preview 归入「评估与交付」链', () => {
    renderAt('/reports/9/preview')

    expect(screen.queryByRole('link', { name: '评估与交付' })).toBeNull()
    expect(screen.getByText('评估与交付')).toBeTruthy()
    expect(screen.getByRole('link', { name: '报告中心' })).toHaveAttribute('href', '/reports')
    expect(screen.getByText('报告预览')).toHaveAttribute('aria-current', 'page')
  })

  it('仪表板不渲染面包屑', () => {
    renderAt('/')
    expect(screen.queryByTestId('nav-breadcrumb')).toBeNull()
  })
})

describe('NavBreadcrumb · Layout 集成', () => {
  it('Layout 在内容区上方渲染面包屑', () => {
    render(
      <MemoryRouter initialEntries={['/risks/7']}>
        <Layout mode="light">内容</Layout>
      </MemoryRouter>,
    )
    expect(screen.getByTestId('nav-breadcrumb')).toBeTruthy()
    expect(screen.getByRole('link', { name: '风险中心' })).toHaveAttribute('href', '/risks')
    expect(screen.getByText('风险详情')).toHaveAttribute('aria-current', 'page')
  })
})
