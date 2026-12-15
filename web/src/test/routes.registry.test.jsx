import React from 'react'
import { MemoryRouter, Navigate, Route, Routes, useLocation } from 'react-router-dom'
import { render, screen, waitFor } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import {
  PAGE_ROUTES,
  LEGACY_PAGE_ROUTES,
  REDIRECT_ROUTES,
  ALL_ROUTE_PATHS,
} from '../routes/registry'
import { navGroups } from '../components/navGroups'

/**
 * 路由注册表一致性测试。
 *
 * 为什么必须有：注册表的意义就是"一处声明、两处消费"（路由 + 左侧导航）。
 * 一旦有人只改了一边，界面上会出现"菜单点进去 404"或"页面能访问但菜单里
 * 没有入口"——两者都不会被页面单测发现，因为页面组件本身是对的。
 * 这里把两边对起来，任何一边漏改都直接红灯。
 */

/** 把 Layout 的嵌套导航结构拍平成路径列表。 */
function flattenNavPaths(groups, acc = []) {
  for (const group of groups) {
    for (const item of group.items || []) {
      if (item.path) acc.push(item.path)
      if (item.children) flattenNavPaths([{ items: item.children }], acc)
    }
  }
  return acc
}

/** 把注册表路径（可能带 :param）转成正则，用于判断导航路径能否被某条路由接住。 */
function routeToRegExp(path) {
  const escaped = path
    .split('/')
    .map((seg) => (seg.startsWith(':') ? '[^/]+' : seg.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')))
    .join('/')
  return new RegExp(`^${escaped}$`)
}

const ROUTE_MATCHERS = ALL_ROUTE_PATHS.map(routeToRegExp)

describe('路由注册表', () => {
  it('路径不重复', () => {
    const dupes = ALL_ROUTE_PATHS.filter((p, i) => ALL_ROUTE_PATHS.indexOf(p) !== i)
    expect(dupes).toEqual([])
  })

  it('每条路由都以 / 开头', () => {
    const bad = ALL_ROUTE_PATHS.filter((p) => !p.startsWith('/'))
    expect(bad).toEqual([])
  })

  it('页面路由都带组件与有效的 gate 取值', () => {
    for (const route of [...PAGE_ROUTES, ...LEGACY_PAGE_ROUTES]) {
      expect(route.Component, `${route.path} 缺 Component`).toBeTruthy()
      expect(['customer', 'none'], `${route.path} 的 gate 非法`).toContain(route.gate)
    }
  })

  it('跳转路由都有目标地址', () => {
    for (const route of REDIRECT_ROUTES) {
      expect(route.to, `${route.path} 缺跳转目标`).toBeTruthy()
      expect(route.to.startsWith('/'), `${route.path} 的跳转目标不是站内路径`).toBe(true)
    }
  })

  it('旧链接别名不进正式页面表（避免导航误挂）', () => {
    const pagePaths = new Set(PAGE_ROUTES.map((r) => r.path))
    for (const legacy of LEGACY_PAGE_ROUTES) {
      expect(pagePaths.has(legacy.path)).toBe(false)
    }
  })

  /**
   * 批量扫描页是伪造结果的假页面（只有 setTimeout + Math.random，零 API 调用），
   * 2026-12-15 整体删除。老书签/深链不能 404，因此 /scans/batch 必须降级为纯跳转。
   */
  it('/scans/batch 不再是页面，而是重定向到 /scans', () => {
    expect(PAGE_ROUTES.some((route) => route.path === '/scans/batch')).toBe(false)
    const redirect = REDIRECT_ROUTES.find((route) => route.path === '/scans/batch')
    expect(redirect).toBeTruthy()
    expect(redirect.to).toBe('/scans')
    expect(ALL_ROUTE_PATHS).toContain('/scans/batch')
  })

  it('访问 /scans/batch 实际跳到 /scans（replace，不留历史）', async () => {
    function LocationProbe() {
      return <div data-testid="loc">{useLocation().pathname}</div>
    }
    render(
      <MemoryRouter initialEntries={['/scans/batch']}>
        <Routes>
          {REDIRECT_ROUTES.map(({ path, to }) => (
            <Route key={path} path={path} element={<Navigate to={to} replace />} />
          ))}
          {/* 目标页在测试里用占位节点：本用例只验证"旧链接被送到 /scans"，不渲染整个页面 */}
          <Route path="/scans" element={<div>scan-center</div>} />
          <Route path="*" element={<div>fallback</div>} />
        </Routes>
        <LocationProbe />
      </MemoryRouter>,
    )
    await waitFor(() => expect(screen.getByTestId('loc').textContent).toBe('/scans'))
    expect(screen.queryByText('fallback')).toBeNull()
  })
})

describe('导航与路由一致性', () => {
  const navPaths = flattenNavPaths(navGroups)

  it('导航里至少有一批路径（防止拍平逻辑失效导致空断言）', () => {
    expect(navPaths.length).toBeGreaterThan(15)
  })

  it('导航里每个路径都有对应路由（否则点进去 404）', () => {
    const orphans = navPaths.filter((p) => !ROUTE_MATCHERS.some((re) => re.test(p)))
    expect(orphans, `这些导航项没有对应路由：${orphans.join(', ')}`).toEqual([])
  })

  it('正式页面的静态路径都能在导航里找到入口（除非显式标了 nav:false）', () => {
    // 只校核静态路径：详情页（/risks/:id 等）本就由列表页进入，不进菜单；
    // 客户中心 / 选择客户 / 修改密码走顶栏用户菜单，注册表里显式标 nav:false。
    const navSet = new Set(navPaths)
    const hidden = PAGE_ROUTES
      .filter((r) => !r.path.includes(':') && r.nav !== false)
      .map((r) => r.path)
      .filter((p) => !navSet.has(p) && p !== '/')
    expect(hidden, `这些页面没有导航入口：${hidden.join(', ')}`).toEqual([])
  })
})
