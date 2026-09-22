import React from 'react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import SupplyChainTools from '../pages/SupplyChainTools'
import { SUPPLY_TOOLS } from '../constants/supplyTools'

/**
 * 供应链安全工具页（总览 + 单工具视图）。
 *
 * 重点盖住"导航点了却打不开对应工具"：左侧导航用的是 SUPPLY_TOOLS 里的 key，
 * 页面卡片用的是自己那份 key，两处写歪时既不报错也不白屏，只渲染出一个空网格。
 * 所以这里把导航清单里的每个 key 都按路由走一遍。
 */
const renderAt = (path) => render(
  <MemoryRouter initialEntries={[path]}>
    <Routes>
      <Route path="/supply-tools" element={<SupplyChainTools />} />
      <Route path="/supply-tools/:toolKey" element={<SupplyChainTools />} />
    </Routes>
  </MemoryRouter>
)

describe('供应链安全工具', () => {
  it('总览渲染 5 项能力与闭环流程', () => {
    renderAt('/supply-tools')
    expect(screen.getByText('供应链安全工具链')).toBeTruthy()
    // 5 张卡片各自的标题
    expect(screen.getByText('DepReach 可达性分析')).toBeTruthy()
    expect(screen.getByText('GuardDog 恶意包检测')).toBeTruthy()
    expect(screen.getByText('OWASP Dependency-Track')).toBeTruthy()
    expect(screen.getByText('Renovate Bot 自动修复')).toBeTruthy()
    expect(screen.getByText('SLSA 构建溯源')).toBeTruthy()
    expect(screen.getByText('供应链安全闭环')).toBeTruthy()
    // 总览页不该出现"返回工具总览"
    expect(screen.queryByText('返回工具总览')).toBeNull()
  })

  it('导航清单里的每个 key 都能打开对应工具', () => {
    SUPPLY_TOOLS.forEach((tool) => {
      const view = renderAt(`/supply-tools/${tool.key}`)
      expect(screen.queryByText(/没有名为/)).toBeNull()
      expect(screen.getByText('返回工具总览')).toBeTruthy()
      view.unmount()
    })
  })

  it('单工具视图只留该工具，并给出同级切换', () => {
    renderAt('/supply-tools/depreach')
    expect(screen.getByText('DepReach 可达性分析')).toBeTruthy()
    expect(screen.queryByText('GuardDog 恶意包检测')).toBeNull()
    // 同级切换：其余能力的短标签仍可点
    expect(screen.getByText('恶意包检测')).toBeTruthy()
  })

  it('未知 key 给可读提示而不是空网格', () => {
    renderAt('/supply-tools/not-a-tool')
    expect(screen.getByText(/没有名为/)).toBeTruthy()
  })
})
