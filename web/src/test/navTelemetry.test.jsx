import React from 'react'
import { MemoryRouter } from 'react-router-dom'
import { render, screen, fireEvent } from '@testing-library/react'
import { describe, expect, it, beforeEach } from 'vitest';
import { recordNavClick, getNavStats, clearNavStats } from '../utils/navTelemetry';

/**
 * R5 导航点击埋点（纯前端轻量方案）单测：
 * 计数聚合 / Top N 排序 / 上限裁剪 / 清空 / 异常静默。
 */

beforeEach(() => {
  clearNavStats()
})

describe('navTelemetry（R5 埋点）', () => {
  it('记录点击并聚合计数', () => {
    recordNavClick('/scans', '扫描中心')
    recordNavClick('/scans', '扫描中心')
    recordNavClick('/risks', '风险中心')
    const stats = getNavStats(10)
    expect(stats[0]).toMatchObject({ path: '/scans', label: '扫描中心', count: 2 })
    expect(stats[1]).toMatchObject({ path: '/risks', count: 1 })
  })

  it('Top N 截断与按次数降序', () => {
    recordNavClick('/a', 'A')
    recordNavClick('/b', 'B')
    recordNavClick('/b', 'B')
    recordNavClick('/c', 'C')
    const stats = getNavStats(2)
    expect(stats).toHaveLength(2)
    expect(stats[0].path).toBe('/b')
  })

  it('空 path 不记录（防御性）', () => {
    recordNavClick('', 'x')
    expect(getNavStats(10)).toHaveLength(0)
  })

  it('clearNavStats 清空', () => {
    recordNavClick('/x', 'X')
    clearNavStats()
    expect(getNavStats(10)).toHaveLength(0)
  })

  it('存储被破坏时静默降级（不抛错）', () => {
    localStorage.setItem('opensca.nav.clicks', '{bad json')
    expect(() => recordNavClick('/a', 'A')).not.toThrow()
    // 坏数据被静默覆盖，从零重新计数（而非抛出）
    expect(getNavStats(10)).toHaveLength(1)
    expect(getNavStats(10)[0]).toMatchObject({ path: '/a', count: 1 })
  })
})

