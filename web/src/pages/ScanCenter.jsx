import { useLocation, useNavigate } from 'react-router-dom'
import Box from '@mui/material/Box'
import Tab from '@mui/material/Tab'
import Tabs from '@mui/material/Tabs'
import Scan from './Scan'
import History from './History'

/**
 * 扫描中心（2026-12-14 合并；2026-12-15 去掉批量扫描 Tab）。
 *
 * 原来「扫描中心 / 批量扫描 / 扫描历史」是三个并列导航项，但它们其实是同一件事的形态：
 * 发起单项目扫描、回看已发起的任务。并列在导航里会让人以为要分别进入不同功能，
 * 实际上每次都要先判断「我现在该点哪个」。
 *
 * 这里合并成一个页面，用 Tab 切换形态；URL 仍按形态区分（/scans、/scans/history），
 * 所以老链接、书签、以及从别处跳过来的深链都不会失效，刷新后也保持当前 Tab
 * （状态即 URL，不靠内存）。
 *
 * **批量扫描 Tab 已删除**（2026-12-15）：原页面是 setTimeout + Math.random 伪造出来的
 * 评分/组件数/发现数，零 API 调用——留着等于向用户交付假数据。不要再用别的桩页面
 * 把它补回来；真要恢复批量能力，先有后端接口与真实结果，再加 UI。
 * 老链接 /scans/batch 由 routes/registry.jsx 重定向到 /scans。
 */

const TABS = [
  { label: '单项目扫描', path: '/scans', Component: Scan },
  { label: '扫描历史', path: '/scans/history', Component: History },
]

export default function ScanCenter() {
  const { pathname } = useLocation()
  const navigate = useNavigate()
  // 未知路径（例如 /scan legacy）落到第一页，而不是渲染空白
  const matched = TABS.findIndex((tab) => tab.path === pathname)
  const index = matched >= 0 ? matched : 0
  const { Component } = TABS[index]

  return (
    <Box>
      <Box sx={{ borderBottom: 1, borderColor: 'divider', mb: 2 }}>
        <Tabs
          value={index}
          onChange={(_, next) => navigate(TABS[next].path)}
          variant="scrollable"
          scrollButtons="auto"
          sx={{ minHeight: 42, '& .MuiTab-root': { textTransform: 'none', minHeight: 42 } }}
          aria-label="扫描中心视图切换"
        >
          {TABS.map((tab) => (
            <Tab key={tab.path} label={tab.label} />
          ))}
        </Tabs>
      </Box>
      <Component />
    </Box>
  )
}
