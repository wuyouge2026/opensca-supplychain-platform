import React, { useEffect, useState } from 'react'
import Box from '@mui/material/Box'
import MenuItem from '@mui/material/MenuItem'
import TextField from '@mui/material/TextField'
import Tooltip from '@mui/material/Tooltip'
import BusinessIcon from '@mui/icons-material/Business'
import { fetchCustomers, setActiveCustomerId } from '../api/client'

/**
 * 顶栏全局客户切换器（"数据随客户走"的交互入口）。
 *
 * - "全部客户" = 租户全量视角（与历史行为一致）；
 * - 选中客户后，六大中心/仪表板/风险中心按 customerId 过滤；
 * - 写入走 setActiveCustomerId：localStorage 持久 + 全局事件通知已挂载页面重拉。
 */
export default function CustomerSwitcher() {
  const [customers, setCustomers] = useState([])
  const [value, setValue] = useState('')
  // 角色分支：仅 ADMIN 可切"全部客户"总览；业务用户锁定单客户会话（与 CustomerGate 一致）
  const isAdmin = (() => {
    try {
      return String(JSON.parse(localStorage.getItem('user') || '{}').role || '').toLowerCase() === 'admin'
    } catch {
      return false
    }
  })()

  useEffect(() => {
    let mounted = true
    fetchCustomers()
      .then((list) => {
        if (mounted) setCustomers(list || [])
      })
      .catch(() => {
        if (mounted) setCustomers([])
      })
    if (mounted) setValue(window.localStorage.getItem('activeCustomerId') || '')
    return () => { mounted = false }
  }, [])

  // 响应其他入口（客户中心"进入客户视图"）的变更，保持控件显示同步
  useEffect(() => {
    const handler = (e) => setValue(e.detail || '')
    window.addEventListener('activecustomerchanged', handler)
    return () => window.removeEventListener('activecustomerchanged', handler)
  }, [])

  const current = customers.find((c) => String(c.id) === value)

  return (
    <Tooltip title={current ? `当前客户视角：${current.name}` : '全部客户视角'}>
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.5 }}>
        <BusinessIcon sx={{ fontSize: 18, color: '#8c8c8c' }} />
        <TextField
          select
          size="small"
          data-testid="customer-switcher"
          value={value}
          onChange={(e) => setActiveCustomerId(e.target.value)}
          sx={{
            minWidth: 150,
            maxWidth: 210,
            '& .MuiOutlinedInput-root': {
              bgcolor: '#f5f5f5', borderRadius: 2, fontSize: 13,
              '& fieldset': { border: 'none' },
            },
            '& .MuiSelect-select': { py: 0.6 },
          }}
          SelectProps={{ displayEmpty: true }}
        >
          {isAdmin && (
            <MenuItem value="">
              <em style={{ fontStyle: 'normal', color: '#8c8c8c' }}>全部客户</em>
            </MenuItem>
          )}
          {customers.map((c) => (
            <MenuItem key={c.id} value={String(c.id)}>{c.name}</MenuItem>
          ))}
        </TextField>
      </Box>
    </Tooltip>
  )
}
