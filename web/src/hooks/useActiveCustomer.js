import { useEffect, useState } from 'react'
import {
  ACTIVE_CUSTOMER_EVENT,
  getActiveCustomerId,
} from '../api/client'

/**
 * 客户上下文订阅 hook（"数据随客户走"）。
 *
 * 返回当前激活客户 id（空串 = 全部客户视角）。顶栏切换器写入后，
 * 所有挂载中的页面通过全局事件拿到新值并触发数据重拉——
 * 页面只需把它加进数据加载的依赖数组即可。
 *
 * @returns {string} 客户 id 或 ''
 */
export function useActiveCustomer() {
  const [customerId, setCustomerId] = useState(() => getActiveCustomerId())

  useEffect(() => {
    const handler = (e) => setCustomerId((e.detail || ''))
    window.addEventListener(ACTIVE_CUSTOMER_EVENT, handler)
    // 跨标签页同步（storage 事件只在其他标签页触发）
    const storage = (e) => {
      if (e.key === 'activeCustomerId') setCustomerId(e.newValue || '')
    }
    window.addEventListener('storage', storage)
    return () => {
      window.removeEventListener(ACTIVE_CUSTOMER_EVENT, handler)
      window.removeEventListener('storage', storage)
    }
  }, [])

  return customerId
}
