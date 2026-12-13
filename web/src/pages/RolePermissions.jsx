/**
 * 角色权限矩阵页（Task 8）——「角色 → 动作」权限的管理界面。
 *
 * 数据源：GET /system/permissions（仅 ADMIN）。返回 catalog（权限清单）+
 * grants（各角色已授予）+ adminAlwaysAll。页面只把 USER 列做成可编辑，ADMIN 列
 * 恒为全选且只读——管理员恒有全部权限是后端代码里的兜底（防止把管理员自己锁在门外）。
 *
 * 两条不能违背的数据口径：
 * - **停用项也要渲染**（enabled=false）：保存是覆盖式写入（先 DELETE 再逐条 INSERT），
 *   界面若隐藏停用权限，保存时它们的授权行会被静默删除。所以照常显示、标「停用」，
 *   勾选状态取自既有授权。
 * - **保存发送完整数组**：payload 是「保存后该角色应拥有的全部权限」，不是本次改动
 *   的增量；只发增量会顺手回收掉没动过的授权。
 */
import React, { useCallback, useEffect, useMemo, useState } from 'react'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import Button from '@mui/material/Button'
import Checkbox from '@mui/material/Checkbox'
import Chip from '@mui/material/Chip'
import CircularProgress from '@mui/material/CircularProgress'
import Alert from '@mui/material/Alert'
import Tooltip from '@mui/material/Tooltip'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableContainer from '@mui/material/TableContainer'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import SaveIcon from '@mui/icons-material/Save'
import { getPermissions, saveRolePermissions } from '../api/client'
import { PageHeader, SectionCard, ErrorBanner } from '../components/ui'

/**
 * 角色码（`sys_role.code`，C5 后由 `sys_user_role` 关联出集合）；本页维护「角色 → 权限」，
 * 只有 USER 可编辑。这里的 `role` 是**被编辑的角色**，不是当前登录用户的身份——
 * 当前用户是不是管理员由路由/导航层用 `access/identity` 判定。
 */
const ROLE_ADMIN = 'ADMIN'
const ROLE_USER = 'USER'

/**
 * module 的展示名。权限表的 module 是机器可读的短码（finding/scan/...），
 * 直接铺到中文界面上不成句；未收录的模块原样显示，避免"新增模块却显示为空"。
 */
const MODULE_LABELS = {
  finding: '风险处置',
  remediation: '整改',
  scan: '扫描',
  project: '项目',
  asset: '资产',
}

function moduleLabel(module) {
  return MODULE_LABELS[module] || module || '其他'
}

export default function RolePermissions() {
  const [matrix, setMatrix] = useState(null)
  // 编辑中的 USER 授权集合：以服务端 grants.USER 为初值，勾选只改本地状态，保存后重拉
  const [selected, setSelected] = useState(() => new Set())
  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState('')
  const [saving, setSaving] = useState(false)
  const [saveError, setSaveError] = useState('')
  const [notice, setNotice] = useState('')

  const load = useCallback(async () => {
    setLoading(true)
    setLoadError('')
    try {
      const data = await getPermissions()
      setMatrix(data)
      setSelected(new Set(Array.isArray(data?.grants?.[ROLE_USER]) ? data.grants[ROLE_USER] : []))
    } catch (err) {
      setLoadError(err.message || '权限矩阵加载失败')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    load()
  }, [load])

  const catalog = useMemo(
    () => (Array.isArray(matrix?.catalog) ? matrix.catalog : []),
    [matrix],
  )

  // 行按 module 分组；组内保持后端返回顺序（ORDER BY module, code）
  const groups = useMemo(() => {
    const byModule = new Map()
    for (const permission of catalog) {
      const module = permission.module || 'other'
      if (!byModule.has(module)) byModule.set(module, [])
      byModule.get(module).push(permission)
    }
    return [...byModule.entries()]
  }, [catalog])

  const adminAlwaysAll = matrix?.adminAlwaysAll !== false
  const adminGrants = useMemo(
    () => new Set(Array.isArray(matrix?.grants?.[ROLE_ADMIN]) ? matrix.grants[ROLE_ADMIN] : []),
    [matrix],
  )

  const toggle = (code) => {
    setNotice('')
    setSaveError('')
    setSelected((prev) => {
      const next = new Set(prev)
      if (next.has(code)) next.delete(code)
      else next.add(code)
      return next
    })
  }

  const save = async () => {
    setSaving(true)
    setSaveError('')
    setNotice('')
    // 覆盖式写入：按 catalog 顺序发送保存后的完整集合（含仍被勾选的停用项）
    const permissions = catalog.filter((permission) => selected.has(permission.code)).map((p) => p.code)
    try {
      await saveRolePermissions(ROLE_USER, permissions)
      await load()
      setNotice('已保存：业务用户角色的权限已更新')
    } catch (err) {
      setSaveError(err.message || '保存失败')
    } finally {
      setSaving(false)
    }
  }

  return (
    <Box>
      <PageHeader
        title="角色权限"
        description="按模块维护「角色 → 动作」权限 · 保存为覆盖式写入（未勾选的授权会被回收）"
        extra={(
          <Button
            variant="contained"
            size="small"
            startIcon={<SaveIcon />}
            // 矩阵没加载成功时禁止保存：覆盖语义下空数组 = 回收全部授权
            disabled={loading || saving || !matrix || catalog.length === 0}
            onClick={save}
          >
            {saving ? '保存中…' : '保存'}
          </Button>
        )}
      />

      <SectionCard title="说明">
        <Typography variant="body2" sx={{ fontWeight: 600 }}>
          管理员恒有全部权限，此处的勾选只影响非管理员角色。
        </Typography>
        <Typography variant="caption" sx={{ color: 'var(--os-text-2)', display: 'block', mt: 1 }}>
          ADMIN 列恒为全选且不可编辑；标记「停用」的权限已全局停用，但仍列出并保留其授权，
          以免覆盖保存时被静默删除。
        </Typography>
        <Typography variant="caption" sx={{ color: 'var(--os-text-2)', display: 'block', mt: 1 }}>
          前端按钮隐藏目前只覆盖：风险复核 / 复测、发起扫描、整改草稿。其它动作被回收后，
          界面仍会显示入口，点击时由服务端返回 403。
        </Typography>
      </SectionCard>

      <ErrorBanner error={loadError} onRetry={load} />
      {saveError && <Alert severity="error" sx={{ mb: 2 }}>{saveError}</Alert>}
      {notice && <Alert severity="success" sx={{ mb: 2 }}>{notice}</Alert>}

      {loading ? (
        <Box sx={{ display: 'flex', justifyContent: 'center', py: 6 }}>
          <CircularProgress />
        </Box>
      ) : (
        <SectionCard title="权限矩阵" description="行 = 权限（按模块分组），列 = 角色">
          {catalog.length === 0 ? (
            <Typography variant="body2" sx={{ color: 'var(--os-text-2)', py: 2, textAlign: 'center' }}>
              暂无权限点
            </Typography>
          ) : (
            <TableContainer>
              <Table size="small">
                <TableHead>
                  <TableRow>
                    <TableCell>权限</TableCell>
                    <TableCell align="center" sx={{ width: 120 }}>ADMIN</TableCell>
                    <TableCell align="center" sx={{ width: 120 }}>USER</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {groups.map(([module, permissions]) => (
                    <React.Fragment key={module}>
                      <TableRow>
                        <TableCell
                          colSpan={3}
                          sx={{ bgcolor: 'var(--os-fill-0)', fontWeight: 600, fontSize: 12 }}
                        >
                          {moduleLabel(module)}
                        </TableCell>
                      </TableRow>
                      {permissions.map((permission) => (
                        <TableRow key={permission.code} hover>
                          <TableCell>
                            <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
                              <Typography variant="body2" sx={{ fontWeight: 500 }}>
                                {permission.name}
                              </Typography>
                              {permission.enabled === false && (
                                <Chip
                                  label="停用"
                                  size="small"
                                  variant="outlined"
                                  sx={{ height: 20, fontSize: 11 }}
                                />
                              )}
                            </Box>
                            <Typography
                              variant="caption"
                              sx={{ color: 'var(--os-text-2)', display: 'block', mt: 0.5 }}
                            >
                              {permission.code}
                              {permission.description ? ` · ${permission.description}` : ''}
                            </Typography>
                          </TableCell>
                          <TableCell align="center">
                            <Tooltip title="管理员恒有全部权限，此列只读">
                              <span>
                                <Checkbox
                                  size="small"
                                  checked={adminAlwaysAll || adminGrants.has(permission.code)}
                                  disabled
                                  inputProps={{ 'aria-label': `ADMIN ${permission.code}` }}
                                />
                              </span>
                            </Tooltip>
                          </TableCell>
                          <TableCell align="center">
                            <Checkbox
                              size="small"
                              checked={selected.has(permission.code)}
                              onChange={() => toggle(permission.code)}
                              inputProps={{ 'aria-label': `USER ${permission.code}` }}
                            />
                          </TableCell>
                        </TableRow>
                      ))}
                    </React.Fragment>
                  ))}
                </TableBody>
              </Table>
            </TableContainer>
          )}
        </SectionCard>
      )}
    </Box>
  )
}
