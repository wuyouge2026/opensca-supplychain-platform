import React, { useMemo } from 'react'
import { useNavigate } from 'react-router-dom'
import Alert from '@mui/material/Alert'
import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Chip from '@mui/material/Chip'
import Grid from '@mui/material/Grid'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableContainer from '@mui/material/TableContainer'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import Tooltip from '@mui/material/Tooltip'
import Typography from '@mui/material/Typography'
import BuildCircleIcon from '@mui/icons-material/BuildCircle'
import {
  BACKEND_ENGINES,
  RESULT_PANELS,
  TOOL_INVENTORY,
  inventoryIssues,
} from '../constants/toolInventory'

/**
 * 引擎与工具总览 —— 把四处各写一份的清单摊成一张真相表。
 *
 * 这一页不重复任何工具的实现细节，只回答三个问题：
 *   1. 平台到底有哪些引擎/工具（后端引擎、内置检测器、平台级能力）
 *   2. 每一项在**哪里看得见**（后端引擎编排 / 扫描结果分块 / 独立正文 / 导航入口）
 *   3. 四处对不上的地方在哪（产出串没有分块、分块没人认领、有正文但没入口）
 *
 * 数据全部来自 constants/toolInventory.js（声明式，字段依据写在该文件里）。
 */
const KIND_LABEL = {
  engine: '扫描引擎',
  detector: '内置检测器',
  platform: '平台能力',
}
const KIND_COLOR = {
  engine: 'primary',
  detector: 'default',
  platform: 'secondary',
}
const STATUS_LABEL = {
  ready: '已就绪',
  deployed: '已部署',
  configured: '已配置',
  pending: '待配置',
}

/** 某一格是否有值；没有就显示一个浅色破折号，避免空白看起来像没加载。 */
function cell(value) {
  if (Array.isArray(value)) {
    if (!value.length) return <Typography variant="caption" color="text.secondary">—</Typography>
    return value.map((item) => <Chip key={item} size="small" variant="outlined" label={item} sx={{ mr: 0.5 }} />)
  }
  if (!value) return <Typography variant="caption" color="text.secondary">—</Typography>
  return value
}

export default function ToolInventory() {
  const navigate = useNavigate()
  const issues = useMemo(() => inventoryIssues(), [])
  const withDoc = TOOL_INVENTORY.filter((item) => (item.docs || []).length).length
  const withNav = TOOL_INVENTORY.filter((item) => item.nav).length

  return (
    <Box>
      <Typography variant="h5" sx={{ fontWeight: 600, mb: 0.5 }}>
        引擎与工具总览
      </Typography>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
        平台里的引擎与工具只有这一份清单。每项都标出它在哪看得见（引擎编排 / 结果分块 / 独立正文 / 导航入口），
        并把四处对不上的地方列在最后——那些不是报错，是待办。
      </Typography>

      <Button
        size="small"
        onClick={() => navigate('/supply-tools')}
        sx={{ textTransform: 'none', mb: 2 }}
      >
        查看 5 项平台能力总览（能力卡 + 闭环流程图）→
      </Button>

      <Grid container spacing={2} sx={{ mb: 2 }}>
        {[
          { label: '后端引擎（引擎编排）', value: BACKEND_ENGINES.length, hint: 'scanner_models.py 的 supported_engines' },
          { label: '扫描结果分块', value: RESULT_PANELS.length, hint: 'EnginePanels 里按引擎分块展示' },
          { label: '有独立正文', value: withDoc, hint: '系统设置的工具条目（含在线更新/离线包）' },
          { label: '已有导航入口', value: withNav, hint: '供应链安全工具页下的 5 项能力' },
        ].map((stat) => (
          <Grid item xs={12} sm={6} md={3} key={stat.label}>
            <Card sx={{ borderRadius: 2, height: '100%' }}>
              <CardContent>
                <Typography variant="caption" color="text.secondary">
                  {stat.label}
                </Typography>
                <Typography variant="h5" sx={{ fontWeight: 700, my: 0.5 }}>
                  {stat.value}
                </Typography>
                <Typography variant="caption" color="text.secondary">
                  {stat.hint}
                </Typography>
              </CardContent>
            </Card>
          </Grid>
        ))}
      </Grid>

      <Card sx={{ borderRadius: 2, mb: 2 }}>
        <CardContent>
          <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 1.5 }}>
            清单（{TOOL_INVENTORY.length} 项）
          </Typography>
          <TableContainer>
            <Table size="small">
              <TableHead>
                <TableRow>
                  <TableCell>名称</TableCell>
                  <TableCell>类别</TableCell>
                  <TableCell>后端引擎</TableCell>
                  <TableCell>结果分块</TableCell>
                  <TableCell>独立正文</TableCell>
                  <TableCell>状态</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {TOOL_INVENTORY.map((item) => (
                  <TableRow
                    key={item.key}
                    hover={Boolean(item.nav)}
                    onClick={item.nav ? () => navigate(item.nav) : undefined}
                    sx={item.nav ? { cursor: 'pointer' } : undefined}
                  >
                    <TableCell>
                      <Typography variant="body2" sx={{ fontWeight: 600 }}>
                        {item.name}
                      </Typography>
                      {item.note ? (
                        <Typography variant="caption" color="text.secondary">
                          {item.note}
                        </Typography>
                      ) : null}
                    </TableCell>
                    <TableCell>
                      <Chip size="small" color={KIND_COLOR[item.kind]} variant="outlined" label={KIND_LABEL[item.kind]} />
                    </TableCell>
                    <TableCell>{cell(item.backendEngine)}</TableCell>
                    <TableCell>{cell(item.panels)}</TableCell>
                    <TableCell>{cell(item.docs)}</TableCell>
                    <TableCell>
                      <Tooltip title={item.nav ? `导航入口：${item.nav}` : '未挂导航入口'}>
                        <Chip
                          size="small"
                          variant={item.nav ? 'filled' : 'outlined'}
                          color={item.status === 'pending' ? 'warning' : item.nav ? 'success' : 'default'}
                          label={`${STATUS_LABEL[item.status] || item.status}${item.nav ? ' · 有入口' : ''}`}
                        />
                      </Tooltip>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </TableContainer>
        </CardContent>
      </Card>

      <Card sx={{ borderRadius: 2 }}>
        <CardContent>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 1.5 }}>
            <BuildCircleIcon sx={{ color: '#1677FF' }} />
            <Typography variant="subtitle1" sx={{ fontWeight: 600 }}>
              四处对不上的地方（{issues.length} 条待办）
            </Typography>
          </Box>
          {issues.length === 0 ? (
            <Alert severity="success">四处清单已完全对齐。</Alert>
          ) : (
            <Table size="small">
              <TableHead>
                <TableRow>
                  <TableCell sx={{ width: 90 }}>影响</TableCell>
                  <TableCell>问题</TableCell>
                  <TableCell>说明</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {issues.map((issue) => (
                  <TableRow key={issue.title}>
                    <TableCell>
                      <Chip
                        size="small"
                        variant="outlined"
                        color={issue.level === 'blocker' ? 'error' : issue.level === 'warn' ? 'warning' : 'info'}
                        label={issue.level === 'blocker' ? '结果错位' : issue.level === 'warn' ? '显示不一致' : '待补入口'}
                      />
                    </TableCell>
                    <TableCell>
                      <Typography variant="body2" sx={{ fontWeight: 600 }}>
                        {issue.title}
                      </Typography>
                    </TableCell>
                    <TableCell>
                      <Typography variant="body2" color="text.secondary">
                        {issue.detail}
                      </Typography>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </Box>
  )
}