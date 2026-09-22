import React from 'react'
import { useNavigate, useParams } from 'react-router-dom'
import Alert from '@mui/material/Alert'
import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Chip from '@mui/material/Chip'
import Stack from '@mui/material/Stack'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableRow from '@mui/material/TableRow'
import Typography from '@mui/material/Typography'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import { TOOL_INVENTORY } from '../constants/toolInventory'
import { RULE_UPDATE_INFO, findToolOps } from '../constants/toolOps'

/**
 * 单个工具的运维正文（来源 / 在线更新 / 离线包 / 生效方式）。
 *
 * 内容来自 constants/toolOps.js（与系统设置同源，不抄第二份）。这一页回答的是：
 * "这个库/规则集从哪来、怎么更新、断网了怎么办"——系统设置里那 12 条正好就是这些内容，
 * 原先只能在一大页里翻，现在从「引擎与工具总览」逐个点进来。
 */
const RESULT_STATUS = {
  updated: { label: '已更新', color: 'success' },
  pending: { label: '待更新', color: 'warning' },
  unknown: { label: '未知', color: 'default' },
}

/** 统一的"字段 → 值"表格，空值显示破折号（避免空白看起来像没加载）。 */
function FieldTable({ rows }) {
  return (
    <Table size="small">
      <TableBody>
        {rows
          .filter(([, value]) => value !== undefined && value !== null && value !== '')
          .map(([label, value]) => (
            <TableRow key={label}>
              <TableCell sx={{ width: 110, verticalAlign: 'top', color: 'text.secondary' }}>{label}</TableCell>
              <TableCell sx={{ wordBreak: 'break-word' }}>{value}</TableCell>
            </TableRow>
          ))}
      </TableBody>
    </Table>
  )
}

export default function ToolOpsDetail() {
  const { toolKey } = useParams()
  const navigate = useNavigate()

  const inventory = TOOL_INVENTORY.find((item) => item.key === toolKey)
  const ops = findToolOps(toolKey)
  const siblings = TOOL_INVENTORY.filter((item) => findToolOps(item.key))
  const status = RESULT_STATUS[ops?.result?.status] || RESULT_STATUS.unknown

  return (
    <Box>
      <Button
        size="small"
        startIcon={<ArrowBackIcon sx={{ fontSize: 16 }} />}
        onClick={() => navigate('/tools')}
        sx={{ textTransform: 'none', mb: 1 }}
      >
        返回引擎与工具总览
      </Button>

      {!ops ? (
        <Alert severity="warning">
          没有名为「{toolKey}」的工具正文（链接可能已过期）。
          <Button size="small" onClick={() => navigate('/tools')} sx={{ textTransform: 'none', ml: 0.5 }}>
            返回引擎与工具总览
          </Button>
        </Alert>
      ) : (
        <>
          <Typography variant="h5" sx={{ fontWeight: 600, mb: 0.5 }}>
            {inventory?.name || ops.name}
          </Typography>
          <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" sx={{ mb: 2 }}>
            <Chip size="small" color={status.color} variant="outlined" label={status.label} />
            {inventory?.backendEngine ? (
              <Chip size="small" variant="outlined" label={`引擎编排：${inventory.backendEngine}`} />
            ) : null}
            {(inventory?.panels || []).map((panel) => (
              <Chip key={panel} size="small" variant="outlined" label={`结果分块：${panel}`} />
            ))}
          </Stack>

          {/* 同级切换：其余有正文的工具，省得回总览再点 */}
          <Stack direction="row" spacing={0.75} flexWrap="wrap" sx={{ mb: 2 }}>
            {siblings.map((item) => (
              <Chip
                key={item.key}
                size="small"
                clickable
                variant={item.key === toolKey ? 'filled' : 'outlined'}
                color={item.key === toolKey ? 'primary' : 'default'}
                label={item.navLabel || item.name}
                onClick={() => navigate(`/tools/${item.key}`)}
              />
            ))}
          </Stack>

          <Card sx={{ borderRadius: 2, mb: 2 }}>
            <CardContent>
              <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 1 }}>
                目标
              </Typography>
              <Typography variant="body2" color="text.secondary">
                {ops.target || '—'}
              </Typography>
            </CardContent>
          </Card>

          <Card sx={{ borderRadius: 2, mb: 2 }}>
            <CardContent>
              <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 1 }}>
                当前状态
              </Typography>
              <FieldTable
                rows={[
                  ['状态', status.label],
                  ['版本', ops.result?.version],
                  ['规模', ops.result?.scale],
                  ['更新于', ops.result?.updatedAt],
                  ['备注', ops.result?.note],
                ]}
              />
            </CardContent>
          </Card>

          <Card sx={{ borderRadius: 2, mb: 2 }}>
            <CardContent>
              <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 1 }}>
                在线更新
              </Typography>
              <FieldTable
                rows={[
                  ['机制', ops.online?.mechanism],
                  ['频率', ops.online?.freq],
                  ['命令', ops.online?.action],
                  ['备注', ops.online?.note],
                ]}
              />
            </CardContent>
          </Card>

          <Card sx={{ borderRadius: 2 }}>
            <CardContent>
              <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 1 }}>
                离线包（断网环境）
              </Typography>
              <FieldTable
                rows={[
                  ['内容', ops.offline?.content],
                  ['获取', ops.offline?.obtain],
                  ['放置', ops.offline?.place],
                  ['生效', ops.offline?.effect],
                  ['备注', ops.offline?.note],
                ]}
              />
            </CardContent>
          </Card>
        </>
      )}
    </Box>
  )
}
