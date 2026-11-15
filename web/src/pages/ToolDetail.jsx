import React, { useState } from 'react'
import { useNavigate, useParams } from 'react-router-dom'
import Alert from '@mui/material/Alert'
import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Chip from '@mui/material/Chip'
import Dialog from '@mui/material/Dialog'
import DialogActions from '@mui/material/DialogActions'
import DialogContent from '@mui/material/DialogContent'
import DialogTitle from '@mui/material/DialogTitle'
import Divider from '@mui/material/Divider'
import List from '@mui/material/List'
import ListItem from '@mui/material/ListItem'
import ListItemIcon from '@mui/material/ListItemIcon'
import ListItemText from '@mui/material/ListItemText'
import Stack from '@mui/material/Stack'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableRow from '@mui/material/TableRow'
import Typography from '@mui/material/Typography'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import ArrowForwardIosIcon from '@mui/icons-material/ArrowForwardIos'
import CircleIcon from '@mui/icons-material/Circle'
import { TOOL_INVENTORY } from '../constants/toolInventory'
import { CAPABILITY_STATUS, CAPABILITY_TOOLS } from '../constants/toolCapabilities'
import { TOOL_OPS_KEY_ALIAS, findToolOps } from '../constants/toolOps'

/**
 * 单个工具页（引擎/能力的唯一落点）。
 *
 * 三段正文，有哪段显示哪段：
 *   1. 身份 —— 来自 constants/toolInventory.js（类别 / 后端引擎 / 结果分块 / 状态）
 *   2. 能力 —— 来自 constants/toolCapabilities.js（描述 / 要点 / 操作按钮；只有 5 项能力有）
 *   3. 运维 —— 来自 constants/toolOps.js（来源 / 在线更新 / 离线包；12 个工具有）
 *
 * 合并前是两页：/supply-tools/<key> 只有第 2 段、/tools/<key> 只有第 3 段，
 * 同一工具的正文被拆在两个地方——这一段合并就是为了消掉它。
 */
const KIND_LABEL = { engine: '扫描引擎', detector: '内置检测器', platform: '平台能力' }
const INVENTORY_STATUS = { ready: '已就绪', deployed: '已部署', configured: '已配置', pending: '待配置' }
const DOC_STATUS = {
  updated: { label: '已更新', color: 'success' },
  pending: { label: '待更新', color: 'warning' },
}

/** key 归一到清单口径（能力侧写 slsa，清单侧写 provenance）。 */
function sameTool(candidateKey, toolKey) {
  return candidateKey === toolKey || (TOOL_OPS_KEY_ALIAS[candidateKey] || candidateKey) === toolKey
}

/** 统一的"字段 → 值"表格；空值不渲染，避免看起来像没加载。 */
function FieldTable({ rows }) {
  const visible = rows.filter(([, value]) => value !== undefined && value !== null && value !== '')
  if (!visible.length) return null
  return (
    <Table size="small">
      <TableBody>
        {visible.map(([label, value]) => (
          <TableRow key={label}>
            <TableCell sx={{ width: 110, verticalAlign: 'top', color: 'text.secondary' }}>{label}</TableCell>
            <TableCell sx={{ wordBreak: 'break-word' }}>{value}</TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  )
}

export default function ToolDetail() {
  const { toolKey } = useParams()
  const navigate = useNavigate()
  const [toast, setToast] = useState('')
  const [command, setCommand] = useState(null)

  const inventory = TOOL_INVENTORY.find((item) => item.key === toolKey)
  const capability = CAPABILITY_TOOLS.find((tool) => sameTool(tool.key, toolKey))
  const ops = findToolOps(toolKey)
  // 有正文的工具才互相切换：只有清单身份的那 12 项不该出现在这里
  const siblings = TOOL_INVENTORY.filter(
    (item) => findToolOps(item.key) || CAPABILITY_TOOLS.some((tool) => sameTool(tool.key, item.key)),
  )
  const capabilityStatus = capability ? CAPABILITY_STATUS[capability.status] : null
  const docStatus = DOC_STATUS[ops?.result?.status]

  const handleAction = (action) => {
    // 每个入口都必须真的到得了地方：站内路由 / 外链 / 可复制命令。
    // 没有可去处的就如实说——不再统一弹“演示/文档占位”，那会把“按钮坏了”伪装成“这是演示”。
    if (action.kind === 'setup') {
      const node = typeof document !== 'undefined' ? document.getElementById('tool-setup') : null
      if (node && node.scrollIntoView) node.scrollIntoView({ behavior: 'smooth', block: 'start' })
      return
    }
    if (action.kind === 'route' && action.path) {
      navigate(action.path)
      return
    }
    if (action.command) {
      setCommand(action)
      return
    }
    if (action.external) {
      if (action.href) {
        window.open(action.href, '_blank', 'noopener')
        return
      }
      // 外链地址由部署方注入（如 VITE_DTRACK_URL）。未配置时说清"缺配置"，
      // 不要退化成下面那句"还没有可执行入口"——那会让人以为功能没做。
      setToast(`${action.label}：未配置外部地址（部署时设置对应的 VITE_* 环境变量，见 web/.env.example）`)
      setTimeout(() => setToast(''), 4000)
      return
    }
    if (action.href && action.href.startsWith('/') && !action.href.startsWith('/api/')) {
      navigate(action.href)
      return
    }
    setToast(`${capability?.name || toolKey}：这一项还没有可执行的入口（不是演示，是真的缺）`)
    setTimeout(() => setToast(''), 3000)
  }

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

      {!inventory && !capability && !ops ? (
        <Alert severity="warning">
          没有名为「{toolKey}」的工具（链接可能已过期）。
          <Button size="small" onClick={() => navigate('/tools')} sx={{ textTransform: 'none', ml: 0.5 }}>
            返回引擎与工具总览
          </Button>
        </Alert>
      ) : (
        <>
          <Typography variant="h5" sx={{ fontWeight: 600, mb: 0.5 }}>
            {inventory?.name || capability?.name || ops?.name}
          </Typography>
          <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" sx={{ mb: 2 }}>
            {inventory?.kind ? <Chip size="small" variant="outlined" label={KIND_LABEL[inventory.kind]} /> : null}
            <Chip
              size="small"
              color={capabilityStatus?.color || (inventory?.status === 'pending' ? 'warning' : 'success')}
              variant="outlined"
              label={capabilityStatus?.label || INVENTORY_STATUS[inventory?.status] || '—'}
            />
            {inventory?.backendEngine ? (
              <Chip size="small" variant="outlined" label={`引擎编排：${inventory.backendEngine}`} />
            ) : null}
            {(inventory?.panels || []).map((panel) => (
              <Chip key={panel} size="small" variant="outlined" label={`结果分块：${panel}`} />
            ))}
          </Stack>

          {/* 同级切换：其余有正文的工具 */}
          <Stack direction="row" spacing={0.75} flexWrap="wrap" sx={{ mb: 2 }}>
            {siblings.map((item) => (
              <Chip
                key={item.key}
                size="small"
                clickable
                variant={sameTool(item.key, toolKey) ? 'filled' : 'outlined'}
                color={sameTool(item.key, toolKey) ? 'primary' : 'default'}
                label={item.navLabel || item.name}
                onClick={() => navigate(`/tools/${item.key}`)}
              />
            ))}
          </Stack>

          {capability ? (
            <Card sx={{ borderRadius: 2, mb: 2, border: '1px solid', borderColor: `${capability.color}22` }}>
              <CardContent>
                <Stack direction="row" spacing={1} alignItems="center" sx={{ mb: 1 }}>
                  <Typography variant="subtitle1" sx={{ fontWeight: 600 }}>
                    能力
                  </Typography>
                  <Chip size="small" variant="outlined" label={capability.category} />
                </Stack>
                <Typography variant="body2" color="text.secondary" sx={{ mb: 1.5 }}>
                  {capability.desc}
                </Typography>
                <Divider sx={{ mb: 1.5 }} />
                <List dense disablePadding sx={{ mb: 1.5 }}>
                  {capability.points.map((point) => (
                    <ListItem key={point} disableGutters sx={{ py: 0.4 }}>
                      <ListItemIcon sx={{ minWidth: 24 }}>
                        <CircleIcon sx={{ fontSize: 6, color: capability.color }} />
                      </ListItemIcon>
                      <ListItemText primary={point} primaryTypographyProps={{ fontSize: 12.5, lineHeight: 1.5 }} />
                    </ListItem>
                  ))}
                </List>
                <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap' }}>
                  {capability.actions.map((action) => (
                    <Button
                      key={action.label}
                      size="small"
                      variant="outlined"
                      onClick={() => handleAction(action)}
                      endIcon={action.external ? <ArrowForwardIosIcon sx={{ fontSize: 12 }} /> : undefined}
                      sx={{
                        textTransform: 'none',
                        fontSize: 12,
                        borderColor: capability.color,
                        color: capability.color,
                      }}
                    >
                      {action.label}
                    </Button>
                  ))}
                </Box>
              </CardContent>
            </Card>
          ) : null}

          {capability?.setup ? (
            <Card
              id="tool-setup"
              sx={{ borderRadius: 2, mb: 2, border: '1px dashed', borderColor: 'warning.main' }}
            >
              <CardContent>
                <Stack direction="row" spacing={1} alignItems="center" sx={{ mb: 1 }}>
                  <Typography variant="subtitle1" sx={{ fontWeight: 600 }}>
                    配置说明
                  </Typography>
                  {capability.status === 'pending' ? (
                    <Chip size="small" color="warning" variant="outlined" label="尚未就绪" />
                  ) : null}
                </Stack>
                <Typography variant="body2" color="text.secondary" sx={{ mb: 1.5 }}>
                  还差：{capability.setup.needs}
                </Typography>
                <List dense disablePadding sx={{ mb: 1.5 }}>
                  {capability.setup.steps.map((step, index) => (
                    <ListItem key={step} disableGutters sx={{ py: 0.4 }}>
                      <ListItemIcon sx={{ minWidth: 24 }}>
                        <CircleIcon sx={{ fontSize: 6, color: capability.color }} />
                      </ListItemIcon>
                      <ListItemText
                        primary={`${index + 1}. ${step}`}
                        primaryTypographyProps={{ fontSize: 12.5, lineHeight: 1.5 }}
                      />
                    </ListItem>
                  ))}
                </List>
                {capability.setup.commands.map((command) => (
                  <Typography
                    key={command}
                    variant="body2"
                    sx={{ fontFamily: 'monospace', fontSize: 12.5, wordBreak: 'break-all', mb: 0.3 }}
                  >
                    {command}
                  </Typography>
                ))}
              </CardContent>
            </Card>
          ) : null}

          {ops ? (
            <>
              <Card sx={{ borderRadius: 2, mb: 2 }}>
                <CardContent>
                  <Stack direction="row" spacing={1} alignItems="center" sx={{ mb: 1 }}>
                    <Typography variant="subtitle1" sx={{ fontWeight: 600 }}>
                      运维 · 目标
                    </Typography>
                    {docStatus ? <Chip size="small" color={docStatus.color} variant="outlined" label={docStatus.label} /> : null}
                  </Stack>
                  <Typography variant="body2" color="text.secondary">
                    {ops.target || '—'}
                  </Typography>
                </CardContent>
              </Card>

              <Card sx={{ borderRadius: 2, mb: 2 }}>
                <CardContent>
                  <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 1 }}>
                    运维 · 当前状态
                  </Typography>
                  <FieldTable
                    rows={[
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
                    运维 · 在线更新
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
                    运维 · 离线包（断网环境）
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
          ) : null}

          {inventory?.note ? (
            <Alert severity="info" sx={{ mt: 2, fontSize: 12.5 }}>
              {inventory.note}
            </Alert>
          ) : null}
        </>
      )}

      {/* 可复制命令：有些入口的正确形态就是“去项目里跑这条命令”，不是点一下自动执行 */}
      {command ? (
        <Dialog open onClose={() => setCommand(null)} maxWidth="sm" fullWidth>
          <DialogTitle>{command.label}</DialogTitle>
          <DialogContent>
            {command.note ? (
              <Typography variant="body2" color="text.secondary" sx={{ mb: 1.5 }}>
                {command.note}
              </Typography>
            ) : null}
            <Box
              sx={{
                bgcolor: '#0f172a', color: '#e2e8f0', p: 1.5, borderRadius: 1,
                fontFamily: 'monospace', fontSize: 12.5, wordBreak: 'break-all',
              }}
            >
              {command.command}
            </Box>
            <Typography variant="caption" color="text.secondary">
              在项目根目录（opensca/）执行
            </Typography>
          </DialogContent>
          <DialogActions>
            <Button
              onClick={async () => {
                try {
                  await navigator.clipboard.writeText(command.command)
                  setToast('命令已复制')
                } catch {
                  setToast('复制失败，请手动选中复制')
                }
                setTimeout(() => setToast(''), 2000)
              }}
            >
              复制命令
            </Button>
            <Button onClick={() => setCommand(null)}>关闭</Button>
          </DialogActions>
        </Dialog>
      ) : null}

      {toast ? (
        <Alert severity="info" sx={{ position: 'fixed', bottom: 24, right: 24, zIndex: 2000, fontSize: 13 }}>
          {toast}
        </Alert>
      ) : null}
    </Box>
  )
}