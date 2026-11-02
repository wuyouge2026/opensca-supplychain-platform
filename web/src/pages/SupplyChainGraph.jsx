import React, { useCallback, useEffect, useMemo, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Grid from '@mui/material/Grid'
import Alert from '@mui/material/Alert'
import CircularProgress from '@mui/material/CircularProgress'
import TextField from '@mui/material/TextField'
import MenuItem from '@mui/material/MenuItem'
import Chip from '@mui/material/Chip'
import Button from '@mui/material/Button'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableContainer from '@mui/material/TableContainer'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import RefreshIcon from '@mui/icons-material/Refresh'
import DownloadIcon from '@mui/icons-material/Download'
// A-11：模块化按需引入（原先引全量 echarts-for-react，拉胖 vendor-echarts chunk）
import QaxdChart from '../charts/QaxdChart'
import * as echarts from 'echarts/core'
import { GraphChart } from 'echarts/charts'
import {
  GridComponent,
  TooltipComponent,
  TitleComponent,
  LegendComponent,
} from 'echarts/components'
import { CanvasRenderer } from 'echarts/renderers'
import { downloadWithAuth, fetchProjects, fetchSupplyChainGraph, getTopologyAppendixUrl } from '../api/client'
import { RISK_COLORS } from '../utils'

/**
 * 供应链拓扑（P1 ⑦）：依赖图 + 节点风险评分 + 关键路径。
 *
 * 数据流：扫描回调时把 SBOM 里的节点/依赖边落库 → 本页读库（经平台）→ 图算法在扫描服务侧
 * 算关键路径。页面只负责展示。
 *
 * 一条硬规矩：**拿不到边就明确说清楚**（notice），不画一张看起来完整的假拓扑——
 * 孤立节点容易被误读成"这个项目很干净"。
 */

/** 严重级别 → 颜色；无风险节点用灰色（不夸大也不淹没） */
function nodeColor(node) {
  if (!node || (node.score || 0) <= 0) return '#999999'
  return (RISK_COLORS[node.maxSeverity] || RISK_COLORS.medium || {}).text || '#FF8000'
}

/**
 * 关键路径转成"边集合"，用于在图上高亮。
 * 导出成纯函数便于单测：高亮错一条线，运维就会顺着错链去看。
 */
export function criticalEdgeKeys(graph) {
  const path = (graph && graph.criticalPath) || []
  const keys = new Set()
  for (let i = 0; i + 1 < path.length; i += 1) {
    keys.add(`${path[i]}->${path[i + 1]}`)
  }
  return keys
}

/** 把接口返回的图转成 ECharts option（纯函数，便于单测）。 */
export function buildGraphOption(graph) {
  const nodes = (graph && graph.nodes) || []
  const edges = (graph && graph.edges) || []
  const critical = criticalEdgeKeys(graph)
  const maxScore = Math.max(1, ...nodes.map((n) => n.score || 0))

  return {
    tooltip: {
      formatter: (params) => {
        if (params.dataType === 'edge') return `${params.data.source} → ${params.data.target}`
        const raw = (params.data && params.data.raw) || {}
        return [
          `${raw.name || raw.id}`,
          `版本：${raw.version || '--'}`,
          `风险分：${raw.score ?? 0}`,
          `最高级别：${raw.maxSeverity || '--'}`,
          `发现数：${raw.vulnerabilityCount ?? 0}`,
          `来源：${raw.source === 'binary' ? '二进制成分' : '依赖'}`,
        ].join('<br/>')
      },
    },
    series: [
      {
        type: 'graph',
        layout: 'force',
        roam: true,
        draggable: true,
        label: { show: true, position: 'right', fontSize: 11 },
        force: { repulsion: 260, edgeLength: 130, gravity: 0.1 },
        emphasis: { focus: 'adjacency' },
        data: nodes.map((node) => ({
          id: node.id,
          name: node.name || node.id,
          value: node.score || 0,
          raw: node,
          symbolSize: 12 + Math.round((28 * (node.score || 0)) / maxScore),
          itemStyle: { color: nodeColor(node) },
        })),
        links: edges.map((edge) => ({
          source: edge.from,
          target: edge.to,
          lineStyle: critical.has(`${edge.from}->${edge.to}`)
            ? { width: 3, color: '#FF3333' }
            : { width: 1, color: '#CCCCCC', curvenance: 0.05, curveness: 0.05 },
        })),
      },
    ],
  }
}

export default function SupplyChainGraph() {
  const [searchParams, setSearchParams] = useSearchParams()
  const [projects, setProjects] = useState([])
  const [projectId, setProjectId] = useState(() => searchParams.get('project') || '')
  const [graph, setGraph] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [exporting, setExporting] = useState(false)

  useEffect(() => {
    let mounted = true
    fetchProjects()
      .then((data) => {
        if (!mounted) return
        const list = data || []
        setProjects(list)
        // 深链里的项目必须在列表里，否则退回第一个：否则会拿着不存在的 id 去请求，还以为是"没有数据"
        setProjectId((prev) => {
          if (prev && list.some((p) => String(p.id) === prev)) return prev
          return list[0] ? String(list[0].id) : ''
        })
      })
      .catch((err) => { if (mounted) setError(err.message || '项目列表加载失败') })
    return () => { mounted = false }
  }, [])

  /** 切换项目时把项目写进 URL（?project=），便于分享链接与截图取证指向同一个项目。 */
  const selectProject = useCallback((value) => {
    setProjectId(value)
    setSearchParams(value ? { project: value } : {}, { replace: true })
  }, [setSearchParams])

  const loadGraph = useCallback(async (id) => {
    if (!id) {
      setGraph(null)
      return
    }
    setLoading(true)
    try {
      const data = await fetchSupplyChainGraph(id)
      setGraph(data || null)
      setError('')
    } catch (err) {
      setError(err.message || '拓扑数据加载失败')
      setGraph(null)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => { loadGraph(projectId) }, [projectId, loadGraph])

  /**
   * 导出拓扑附录（HTML）：含关键路径 / Top 风险节点 / 边明细与数据完整性提示。
   * 附录是对外交付物，仅管理员可生成：非管理员会收到 403，这里给可读提示，不静默失败。
   */
  const exportAppendix = useCallback(async () => {
    if (!projectId) return
    setExporting(true)
    try {
      await downloadWithAuth(getTopologyAppendixUrl(projectId))
      setError('')
    } catch (err) {
      setError(err.message || '拓扑附录导出失败')
    } finally {
      setExporting(false)
    }
  }, [projectId])

  const option = useMemo(() => (graph ? buildGraphOption(graph) : null), [graph])
  const stats = (graph && graph.stats) || {}
  const topNodes = ((graph && graph.summary && graph.summary.topNodes) || [])
  const criticalPath = (graph && graph.criticalPath) || []
  const nodeById = useMemo(() => {
    const map = {}
    ;((graph && graph.nodes) || []).forEach((n) => { map[n.id] = n })
    return map
  }, [graph])

  return (
    <Box>
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 2, mb: 2.5, flexWrap: 'wrap' }}>
        <Typography variant="h4" sx={{ fontWeight: 600 }}>供应链拓扑</Typography>
        <TextField
          select size="small" label="项目" value={projectId} aria-label="topology-project"
          onChange={(e) => selectProject(e.target.value)} sx={{ minWidth: 220 }}
        >
          {projects.map((p) => <MenuItem key={p.id} value={String(p.id)}>{p.name}</MenuItem>)}
        </TextField>
        <Button
          size="small" variant="outlined" aria-label="topology-refresh"
          startIcon={<RefreshIcon />} onClick={() => loadGraph(projectId)}
          sx={{ textTransform: 'none', borderRadius: 6 }}
        >
          刷新
        </Button>
        <Button
          size="small" variant="outlined" aria-label="topology-appendix"
          startIcon={<DownloadIcon />} onClick={exportAppendix}
          disabled={!projectId || exporting}
          sx={{ textTransform: 'none', borderRadius: 6 }}
        >
          {exporting ? '导出中…' : '导出拓扑附录'}
        </Button>
      </Box>

      {error && <Alert severity="error" sx={{ mb: 2 }}>{error}</Alert>}

      {loading ? (
        <Box sx={{ display: 'flex', justifyContent: 'center', py: 8 }}><CircularProgress /></Box>
      ) : !graph ? (
        <Alert severity="info">请选择项目后查看依赖拓扑。</Alert>
      ) : (
        <>
          <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap', mb: 2 }}>
            <Chip size="small" label={`节点 ${stats.nodes ?? 0}`} sx={{ bgcolor: 'rgba(45, 107, 230, 0.10)', color: '#2D6BE6' }} />
            <Chip size="small" label={`依赖边 ${stats.edges ?? 0}`} sx={{ bgcolor: 'rgba(51, 153, 0, 0.10)', color: '#339900' }} />
            <Chip size="small" label={`最大深度 ${stats.maxDepth ?? 0}`} />
            <Chip
              size="small"
              label={`未解析引用 ${stats.unresolvedDependencies ?? 0}`}
              sx={(stats.unresolvedDependencies || 0) > 0 ? { bgcolor: 'rgba(255, 128, 0, 0.10)', color: '#FF8000' } : {}}
            />
            <Chip
              size="small"
              label={`环 ${stats.cycles ?? 0}`}
              sx={(stats.cycles || 0) > 0 ? { bgcolor: 'rgba(255, 51, 51, 0.10)', color: '#FF3333' } : {}}
            />
          </Box>

          {/* 数据缺失时把原因写在最显眼处：孤立节点不是"很干净" */}
          {graph.notice ? <Alert severity="warning" sx={{ mb: 2 }} aria-label="topology-notice">{graph.notice}</Alert> : null}

          <Grid container spacing={2.5}>
            <Grid item xs={12} md={8}>
              <Card sx={{ borderRadius: 2 }}>
                <CardContent>
                  <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 1 }}>依赖图</Typography>
                  {criticalPath.length > 1 ? (
                    <Typography variant="caption" sx={{ color: 'text.secondary' }}>
                      红色为关键路径（累计风险最高）：{criticalPath.map((id) => (nodeById[id] || {}).name || id).join(' → ')}
                    </Typography>
                  ) : (
                    <Typography variant="caption" sx={{ color: 'text.secondary' }}>暂无关键路径（需要有依赖边且节点带风险分）</Typography>
                  )}
                  <Box sx={{ height: 460, mt: 1 }} data-testid="topology-chart">
                    <QaxdChart echarts={echarts} option={option} style={{ height: '100%', width: '100%' }} notMerge />
                  </Box>
                </CardContent>
              </Card>
            </Grid>

            <Grid item xs={12} md={4}>
              <Card sx={{ borderRadius: 2 }}>
                <CardContent>
                  <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 1.5 }}>
                    Top 风险节点
                  </Typography>
                  {topNodes.length === 0 ? (
                    <Typography variant="body2" sx={{ color: 'text.secondary' }}>
                      范围内没有带风险分的节点（可能这些组件当前没有命中的漏洞）。
                    </Typography>
                  ) : (
                    <TableContainer>
                      <Table size="small" aria-label="topology-top-nodes">
                        <TableHead>
                          <TableRow>
                            <TableCell>组件</TableCell>
                            <TableCell align="right">风险分</TableCell>
                          </TableRow>
                        </TableHead>
                        <TableBody>
                          {topNodes.map((node) => (
                            <TableRow key={node.id}>
                              <TableCell>
                                <Typography variant="body2" sx={{ fontWeight: 500 }}>{node.name}</Typography>
                                <Typography variant="caption" sx={{ color: 'text.secondary' }}>
                                  {node.version || '--'}{node.source === 'binary' ? ' · 二进制成分' : ''}
                                </Typography>
                              </TableCell>
                              <TableCell align="right">
                                <Chip
                                  size="small" label={node.score}
                                  sx={{ bgcolor: (RISK_COLORS[node.maxSeverity] || {}).bg || '#F2F2F2', color: nodeColor(node), fontSize: 11 }}
                                />
                              </TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                    </TableContainer>
                  )}
                </CardContent>
              </Card>
            </Grid>
          </Grid>
        </>
      )}
    </Box>
  )
}