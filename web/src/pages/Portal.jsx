import React, { useEffect, useState } from 'react'
import Alert from '@mui/material/Alert'
import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Chip from '@mui/material/Chip'
import CircularProgress from '@mui/material/CircularProgress'
import FormControl from '@mui/material/FormControl'
import InputLabel from '@mui/material/InputLabel'
import MenuItem from '@mui/material/MenuItem'
import Select from '@mui/material/Select'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableContainer from '@mui/material/TableContainer'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import Typography from '@mui/material/Typography'
import DownloadIcon from '@mui/icons-material/Download'
import {
  downloadPortalReport,
  fetchPortalOverview,
  fetchPortalProjectFindings,
  fetchPortalProjects,
  fetchPortalReports,
} from '../api/portal'
import { formatDateTime } from '../utils'

/**
 * 客户门户（只读）。
 *
 * 安全边界全部在服务端：本页只调用 /api/portal/**，不会请求 /customers、/projects 等业务接口
 * （门户账号访问它们会被后端 403）。页面自身也不传 customerId——客户由会话用户绑定决定。
 * 独立最小壳（不经过 Layout / CustomerGate）：没有业务导航、客户切换器、Copilot 等会发业务请求的组件。
 */

const SEVERITY_LABELS = {
  critical: '极危',
  high: '高危',
  medium: '中危',
  low: '低危',
  info: '提示',
}

const STATUS_LABELS = {
  open: '待确认',
  pending: '待处理',
  confirmed: '已确认',
  remediating: '整改中',
  retested: '已复测',
  fixed: '已修复',
  closed: '已关闭',
  false_positive: '误报',
  wont_fix: '不修复',
  accepted: '已接受',
  resolved: '已解决',
}

function severityText(value) {
  const raw = value == null ? '' : String(value).trim()
  if (!raw) return '--'
  return SEVERITY_LABELS[raw.toLowerCase()] || raw
}

function statusText(value) {
  const raw = value == null ? '' : String(value).trim()
  if (!raw) return '--'
  return STATUS_LABELS[raw.toLowerCase()] || raw
}

function SummaryCard({ label, value, children }) {
  return (
    <Card sx={{ flex: '1 1 220px', minWidth: 200 }}>
      <CardContent>
        <Typography variant="body2" sx={{ color: 'text.secondary', mb: 1 }}>{label}</Typography>
        <Typography variant="h4" sx={{ fontWeight: 700, lineHeight: 1.2 }}>{value}</Typography>
        {children}
      </CardContent>
    </Card>
  )
}

export default function Portal() {
  const [overview, setOverview] = useState(null)
  const [projects, setProjects] = useState([])
  const [reports, setReports] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  const [selectedProject, setSelectedProject] = useState(null)
  const [severity, setSeverity] = useState('')
  const [findings, setFindings] = useState([])
  const [findingsLoading, setFindingsLoading] = useState(false)
  const [findingsError, setFindingsError] = useState('')

  const [downloadError, setDownloadError] = useState('')
  const [downloadingId, setDownloadingId] = useState(null)

  useEffect(() => {
    let cancelled = false
    setLoading(true)
    setError('')
    Promise.all([fetchPortalOverview(), fetchPortalProjects(), fetchPortalReports()])
      .then(([overviewData, projectList, reportList]) => {
        if (cancelled) return
        setOverview(overviewData || null)
        setProjects(Array.isArray(projectList) ? projectList : [])
        setReports(Array.isArray(reportList) ? reportList : [])
      })
      .catch((err) => {
        if (cancelled) return
        setError(err?.message || '加载客户门户失败')
      })
      .finally(() => {
        if (!cancelled) setLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [])

  useEffect(() => {
    if (!selectedProject) {
      setFindings([])
      setFindingsError('')
      return undefined
    }
    let cancelled = false
    setFindingsLoading(true)
    setFindingsError('')
    fetchPortalProjectFindings(selectedProject.id, severity)
      .then((list) => {
        if (!cancelled) setFindings(Array.isArray(list) ? list : [])
      })
      .catch((err) => {
        if (cancelled) return
        setFindings([])
        setFindingsError(err?.message || '加载项目风险失败')
      })
      .finally(() => {
        if (!cancelled) setFindingsLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [selectedProject, severity])

  const handleSelectProject = (project) => {
    setSeverity('')
    setSelectedProject(project)
  }

  const handleDownload = async (report) => {
    setDownloadError('')
    setDownloadingId(report.id)
    try {
      await downloadPortalReport(report.id, report.name)
    } catch (err) {
      setDownloadError(err?.message || '下载报告失败')
    } finally {
      setDownloadingId(null)
    }
  }

  const handleLogout = () => {
    localStorage.removeItem('token')
    localStorage.removeItem('user')
    window.location.href = '/login'
  }

  const openFindings = overview?.openFindings || {}

  return (
    <Box sx={{ minHeight: '100vh', bgcolor: 'background.default' }}>
      {/* 最小门户壳：品牌 + 客户名 + 退出，不渲染业务导航/客户切换器/Copilot */}
      <Box
        component="header"
        sx={{
          display: 'flex', alignItems: 'center', justifyContent: 'space-between',
          gap: 2, px: { xs: 2, md: 4 }, py: 1.5,
          borderBottom: '1px solid', borderColor: 'divider', bgcolor: 'background.paper',
        }}
      >
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5, minWidth: 0 }}>
          <Typography variant="h6" sx={{ fontWeight: 700, color: 'primary.main', whiteSpace: 'nowrap' }}>
            OpenSCA
          </Typography>
          <Typography variant="body2" sx={{ color: 'text.secondary', whiteSpace: 'nowrap' }}>
            客户门户
          </Typography>
        </Box>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5 }}>
          {overview?.customerName && (
            <Typography variant="body2" noWrap sx={{ fontWeight: 600 }}>
              {overview.customerName}
            </Typography>
          )}
          <Button size="small" variant="outlined" onClick={handleLogout}>退出登录</Button>
        </Box>
      </Box>

      <Box component="main" sx={{ maxWidth: 1280, mx: 'auto', px: { xs: 2, md: 4 }, py: { xs: 2, md: 4 } }}>
        <Box sx={{ mb: 3 }}>
          <Typography variant="h4" data-testid="portal-title">客户门户</Typography>
          <Typography variant="body2" sx={{ color: 'text.secondary', mt: 0.5 }}>
            {overview?.customerName
              ? `当前客户：${overview.customerName}`
              : '查看本客户的项目、风险与报告（只读）'}
          </Typography>
        </Box>

        {error && (
          <Alert severity="error" sx={{ mb: 3 }}>{error}</Alert>
        )}

        {loading ? (
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5, py: 4 }}>
            <CircularProgress size={22} />
            <Typography variant="body2" sx={{ color: 'text.secondary' }}>加载中...</Typography>
          </Box>
        ) : (
          !error && (
            <>
              <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 2, mb: 3 }}>
                <SummaryCard label="项目数量" value={overview?.projectCount ?? 0} />
                <SummaryCard label="未关闭风险" value={openFindings.total ?? 0}>
                  <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 0.75, mt: 1.5 }}>
                    <Chip size="small" color="error" variant="outlined" label={`极危 ${openFindings.critical ?? 0}`} />
                    <Chip size="small" color="warning" variant="outlined" label={`高危 ${openFindings.high ?? 0}`} />
                    <Chip size="small" color="warning" variant="outlined" label={`中危 ${openFindings.medium ?? 0}`} />
                    <Chip size="small" color="success" variant="outlined" label={`低危 ${openFindings.low ?? 0}`} />
                  </Box>
                </SummaryCard>
                <SummaryCard label="报告数量" value={overview?.reportCount ?? 0} />
              </Box>

              {/* 项目列表 */}
              <Card sx={{ mb: 3 }}>
                <CardContent>
                  <Typography variant="h6" sx={{ mb: 1.5 }}>我的项目</Typography>
                  <TableContainer>
                    <Table size="small">
                      <TableHead>
                        <TableRow>
                          <TableCell>项目名称</TableCell>
                          <TableCell>项目编号</TableCell>
                          <TableCell align="right">未关闭风险</TableCell>
                          <TableCell>最近扫描</TableCell>
                          <TableCell align="right">操作</TableCell>
                        </TableRow>
                      </TableHead>
                      <TableBody>
                        {projects.length === 0 ? (
                          <TableRow>
                            <TableCell colSpan={5}>
                              <Typography variant="body2" sx={{ color: 'text.secondary' }}>暂无项目</Typography>
                            </TableCell>
                          </TableRow>
                        ) : projects.map((project) => (
                          <TableRow key={project.id} hover selected={selectedProject?.id === project.id}>
                            <TableCell>{project.name || '--'}</TableCell>
                            <TableCell>{project.code || '--'}</TableCell>
                            <TableCell align="right">{project.openFindings ?? 0}</TableCell>
                            <TableCell>{project.lastScanAt ? formatDateTime(project.lastScanAt) : '--'}</TableCell>
                            <TableCell align="right">
                              <Button size="small" onClick={() => handleSelectProject(project)}>
                                查看风险
                              </Button>
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </TableContainer>
                </CardContent>
              </Card>

              {/* 项目风险（点击项目后展开） */}
              {selectedProject && (
                <Card sx={{ mb: 3 }}>
                  <CardContent>
                    <Box sx={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: 2, mb: 1.5 }}>
                      <Typography variant="h6">
                        项目风险：{selectedProject.name}
                      </Typography>
                      <FormControl size="small" sx={{ minWidth: 140 }}>
                        <InputLabel id="portal-severity-label">严重程度</InputLabel>
                        <Select
                          labelId="portal-severity-label"
                          label="严重程度"
                          value={severity}
                          onChange={(event) => setSeverity(event.target.value)}
                        >
                          <MenuItem value="">全部</MenuItem>
                          <MenuItem value="critical">极危</MenuItem>
                          <MenuItem value="high">高危</MenuItem>
                          <MenuItem value="medium">中危</MenuItem>
                          <MenuItem value="low">低危</MenuItem>
                        </Select>
                      </FormControl>
                    </Box>

                    {findingsLoading ? (
                      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5, py: 2 }}>
                        <CircularProgress size={20} />
                        <Typography variant="body2" sx={{ color: 'text.secondary' }}>加载风险中...</Typography>
                      </Box>
                    ) : findingsError ? (
                      <Alert severity="error">{findingsError}</Alert>
                    ) : findings.length === 0 ? (
                      <Typography variant="body2" sx={{ color: 'text.secondary' }}>该项目暂无风险</Typography>
                    ) : (
                      <TableContainer>
                        <Table size="small">
                          <TableHead>
                            <TableRow>
                              <TableCell>风险标题</TableCell>
                              <TableCell>严重程度</TableCell>
                              <TableCell>状态</TableCell>
                              <TableCell>组件</TableCell>
                              <TableCell>版本</TableCell>
                            </TableRow>
                          </TableHead>
                          <TableBody>
                            {findings.map((finding) => (
                              <TableRow key={finding.id}>
                                <TableCell>{finding.title || '--'}</TableCell>
                                <TableCell>{severityText(finding.severity)}</TableCell>
                                <TableCell>{statusText(finding.status)}</TableCell>
                                <TableCell>{finding.componentName || '--'}</TableCell>
                                <TableCell>{finding.componentVersion || '--'}</TableCell>
                              </TableRow>
                            ))}
                          </TableBody>
                        </Table>
                      </TableContainer>
                    )}
                  </CardContent>
                </Card>
              )}

              {/* 报告列表 */}
              <Card>
                <CardContent>
                  <Typography variant="h6" sx={{ mb: 1.5 }}>我的报告</Typography>
                  {downloadError && <Alert severity="error" sx={{ mb: 1.5 }}>{downloadError}</Alert>}
                  <TableContainer>
                    <Table size="small">
                      <TableHead>
                        <TableRow>
                          <TableCell>报告名称</TableCell>
                          <TableCell>格式</TableCell>
                          <TableCell>生成时间</TableCell>
                          <TableCell align="right">操作</TableCell>
                        </TableRow>
                      </TableHead>
                      <TableBody>
                        {reports.length === 0 ? (
                          <TableRow>
                            <TableCell colSpan={4}>
                              <Typography variant="body2" sx={{ color: 'text.secondary' }}>暂无报告</Typography>
                            </TableCell>
                          </TableRow>
                        ) : reports.map((report) => (
                          <TableRow key={report.id}>
                            <TableCell>{report.name || '--'}</TableCell>
                            <TableCell>{report.format || '--'}</TableCell>
                            <TableCell>{report.createdAt ? formatDateTime(report.createdAt) : '--'}</TableCell>
                            <TableCell align="right">
                              <Button
                                size="small"
                                variant="outlined"
                                startIcon={<DownloadIcon />}
                                disabled={downloadingId === report.id}
                                onClick={() => handleDownload(report)}
                              >
                                {downloadingId === report.id ? '下载中...' : '下载'}
                              </Button>
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </TableContainer>
                </CardContent>
              </Card>
            </>
          )
        )}
      </Box>
    </Box>
  )
}
