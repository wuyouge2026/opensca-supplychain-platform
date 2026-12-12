import React, { useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import Chip from '@mui/material/Chip'
import CircularProgress from '@mui/material/CircularProgress'
import InputAdornment from '@mui/material/InputAdornment'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableContainer from '@mui/material/TableContainer'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import TextField from '@mui/material/TextField'
import Typography from '@mui/material/Typography'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import SearchIcon from '@mui/icons-material/Search'
import { PageHeader, SectionCard, KeyValueList, ErrorBanner, StatusTag } from '../../components/ui'
import useCapabilities from '../../hooks/useCapabilities'

/**
 * 智能体页：Copilot 运行状态 + 智能体清单 + 内置工具。
 *
 * 清单采用**表格排版**（参考 CyberStrikeAI 智能体管理页）：首列「名称 + 标识」，
 * 其后类型/工具/描述。表格比卡片更省纵向空间，5-20 个角色时仍可一屏浏览；
 * 描述列单行省略，完整文案在 title 提示里。顶部搜索框按名称/标识/描述过滤。
 */
export default function AgentPage() {
  const navigate = useNavigate()
  const { caps, loading, error, reload } = useCapabilities()
  const agent = caps?.agent
  const [search, setSearch] = useState('')

  const agents = useMemo(() => caps?.agent?.agents ?? [], [caps])
  // 分组 id → 中文名（后端下发，与浮层下拉同源）
  const groupLabels = useMemo(() => caps?.agent?.groups ?? {}, [caps])
  const filtered = useMemo(() => {
    const needle = search.trim().toLowerCase()
    if (!needle) return agents
    return agents.filter((a) => [a.name, a.id, a.description]
      .some((value) => String(value || '').toLowerCase().includes(needle)))
  }, [agents, search])

  return (
    <Box>
      <Button startIcon={<ArrowBackIcon />} onClick={() => navigate('/capabilities')} sx={{ textTransform: 'none', mb: 1, color: 'text.secondary' }}>
        返回能力中心
      </Button>
      <PageHeader
        title="智能体"
        description="Copilot AI 助手——基于平台数据回答风险、项目与评估问题的对话智能体"
        extra={agent && <StatusTag status={agent.available ? 'completed' : 'cancelled'} label={agent.available ? '可用' : '不可用'} />}
      />
      <ErrorBanner error={error} onRetry={reload} />
      {loading ? (
        <Box sx={{ display: 'flex', justifyContent: 'center', py: 6 }}><CircularProgress /></Box>
      ) : (
        <>
          <SectionCard title="运行状态" description={agent?.available ? 'LLM 已配置且服务可用，任意页面右侧浮层唤起对话' : 'LLM 未配置或服务不可用——前往系统设置检查 AI 大模型配置'}>
            {agent ? (
              <KeyValueList items={[
                { label: '可用状态', value: agent.available ? '可用' : '不可用' },
                { label: 'LLM 开关', value: agent.enabled ? '已启用' : '停用' },
                { label: '模型', value: agent.model || '—' },
                { label: '会话历史', value: agent.historyEnabled ? '已开启（30 天保留）' : '关闭' },
                { label: '知识库版本', value: agent.knowledgeVersion || '—' },
              ]} />
            ) : (
              <Typography variant="body2" sx={{ color: 'text.secondary' }}>状态不可用</Typography>
            )}
          </SectionCard>

          <SectionCard
            title={`智能体（${agents.length}）`}
            description="预置专业角色，Copilot 浮层顶部可切换（切换即开新对话）"
            sx={{ mt: 2 }}
          >
            <TextField
              size="small"
              fullWidth
              placeholder="搜索名称或标识"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              inputProps={{ 'aria-label': 'agent-search' }}
              sx={{ mb: 1.5, maxWidth: 420 }}
              InputProps={{
                startAdornment: (
                  <InputAdornment position="start"><SearchIcon sx={{ fontSize: 18, color: 'text.disabled' }} /></InputAdornment>
                ),
              }}
            />
            <TableContainer>
              <Table size="small">
                <TableHead>
                  <TableRow>
                    <TableCell sx={{ fontWeight: 600, width: '24%' }}>智能体</TableCell>
                    <TableCell sx={{ fontWeight: 600, width: '10%' }}>分组</TableCell>
                    <TableCell sx={{ fontWeight: 600, width: '10%' }}>类型</TableCell>
                    <TableCell sx={{ fontWeight: 600, width: '30%' }}>工具</TableCell>
                    <TableCell sx={{ fontWeight: 600 }}>描述</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {filtered.map((item) => (
                    <TableRow key={item.id} hover data-testid={`agent-row-${item.id}`}>
                      <TableCell>
                        <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, flexWrap: 'wrap' }}>
                          <Typography variant="body2" sx={{ fontWeight: 600 }}>{item.name}</Typography>
                          {item.id === agent?.defaultAgent && (
                            <StatusTag status="completed" label="默认" size="small" />
                          )}
                        </Box>
                        <Typography
                          variant="caption"
                          sx={{ color: 'text.secondary', fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace', fontSize: 11 }}
                        >
                          {item.id}
                        </Typography>
                      </TableCell>
                      <TableCell>
                        <Typography variant="body2" sx={{ fontSize: 12.5, color: 'text.secondary' }}>
                          {groupLabels[item.group] || '—'}
                        </Typography>
                      </TableCell>
                      <TableCell>
                        <Chip label="预置" size="small" variant="outlined" sx={{ height: 20, fontSize: 11 }} />
                      </TableCell>
                      <TableCell>
                        <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 0.5 }}>
                          {(item.tools || []).map((tool) => (
                            <Chip
                              key={tool}
                              label={tool}
                              size="small"
                              variant="outlined"
                              sx={{ height: 20, fontSize: 11, fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace' }}
                            />
                          ))}
                        </Box>
                      </TableCell>
                      <TableCell>
                        <Typography
                          variant="body2"
                          title={item.description}
                          sx={{
                            color: 'text.secondary', fontSize: 12.5,
                            overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', maxWidth: 360,
                          }}
                        >
                          {item.description}
                        </Typography>
                      </TableCell>
                    </TableRow>
                  ))}
                  {!filtered.length && (
                    <TableRow>
                      <TableCell colSpan={5} align="center" sx={{ py: 3, color: 'text.secondary' }}>
                        {agents.length ? '没有匹配的智能体' : '智能体清单不可用'}
                      </TableCell>
                    </TableRow>
                  )}
                </TableBody>
              </Table>
            </TableContainer>
          </SectionCard>

          <SectionCard title="内置工具" description={`智能体可调用的平台查询工具，共 ${caps?.skills?.copilotTools?.length ?? 0} 个`} sx={{ mt: 2 }}>
            <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 1 }}>
              {(caps?.skills?.copilotTools || []).map((name) => (
                <Chip key={name} label={name} variant="outlined" size="small" sx={{ fontWeight: 500 }} />
              ))}
            </Box>
          </SectionCard>

          <Box sx={{ mt: 2 }}>
            <Button variant="outlined" onClick={() => navigate('/ai-config')} sx={{ textTransform: 'none' }}>
              管理 AI 大模型配置 →
            </Button>
          </Box>
        </>
      )}
    </Box>
  )
}
