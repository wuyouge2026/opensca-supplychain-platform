/**
 * 能力中心 —— 引擎能力总览 + AI 模型状态（2026-12-12，参考版 capabilities 分区
 * 模式按本平台数据源落地）。
 *
 * 数据源：
 * - 引擎卡片：TOOL_INVENTORY（24 项声明式能力清单）+ getRulehubStatus()
 *   实时通道版本（channel 字段映射，缺失时显示 —）
 * - AI 卡片：getAiConfig()（模型路径/阈值/LLM 端点，密钥不回显）
 * - 各引擎详情跳转 TOOL_INVENTORY.nav
 *
 * 为什么不做 MCP/知识库/技能/智能体：参考版这些模块依赖其 Go 后端专属 API
 * （/monitor /knowledge /skills /multi-agent），本平台无对应数据源；本平台
 * 的"能力"就是检测引擎与 AI 模型。
 */
import React, { useEffect, useState, useCallback } from 'react'
import { useNavigate } from 'react-router-dom'
import Box from '@mui/material/Box'
import Grid from '@mui/material/Grid'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Typography from '@mui/material/Typography'
import Button from '@mui/material/Button'
import CircularProgress from '@mui/material/CircularProgress'
import Chip from '@mui/material/Chip'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import MemoryIcon from '@mui/icons-material/Memory'
import AutoAwesomeIcon from '@mui/icons-material/AutoAwesome'
import { TOOL_INVENTORY } from '../constants/toolInventory'
import { getRulehubStatus, getAiConfig, getCapabilities } from '../api/client'
import { PageHeader, SectionCard, StatGrid, ErrorBanner, StatusTag, KeyValueList } from '../components/ui'

/** RuleHub 通道名 ←→ 引擎 key 映射（通道覆盖的引擎共享该通道版本）。 */
const CHANNEL_BY_ENGINE = {
  trivy: 'trivy-db',
  semgrep: 'semgrep-rules',
  depreach: 'osv',
  osvscanner: 'osv',
  guarddog: 'platform',
  ai_malicious: 'models',
}

export default function CapabilityCenter() {
  const navigate = useNavigate()
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [rulehub, setRulehub] = useState(null)
  const [aiConfig, setAiConfig] = useState(null)
  const [caps, setCaps] = useState(null)

  const load = useCallback(async () => {
    setError('')
    setLoading(true)
    try {
      const [rh, ai, cap] = await Promise.all([
        getRulehubStatus().catch(() => null),
        getAiConfig().catch(() => null),
        getCapabilities().catch(() => null),
      ])
      setRulehub(rh)
      setAiConfig(ai)
      setCaps(cap)
    } catch (err) {
      setError(err.message || '加载失败')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    load()
    // 60 秒自动刷新（与仪表板同参数）
    const timer = window.setInterval(load, 60000)
    return () => window.clearInterval(timer)
  }, [load])

  const channels = (rulehub?.channels || [])
  const channelByName = {}
  for (const c of channels) channelByName[c.name] = c

  // 引擎卡片数据：TOOL_INVENTORY 里的 engines + rules
  const engineItems = TOOL_INVENTORY.filter((t) => t.kind === 'engine' || t.kind === 'detector')
  const channelCovered = engineItems.filter((t) => {
    const ch = CHANNEL_BY_ENGINE[t.key] || t.channel
    return ch && channelByName[ch]
  }).length

  const upToDateCount = channels.filter((c) => c.upToDate).length
  const metrics = [
    { id: 'total', label: '能力项', value: engineItems.length, icon: <MemoryIcon /> },
    { id: 'channels', label: '更新通道', value: channels.length, icon: <AutoAwesomeIcon /> },
    { id: 'covered', label: '通道覆盖引擎', value: channelCovered, icon: <MemoryIcon /> },
    { id: 'uptodate', label: '通道已同步', value: upToDateCount, icon: <AutoAwesomeIcon /> },
    { id: 'ai', label: 'AI 模型', value: aiConfig?.ai_enabled ? '已启用' : '停用', icon: <AutoAwesomeIcon /> },
  ]

  return (
    <Box>
      <Button startIcon={<ArrowBackIcon />} onClick={() => navigate('/')} sx={{ textTransform: 'none', mb: 1, color: 'text.secondary' }}>
        返回工作台
      </Button>
      <PageHeader
        title="能力中心"
        description="检测引擎与 AI 模型的版本、更新通道与运行状态 · 每 60 秒自动刷新"
        extra={(
          <Button variant="outlined" size="small" onClick={load}>
            刷新
          </Button>
        )}
      />
      <ErrorBanner error={error} onRetry={load} />
      {loading ? (
        <Box sx={{ display: 'flex', justifyContent: 'center', py: 6 }}><CircularProgress /></Box>
      ) : (
        <>
          <StatGrid columns={5} metrics={metrics} />

          <Grid container spacing={2} sx={{ mt: 1 }}>
            {/* 引擎能力清单 */}
            <Grid item xs={12} md={7}>
              <SectionCard title="检测引擎能力" description={`共 ${engineItems.length} 项（引擎 + 检测器）· 版本取自 RuleHub 更新通道实时数据`}>
                <Box sx={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(220px, 1fr))', gap: 1.5 }}>
                  {engineItems.map((t) => {
                    const chName = CHANNEL_BY_ENGINE[t.key] || t.channel
                    const ch = chName ? channelByName[chName] : null
                    const version = ch?.localVersion || ch?.hubVersion || '—'
                    return (
                      <Card key={t.key} variant="outlined" sx={{ borderRadius: 2, cursor: t.nav ? 'pointer' : 'default', '&:hover': t.nav ? { boxShadow: 3 } : {} }} onClick={() => t.nav && navigate(t.nav)}>
                        <CardContent sx={{ py: 1.5, px: 2, '&:last-child': { pb: 1.5 } }}>
                          <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                            <Typography variant="body2" sx={{ fontWeight: 600 }}>{t.name}</Typography>
                            <StatusTag status={t.status} label={t.status === 'ready' ? '已就绪' : t.status} size="small" />
                          </Box>
                          <Typography variant="caption" sx={{ color: 'text.secondary', display: 'block', mt: 0.5 }}>
                            {chName ? `通道 ${chName} · ${version}` : '声明式能力（无更新通道）'}
                          </Typography>
                        </CardContent>
                      </Card>
                    )
                  })}
                </Box>
              </SectionCard>
            </Grid>

            {/* 更新通道 + AI 模型 */}
            <Grid item xs={12} md={5}>
              <SectionCard title="RuleHub 更新通道" description={`远端规则库中心，共 ${channels.length} 个通道`}>
                <Box sx={{ display: 'grid', gap: 1 }}>
                  {channels.map((c) => (
                    <Box key={c.name} sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                      <Typography variant="body2" sx={{ fontWeight: 500 }}>{c.name}</Typography>
                      <Box sx={{ display: 'flex', gap: 1, alignItems: 'center' }}>
                        <Typography variant="caption" sx={{ color: 'text.secondary' }}>
                          local {c.localVersion || '—'}
                        </Typography>
                        <StatusTag status={c.upToDate ? 'completed' : 'open'} label={c.upToDate ? '已同步' : '待更新'} size="small" />
                      </Box>
                    </Box>
                  ))}
                  {channels.length === 0 && (
                    <Typography variant="body2" sx={{ color: 'text.secondary', py: 2, textAlign: 'center' }}>
                      RuleHub 状态不可用（离线模式或中心未配置）
                    </Typography>
                  )}
                </Box>
              </SectionCard>

              <SectionCard title="AI 模型状态" sx={{ mt: 2 }}>
                {aiConfig ? (
                  <KeyValueList items={[
                    { label: 'AI 恶意包判定', value: aiConfig.ai_enabled ? '已启用' : '停用' },
                    { label: '判定阈值', value: aiConfig.ai_threshold ?? '—' },
                    { label: '模型路径', value: aiConfig.ai_model_path },
                    { label: 'LLM 增强', value: aiConfig.llm_enabled ? '已启用' : '停用' },
                    { label: 'LLM 模型', value: aiConfig.llm_model },
                    { label: 'API Key', value: aiConfig.hasLlmApiKey ? '已配置' : '未配置' },
                  ]} />
                ) : (
                  <Typography variant="body2" sx={{ color: 'text.secondary' }}>AI 配置不可用</Typography>
                )}
                <Button size="small" sx={{ mt: 2, textTransform: 'none' }} onClick={() => navigate('/ai-config')}>
                  管理 AI 配置 →
                </Button>
              </SectionCard>

        {/* ── 参考版 capabilities 三域（2026-12-12）：智能体 / 知识资产 / 技能 ── */}
        <Grid container spacing={2} sx={{ mt: 1 }}>
          <Grid item xs={12} md={6}>
            <SectionCard
              title="智能体"
              description={caps?.agent?.available
                ? 'Copilot AI 助手可用 · 全局右侧浮层唤起'
                : 'Copilot 未启用或 LLM 未配置（系统设置 → AI 大模型配置）'}
            >
              {caps?.agent ? (
                <>
                  <KeyValueList items={[
                    { label: '可用状态', value: caps.agent.available ? '可用' : '不可用' },
                    { label: '模型', value: caps.agent.model || '—' },
                    { label: '知识库版本', value: caps.agent.knowledgeVersion },
                  ]} />
                  <Button size="small" sx={{ textTransform: 'none', mt: 1 }} onClick={() => navigate('/capabilities/agent')}>
                    查看智能体详情 →
                  </Button>
                </>
              ) : (
                <Typography variant="body2" sx={{ color: 'text.secondary' }}>状态不可用</Typography>
              )}
            </SectionCard>
          </Grid>
          <Grid item xs={12} md={6}>
            <SectionCard
              title="知识资产"
              description="漏洞情报 · 许可策略 · 检查表模板 · 助手知识库"
            >
              {caps?.knowledge ? (
                <>
                  <KeyValueList items={[
                    { label: '情报库最后采集', value: (caps.knowledge.intelLastCollect || '—').slice(0, 19).replace('T', ' ') },
                    { label: '情报库漏洞条目', value: caps.knowledge.intelVulnCount ?? '—' },
                  ]} />
                  <Button size="small" sx={{ textTransform: 'none', mt: 1 }} onClick={() => navigate('/capabilities/knowledge')}>
                    查看知识资产 →
                  </Button>
                </>
              ) : (
                <Typography variant="body2" sx={{ color: 'text.secondary' }}>状态不可用</Typography>
              )}
            </SectionCard>
          </Grid>
          <Grid item xs={12}>
            <SectionCard
              title="技能（Copilot 内置工具）"
              description={`智能体可调用的平台工具，共 ${caps?.skills?.copilotToolCount ?? '—'} 个`}
            >
              {caps?.skills?.copilotTools ? (
                <>
                  <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 1 }}>
                    {caps.skills.copilotTools.map((name) => (
                      <Chip key={name} label={name} size="small" variant="outlined" sx={{ fontWeight: 500 }} />
                    ))}
                  </Box>
                  <Button size="small" sx={{ textTransform: 'none', mt: 1 }} onClick={() => navigate('/capabilities/skills')}>
                    查看技能详情 →
                  </Button>
                </>
              ) : (
                <Typography variant="body2" sx={{ color: 'text.secondary' }}>状态不可用</Typography>
              )}
            </SectionCard>
          </Grid>
        </Grid>
            </Grid>
          </Grid>
        </>
      )}
    </Box>
  )
}
