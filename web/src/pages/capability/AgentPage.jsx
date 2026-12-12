import React from 'react'
import { useNavigate } from 'react-router-dom'
import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import CircularProgress from '@mui/material/CircularProgress'
import Typography from '@mui/material/Typography'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import { PageHeader, SectionCard, KeyValueList, ErrorBanner, StatusTag } from '../../components/ui'
import { Chip } from '@mui/material'
import useCapabilities from '../../hooks/useCapabilities'

/** 智能体页：Copilot 状态 / 模型 / 知识库 / 内置工具（参考版 agents 域对应物）。 */
export default function AgentPage() {
  const navigate = useNavigate()
  const { caps, loading, error, reload } = useCapabilities()
  const agent = caps?.agent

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
              ]} />
            ) : (
              <Typography variant="body2" sx={{ color: 'text.secondary' }}>状态不可用</Typography>
            )}
          </SectionCard>

          <SectionCard title="知识库" description="智能体回答所依赖的平台口径文档（改动必须改版本号，可归因）" sx={{ mt: 2 }}>
            <KeyValueList items={[
              { label: '知识库版本', value: agent?.knowledgeVersion || '—' },
            ]} />
            {agent?.knowledgeVersion && agent.knowledgeVersion !== 'unknown' && (
              <Typography variant="caption" sx={{ color: 'text.secondary', display: 'block', mt: 1 }}>
                版本随口径文档更新而变化；回答与口径冲突时可按版本归因。
              </Typography>
            )}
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
