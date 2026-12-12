import React from 'react'
import { useNavigate } from 'react-router-dom'
import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import CircularProgress from '@mui/material/CircularProgress'
import Typography from '@mui/material/Typography'
import Grid from '@mui/material/Grid'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import { PageHeader, SectionCard, StatGrid, KeyValueList, ErrorBanner } from '../../components/ui'
import useCapabilities from '../../hooks/useCapabilities'

/** 知识资产页：漏洞情报 / 许可策略 / 检查表模板 / Copilot 知识库（知识域）。 */
export default function KnowledgePage() {
  const navigate = useNavigate()
  const { caps, loading, error, reload } = useCapabilities()
  const k = caps?.knowledge

  return (
    <Box>
      <Button startIcon={<ArrowBackIcon />} onClick={() => navigate('/capabilities')} sx={{ textTransform: 'none', mb: 1, color: 'text.secondary' }}>
        返回能力中心
      </Button>
      <PageHeader
        title="知识资产"
        description="驱动检测与评估的知识来源：漏洞情报、许可策略、检查表模板、助手知识库"
      />
      <ErrorBanner error={error} onRetry={reload} />
      {loading ? (
        <Box sx={{ display: 'flex', justifyContent: 'center', py: 6 }}><CircularProgress /></Box>
      ) : (
        <>
          <StatGrid columns={4} metrics={[
            { id: 'intel', label: '情报库漏洞条目', value: k?.intelVulnCount ?? '—' },
            { id: 'license', label: '许可策略', value: k?.licensePolicyCount ?? '—' },
            { id: 'template', label: '检查表模板', value: k?.checklistTemplateCount ?? '—' },
            { id: 'kbver', label: '助手知识库版本', value: k?.copilotKnowledgeVersion || '—' },
          ]} />

          <Grid container spacing={2} sx={{ mt: 1 }}>
            <Grid item xs={12} md={6}>
              <SectionCard title="漏洞情报库" description="每日自动采集 CVE 预警，扫描时用于风险匹配">
                <KeyValueList items={[
                  { label: '最后采集时间', value: (k?.intelLastCollect || '—').slice(0, 19).replace('T', ' ') },
                  { label: '漏洞条目', value: k?.intelVulnCount ?? '—' },
                ]} />
                <Typography variant="caption" sx={{ color: 'text.secondary', display: 'block', mt: 1 }}>
                  状态由扫描服务每日报送；采集失败时联系运维检查网络。
                </Typography>
              </SectionCard>
            </Grid>
            <Grid item xs={12} md={6}>
              <SectionCard
                title="知识库"
                description="智能体回答所依赖的平台口径文档（改动必须改版本号，可归因）"
              >
                <KeyValueList items={[
                  { label: '知识库版本', value: k?.copilotKnowledgeVersion || '—' },
                ]} />
                {k?.copilotKnowledgeVersion && k.copilotKnowledgeVersion !== 'unknown' && (
                  <Typography variant="caption" sx={{ color: 'text.secondary', display: 'block', mt: 1 }}>
                    版本随口径文档更新而变化；回答与口径冲突时可按版本归因。
                  </Typography>
                )}
              </SectionCard>
            </Grid>
            <Grid item xs={12} md={6}>
              <SectionCard title="合规知识" description="许可判定依据与评估标准">
                <Button size="small" sx={{ textTransform: 'none', mb: 1 }} onClick={() => navigate('/license-policy')}>
                  许可证策略 →
                </Button>
                <Button size="small" sx={{ textTransform: 'none', mb: 1 }} onClick={() => navigate('/compliance')}>
                  合规中心 →
                </Button>
                <Button size="small" sx={{ textTransform: 'none' }} onClick={() => navigate('/checklist')}>
                  检查表评估 →
                </Button>
              </SectionCard>
            </Grid>
          </Grid>
        </>
      )}
    </Box>
  )
}
