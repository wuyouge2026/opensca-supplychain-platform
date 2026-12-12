import React from 'react'
import { useNavigate } from 'react-router-dom'
import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import CircularProgress from '@mui/material/CircularProgress'
import Typography from '@mui/material/Typography'
import Chip from '@mui/material/Chip'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import { PageHeader, SectionCard, ErrorBanner, StatusTag } from '../../components/ui'
import { TOOL_INVENTORY } from '../../constants/toolInventory'
import useCapabilities from '../../hooks/useCapabilities'

/** 技能页：Copilot 内置工具 + 检测引擎能力清单（技能域）。 */
export default function SkillsPage() {
  const navigate = useNavigate()
  const { caps, loading, error, reload } = useCapabilities()

  const engineItems = TOOL_INVENTORY.filter((t) => t.kind === 'engine' || t.kind === 'detector')

  return (
    <Box>
      <Button startIcon={<ArrowBackIcon />} onClick={() => navigate('/capabilities')} sx={{ textTransform: 'none', mb: 1, color: 'text.secondary' }}>
        返回能力中心
      </Button>
      <PageHeader
        title="技能"
        description="平台的可执行能力：智能体工具 + 检测引擎"
      />
      <ErrorBanner error={error} onRetry={reload} />
      {loading ? (
        <Box sx={{ display: 'flex', justifyContent: 'center', py: 6 }}><CircularProgress /></Box>
      ) : (
        <>
          <SectionCard
            title="智能体工具"
            description={`Copilot 可调用的平台查询工具，共 ${caps?.skills?.copilotTools?.length ?? 0} 个`}
          >
            <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 1 }}>
              {(caps?.skills?.copilotTools || []).map((name) => (
                <Chip key={name} label={name} variant="outlined" size="small" sx={{ fontWeight: 500 }} />
              ))}
            </Box>
          </SectionCard>

          <SectionCard
            title="检测引擎"
            description={`共 ${engineItems.length} 项 · 点击进入工具详情`}
            sx={{ mt: 2 }}
          >
            <Box sx={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(200px, 1fr))', gap: 1.5 }}>
              {engineItems.map((t) => (
                <Box
                  key={t.key}
                  onClick={() => t.nav && navigate(t.nav)}
                  sx={{
                    p: 1.5, border: '1px solid', borderColor: 'var(--os-border)', borderRadius: 2,
                    cursor: t.nav ? 'pointer' : 'default',
                    '&:hover': t.nav ? { bgcolor: 'var(--os-fill-0)' } : {},
                  }}
                >
                  <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <Typography variant="body2" sx={{ fontWeight: 600 }}>{t.name}</Typography>
                    <StatusTag status={t.status} label={t.status === 'ready' ? '已就绪' : t.status} size="small" />
                  </Box>
                </Box>
              ))}
            </Box>
            <Button size="small" sx={{ mt: 2, textTransform: 'none' }} onClick={() => navigate('/tools')}>
              工具与引擎总览 →
            </Button>
          </SectionCard>
        </>
      )}
    </Box>
  )
}
