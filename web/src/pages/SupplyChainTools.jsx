import React, { useState } from 'react'
import Box from '@mui/material/Box'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Grid from '@mui/material/Grid'
import Typography from '@mui/material/Typography'
import Chip from '@mui/material/Chip'
import Button from '@mui/material/Button'
import List from '@mui/material/List'
import ListItem from '@mui/material/ListItem'
import ListItemIcon from '@mui/material/ListItemIcon'
import ListItemText from '@mui/material/ListItemText'
import Alert from '@mui/material/Alert'
import Divider from '@mui/material/Divider'
import CheckCircleOutlineIcon from '@mui/icons-material/CheckCircleOutline'
import ScheduleIcon from '@mui/icons-material/Schedule'
import AccountTreeIcon from '@mui/icons-material/AccountTree'
import BugReportIcon from '@mui/icons-material/BugReport'
import FactCheckIcon from '@mui/icons-material/FactCheck'
import AutorenewIcon from '@mui/icons-material/Autorenew'
import VerifiedIcon from '@mui/icons-material/Verified'
import ArrowForwardIosIcon from '@mui/icons-material/ArrowForwardIos'
import CircleIcon from '@mui/icons-material/Circle'
import BuildCircleIcon from '@mui/icons-material/BuildCircle'

import { CAPABILITY_TOOLS as tools, CAPABILITY_STATUS as STATUS } from '../constants/toolCapabilities'

// ============================================================
// 供应链安全增强工具链
//
// 本轮集成并部署的 5 项供应链安全能力：
//   1. DepReach            — 可达性分析（SCA 精度增强）
//   2. GuardDog v3         — 恶意包检测
//   3. OWASP Dependency-Track — SBOM 漏洞管理
//   4. Renovate Bot        — 依赖自动修复
//   5. SLSA 构建溯源       — 构建产物 provenance
// ============================================================

const flowSteps = ['源码/制品输入', '引擎扫描', '依赖图谱 + 可达性', 'SBOM 清单', '风险报告', '修复与溯源']

export default function SupplyChainTools() {
  const [toast, setToast] = useState('')

  const showToast = (msg) => {
    setToast(msg)
    setTimeout(() => setToast(''), 2500)
  }

  const handleAction = (tool, action) => {
    if (action.external) {
      window.open(action.href, '_blank', 'noopener')
      return
    }
    showToast(`${tool.name}：该入口为演示/文档占位（对应部署脚本见项目 scripts/ 目录）`)
  }

  return (
    <Box>
      {/* 页头 */}
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', mb: 3, flexWrap: 'wrap', gap: 1 }}>
        <Box>
          <Typography variant="h5" sx={{ fontWeight: 600 }}>
            供应链安全工具链
          </Typography>
          <Typography variant="body2" sx={{ color: 'text.secondary', mt: 0.5 }}>
            本轮增强集成的 5 项供应链安全能力：可达性分析 / 恶意包检测 / SBOM 管理 / 自动修复 / 构建溯源
          </Typography>
        </Box>
        <Box sx={{ display: 'flex', gap: 0.5, flexWrap: 'wrap' }}>
          {tools.map(t => (
            <Chip
              key={t.key}
              size="small"
              icon={t.icon}
              label={`${t.name.split(' ')[0]} ${STATUS[t.status].label}`}
              variant="outlined"
              sx={{
                color: STATUS[t.status].color === 'success' ? '#1677FF' : '#FA8C16',
                borderColor: STATUS[t.status].color === 'success' ? '#91caff' : '#ffd591',
                fontWeight: 500,
              }}
            />
          ))}
        </Box>
      </Box>

      {/* 概览横幅 */}
      <Card sx={{ borderRadius: 2, mb: 3, background: 'linear-gradient(90deg, #e6f7ff 0%, #f0f5ff 100%)' }}>
        <CardContent sx={{ display: 'flex', alignItems: 'center', gap: 2, flexWrap: 'wrap' }}>
          <BuildCircleIcon sx={{ color: '#1677FF', fontSize: 28 }} />
          <Typography variant="body2" sx={{ color: '#1f2937', flex: 1, minWidth: 240 }}>
            5 项能力已全部部署/配置完成，与现有引擎（Trivy / Semgrep / OSV-Scanner / Jelly / Zizmor）互补，
            形成「扫描 → 可达性 → SBOM → 修复 → 溯源」的完整供应链安全闭环。
          </Typography>
        </CardContent>
      </Card>

      {/* 能力卡片 */}
      <Grid container spacing={2.5}>
        {tools.map(tool => {
          const st = STATUS[tool.status]
          const StIcon = st.icon
          return (
            <Grid item xs={12} md={6} xl={4} key={tool.key}>
              <Card
                sx={{
                  borderRadius: 2,
                  height: '100%',
                  display: 'flex',
                  flexDirection: 'column',
                  border: '1px solid',
                  borderColor: `${tool.color}22`,
                  transition: 'all 0.2s',
                  '&:hover': { boxShadow: '0 4px 12px rgba(22,119,255,0.12)', transform: 'translateY(-2px)' },
                }}
              >
                <CardContent sx={{ display: 'flex', flexDirection: 'column', flexGrow: 1, p: 2.5 }}>
                  {/* 头部：图标 + 名称 + 状态 */}
                  <Box sx={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', mb: 1.5 }}>
                    <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5 }}>
                      <Box
                        sx={{
                          width: 40, height: 40, borderRadius: 2,
                          display: 'flex', alignItems: 'center', justifyContent: 'center',
                          bgcolor: `${tool.color}12`, color: tool.color,
                          '& .MuiSvgIcon-root': { fontSize: 22 },
                        }}
                      >
                        {tool.icon}
                      </Box>
                      <Box>
                        <Typography variant="subtitle1" sx={{ fontWeight: 600, lineHeight: 1.3 }}>
                          {tool.name}
                        </Typography>
                        <Typography variant="caption" sx={{ color: 'text.secondary' }}>
                          {tool.category}
                        </Typography>
                      </Box>
                    </Box>
                    <Chip
                      size="small"
                      icon={<StIcon fontSize="small" />}
                      label={st.label}
                      color={st.color}
                      variant="outlined"
                      sx={{ fontWeight: 600 }}
                    />
                  </Box>

                  {/* 描述 */}
                  <Typography variant="body2" sx={{ color: 'text.secondary', fontSize: 13, mb: 1.5 }}>
                    {tool.desc}
                  </Typography>

                  <Divider sx={{ mb: 1.5 }} />

                  {/* 技术要点 */}
                  <List dense disablePadding sx={{ flexGrow: 1, mb: 1.5 }}>
                    {tool.points.map((p, i) => (
                      <ListItem key={i} disableGutters sx={{ py: 0.4 }}>
                        <ListItemIcon sx={{ minWidth: 24 }}>
                          <CircleIcon sx={{ fontSize: 6, color: tool.color }} />
                        </ListItemIcon>
                        <ListItemText
                          primary={p}
                          primaryTypographyProps={{ fontSize: 12.5, color: 'text.primary', lineHeight: 1.5 }}
                        />
                      </ListItem>
                    ))}
                  </List>

                  {/* 操作按钮：待配置状态用描边弱化，区分于已就绪能力的实心按钮 */}
                  <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap' }}>
                    {tool.actions.map((a, i) => {
                      const solid = i === 0 && tool.status !== 'pending'
                      return (
                        <Button
                          key={i}
                          size="small"
                          variant={solid ? 'contained' : 'outlined'}
                          onClick={() => handleAction(tool, a)}
                          endIcon={a.external ? <ArrowForwardIosIcon sx={{ fontSize: 12 }} /> : undefined}
                          sx={{
                            textTransform: 'none',
                            fontSize: 12,
                            bgcolor: solid ? tool.color : 'transparent',
                            borderColor: tool.color,
                            color: tool.color,
                            '&:hover': { bgcolor: solid ? tool.color : `${tool.color}10`, borderColor: tool.color },
                          }}
                        >
                          {a.label}
                        </Button>
                      )
                    })}
                  </Box>
                </CardContent>
              </Card>
            </Grid>
          )
        })}

        {/* 闭环流程卡片 */}
        <Grid item xs={12}>
          <Card sx={{ borderRadius: 2 }}>
            <CardContent>
              <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 2 }}>
                供应链安全闭环
              </Typography>
              <Box
                sx={{
                  display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 1,
                  p: 2, bgcolor: '#f8fafc', borderRadius: 2,
                }}
              >
                {flowSteps.map((step, i) => (
                  <React.Fragment key={step}>
                    {i > 0 && <Chip label="→" sx={{ bgcolor: 'transparent', minWidth: 0, fontWeight: 700, color: '#94a3b8' }} />}
                    <Chip
                      label={step}
                      variant={i === 2 || i === 4 ? 'filled' : 'outlined'}
                      sx={{
                        bgcolor: i === 2 ? '#13C2C2' : i === 4 ? '#16a34a' : 'transparent',
                        color: i === 2 || i === 4 ? '#fff' : '#475569',
                        borderColor: i === 2 || i === 4 ? 'transparent' : '#cbd5e1',
                        fontWeight: i === 2 || i === 4 ? 600 : 400,
                      }}
                    />
                  </React.Fragment>
                ))}
                <Chip
                  label="SLSA 溯源留证"
                  variant="filled"
                  sx={{ bgcolor: '#1677FF', color: '#fff', fontWeight: 600 }}
                />
              </Box>
              <Alert severity="info" sx={{ mt: 2, fontSize: 12.5 }}>
                状态说明：DepReach / GuardDog 已接入扫描引擎并注册到引擎能力列表；Dependency-Track 独立容器已部署并验证 SBOM 对接；
                Renovate 配置就绪，补齐 GITHUB_TOKEN 后即可运行；SLSA workflow 与 Tejolote 脚本已交付，待 GitHub 联网执行。
              </Alert>
            </CardContent>
          </Card>
        </Grid>
      </Grid>

      {toast && (
        <Alert severity="info" sx={{ position: 'fixed', bottom: 24, right: 24, zIndex: 2000, fontSize: 13 }}>
          {toast}
        </Alert>
      )}
    </Box>
  )
}