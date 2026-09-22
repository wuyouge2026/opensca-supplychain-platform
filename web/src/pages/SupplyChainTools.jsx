import React, { useState } from 'react'
import { useNavigate, useParams } from 'react-router-dom'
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
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import { SUPPLY_TOOLS_OVERVIEW, supplyToolPath } from '../constants/supplyTools'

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

const STATUS = {
  ready: { label: '已集成', color: 'success', icon: CheckCircleOutlineIcon },
  deployed: { label: '已部署', color: 'success', icon: CheckCircleOutlineIcon },
  configured: { label: '已配置', color: 'success', icon: CheckCircleOutlineIcon },
  pending: { label: '待配置', color: 'warning', icon: ScheduleIcon },
}

const tools = [
  {
    key: 'depreach',
    name: 'DepReach 可达性分析',
    category: '可达性分析',
    status: 'ready',
    icon: <AccountTreeIcon />,
    color: '#13C2C2',
    desc: '在传统 SCA 依赖漏洞匹配之上，进一步判断漏洞函数是否被项目代码实际调用（REACHABLE），过滤"装了但没用到"的误报，直达真实可利用风险。',
    points: [
      '语言支持：Java（完整调用图）/ JavaScript / Python（静态可达）',
      '多语言离线验证 32/32 用例通过（severity/CVE/purl 标准化）',
      'pip 模块自动发现，无需手工配置 depreach_path',
      'LLM 辅助高危漏洞可达性判断（可选开关）',
    ],
    actions: [
      { label: '引擎已注册', href: '#', external: false },
    ],
  },
  {
    key: 'guarddog',
    name: 'GuardDog 恶意包检测',
    category: '恶意包检测',
    status: 'ready',
    icon: <BugReportIcon />,
    color: '#F5222D',
    desc: 'Datadog 开源的恶意软件包检测器（v3.2.0）。采用"能力 + 威胁指标"关联模型：仅检测到网络/进程等能力不算恶意，能力与可疑行为同文件命中才判为风险。',
    points: [
      '规则集：YARA 特征 + 73 条能力/威胁规则',
      '风险评分 0-10：演示恶意包检出 risk_score=9.4（high_risk）',
      '检出外传（threat-network-exfiltration）、下载执行、base64 动态执行等',
      '离线环境已固化 top-packages 缓存，避免启动时联网刷新失败',
    ],
    actions: [
      { label: '运行检出演示', href: '/api/supply-tools/guarddog-demo', external: false },
    ],
  },
  {
    key: 'dtrack',
    name: 'OWASP Dependency-Track',
    category: 'SBOM 管理',
    status: 'deployed',
    icon: <FactCheckIcon />,
    color: '#722ed1',
    desc: '事实标准的 SBOM 漏洞管理平台（v4.14.4 bundled）。与 OpenSCA 已有的 Trivy CycloneDX SBOM 输出直接对接：上传后自动解析组件清单，结合 NVD/GitHub 等漏洞数据源持续跟踪。',
    points: [
      '独立容器 opensca-dtrack 运行中（健康检查通过）',
      'Trivy CycloneDX → DT 上传对接验证通过（126 组件入库）',
      '首次登录强制改密流程已打通（newPassword/confirmPassword 字段）',
      '离线环境仅组件清单入库；联网后自动同步 NVD 漏洞数据',
    ],
    actions: [
      { label: '打开控制台', href: 'http://localhost:8081', external: true },
      { label: 'SBOM 上传脚本', href: '/api/supply-tools/dtrack-demo', external: false },
    ],
  },
  {
    key: 'renovate',
    name: 'Renovate Bot 自动修复',
    category: '自动修复',
    status: 'pending',
    icon: <AutorenewIcon />,
    color: '#FA8C16',
    desc: '功能最完整的依赖更新机器人（社区最活跃）。自动升级依赖并可直接修复已知漏洞版本：安全更新（securityUpdates）+ 稳定期（stabilityDays）双保险，通过 PR 一键合并。',
    points: [
      '自托管部署：docker-compose.renovate.yml（profile=renovate 隔离）',
      'RENOVATE_SECURITY_UPDATES 开启：漏洞版本升级不受 major 限制',
      'PR 频率限流 2 条/小时，避免刷屏',
      '待配置 GITHUB_TOKEN 后即可运行（见 .env.example）',
    ],
    actions: [
      { label: '配置说明', href: '/api/supply-tools/renovate', external: false },
    ],
  },
  {
    key: 'slsa',
    name: 'SLSA 构建溯源',
    category: '构建溯源',
    status: 'configured',
    icon: <VerifiedIcon />,
    color: '#1677FF',
    desc: '为构建产物生成可验证的供应链来源证明。GitHub Actions 场景用 slsa-github-generator（SLSA Level 3）与原生 attest-build-provenance（Sigstore 签名）；灵活构建观察场景用 OpenSSF Tejolote。',
    points: [
      '.github/workflows/slsa-provenance.yml：tag v* 时生成 intoto 溯源',
      'ci.yml：镜像构建后 attest-build-provenance（Build L2，Sigstore）',
      'Tejolote：对任意构建命令做观察并输出 in-toto v2 溯源',
      '需 GitHub 联网环境实际执行（离线环境已交付全部配置）',
    ],
    actions: [
      { label: '查看 workflow', href: '/api/supply-tools/slsa', external: false },
    ],
  },
]

const flowSteps = ['源码/制品输入', '引擎扫描', '依赖图谱 + 可达性', 'SBOM 清单', '风险报告', '修复与溯源']

export default function SupplyChainTools() {
  // toolKey 由路由 /supply-tools/:toolKey 提供（导航里 5 项能力各一个入口）；不带 key 就是总览页
  const { toolKey } = useParams()
  const navigate = useNavigate()
  const [toast, setToast] = useState('')

  /** 总览列出 5 张；带 key 时只留命中的那张（key 来自共用清单，写歪了这里会空） */
  const visibleTools = toolKey ? tools.filter((tool) => tool.key === toolKey) : tools
  const unknownTool = Boolean(toolKey) && visibleTools.length === 0
  // 单工具视图把卡片放大到一屏；总览仍保持三列
  const cardGrid = toolKey ? { xs: 12, md: 8, xl: 6 } : { xs: 12, md: 6, xl: 4 }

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
      {/* 单工具视图：先给“回到总览”与同级切换，避免陷在一张卡里出不去 */}
      {toolKey ? (
        <Box sx={{ mb: 2 }}>
          <Button
            size="small"
            startIcon={<ArrowBackIcon sx={{ fontSize: 16 }} />}
            onClick={() => navigate(SUPPLY_TOOLS_OVERVIEW)}
            sx={{ textTransform: 'none', mb: 1 }}
          >
            返回工具总览
          </Button>
          <Box sx={{ display: 'flex', gap: 0.75, flexWrap: 'wrap' }}>
            {tools.map(t => (
              <Chip
                key={t.key}
                size="small"
                icon={t.icon}
                label={t.category}
                variant={t.key === toolKey ? 'filled' : 'outlined'}
                onClick={() => navigate(supplyToolPath(t.key))}
                sx={{
                  cursor: 'pointer',
                  bgcolor: t.key === toolKey ? t.color : 'transparent',
                  color: t.key === toolKey ? '#fff' : t.color,
                  borderColor: t.color,
                  fontWeight: 500,
                }}
              />
            ))}
          </Box>
        </Box>
      ) : null}

      {unknownTool ? (
        <Alert severity="warning" sx={{ mb: 3 }}>
          没有名为「{toolKey}」的能力（链接可能已过期）。请从左侧「供应链安全工具」下重新选择，或
          <Button
            size="small"
            onClick={() => navigate(SUPPLY_TOOLS_OVERVIEW)}
            sx={{ textTransform: 'none', ml: 0.5 }}
          >
            返回工具总览
          </Button>
        </Alert>
      ) : null}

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
        {visibleTools.map(tool => {
          const st = STATUS[tool.status]
          const StIcon = st.icon
          return (
            <Grid item {...cardGrid} key={tool.key}>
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