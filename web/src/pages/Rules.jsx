import React, { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import Grid from '@mui/material/Grid'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import CardHeader from '@mui/material/CardHeader'
import Typography from '@mui/material/Typography'
import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableContainer from '@mui/material/TableContainer'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import Chip from '@mui/material/Chip'
import Tabs from '@mui/material/Tabs'
import Tab from '@mui/material/Tab'
import IconButton from '@mui/material/IconButton'
import Tooltip from '@mui/material/Tooltip'
import Divider from '@mui/material/Divider'
import OpenInNewIcon from '@mui/icons-material/OpenInNew'
import CodeIcon from '@mui/icons-material/Code'
import DescriptionIcon from '@mui/icons-material/Description'
import CheckCircleIcon from '@mui/icons-material/CheckCircle'
import WarningIcon from '@mui/icons-material/Warning'
import ErrorIcon from '@mui/icons-material/Error'
import BugReportIcon from '@mui/icons-material/BugReport'
import GavelIcon from '@mui/icons-material/Gavel'
import VerifiedIcon from '@mui/icons-material/Verified'
import AddIcon from '@mui/icons-material/Add'
import EditIcon from '@mui/icons-material/Edit'
import DeleteIcon from '@mui/icons-material/Delete'
import {
  severityLabel, severityColor, severityBg, formatScore,
  ruleCategoryLabel, ruleCategoryColor
} from '../utils'

// Built-in rules data from the user manual
const builtInRules = [
  {
    priority: 10, rule_id: 'CNVulnRule', rule_name: '国内漏洞库匹配',
    category: 'vulnerability', severity: 'critical',
    description: '从国内漏洞数据库（CNNVD/CNVD）加载漏洞数据，按厂商名+组件名匹配，使用 VersionRange 解析器检查版本范围',
    enabled: true,
  },
  {
    priority: 20, rule_id: 'MaliciousRule', rule_name: '恶意包检测',
    category: 'malicious', severity: 'high',
    description: '从黑名单加载数据，支持精确匹配 + Levenshtein 模糊匹配（防拼写混淆攻击）',
    enabled: true,
  },
  {
    priority: 25, rule_id: 'AIMaliciousRule', rule_name: 'AI 恶意包检测',
    category: 'malicious', severity: 'high',
    description: '基于 Chinese RoBERTa 预训练模型的恶意包智能检测系统，可发现新型恶意包',
    enabled: false,
  },
  {
    priority: 30, rule_id: 'SourceRiskRule', rule_name: '来源风险检测',
    category: 'source_risk', severity: 'medium',
    description: '从高风险来源列表加载数据，检查组件来源 URL / 仓库域名',
    enabled: true,
  },
  {
    priority: 40, rule_id: 'VersionPolicyRule', rule_name: '版本策略检测',
    category: 'version_policy', severity: 'low',
    description: '检测未固定版本（如 ^1.0.0、~1.0）和预发布版本（如 1.0.0-beta、1.0.0-rc1）',
    enabled: true,
  },
  {
    priority: 50, rule_id: 'LicenseCheckRule', rule_name: '许可证合规分析',
    category: 'license', severity: 'low',
    description: '从 SPDX 许可证数据库加载数据，分类为允许、限制、禁止三级评估',
    enabled: true,
  },
]

const sampleCustomRules = [
  {
    rule_id: 'CUSTOM-001', rule_name: '禁止使用 lodash',
    severity: 'medium', match_type: 'component_name', match_mode: 'exact',
    pattern: 'lodash', description: '检测到组件 {{name}} (v{{version}})',
    recommendation: '建议替换为原生 Array/Object 方法',
  },
  {
    rule_id: 'CUSTOM-002', rule_name: '禁止 GPL 许可证组件',
    severity: 'high', match_type: 'license', match_mode: 'contains',
    pattern: 'GPL', description: '检测到 GPL 许可证组件 {{name}}',
    recommendation: '替换为兼容许可证替代组件',
  },
]

export default function Rules() {
  const navigate = useNavigate()
  const [tabValue, setTabValue] = useState(0)
  const [customRules, setCustomRules] = useState(sampleCustomRules)

  const handleDeleteRule = (ruleId) => {
    setCustomRules(prev => prev.filter(r => r.rule_id !== ruleId))
  }

  return (
    <Box>
      <Typography variant="h5" sx={{ fontWeight: 600, mb: 3 }}>
        检测规则
      </Typography>

      <Tabs
        value={tabValue}
        onChange={(_, v) => setTabValue(v)}
        sx={{ mb: 3, borderBottom: 1, borderColor: 'divider' }}
      >
        <Tab label="内置规则" />
        <Tab label={`自定义规则 (${customRules.length})`} />
        <Tab label="规则参考" />
      </Tabs>

      {/* Tab 0: Built-in Rules */}
      {tabValue === 0 && (
        <Grid container spacing={2}>
          {builtInRules.map((rule) => (
            <Grid item xs={12} md={6} key={rule.rule_id}>
              <Card
                sx={{
                  borderRadius: 2,
                  borderLeft: `4px solid ${ruleCategoryColor[rule.category]}`,
                  opacity: rule.enabled ? 1 : 0.6,
                }}
              >
                <CardContent>
                  <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', mb: 1 }}>
                    <Box>
                      <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                        {rule.rule_name}
                      </Typography>
                      <Typography variant="caption" sx={{ color: 'text.secondary' }}>
                        {rule.rule_id}
                      </Typography>
                    </Box>
                    <Box sx={{ display: 'flex', gap: 0.5 }}>
                      <Chip
                        label={`P${rule.priority}`}
                        size="small"
                        sx={{ fontSize: 11, fontWeight: 600, bgcolor: 'rgba(45, 107, 230, 0.12)', color: '#285FCC' }}
                      />
                      <Chip
                        label={ruleCategoryLabel[rule.category]}
                        size="small"
                        sx={{
                          fontSize: 11,
                          fontWeight: 500,
                          bgcolor: `${ruleCategoryColor[rule.category]}15`,
                          color: ruleCategoryColor[rule.category],
                        }}
                      />
                      <Chip
                        label={severityLabel[rule.severity]}
                        size="small"
                        sx={{
                          fontSize: 11,
                          fontWeight: 500,
                          bgcolor: severityBg[rule.severity],
                          color: severityColor[rule.severity],
                        }}
                      />
                    </Box>
                  </Box>
                  <Typography variant="body2" sx={{ color: 'text.secondary', mb: 1.5, fontSize: 13 }}>
                    {rule.description}
                  </Typography>
                  <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <Box sx={{ display: 'flex', gap: 0.5 }}>
                      {rule.enabled ? (
                        <Chip icon={<CheckCircleIcon />} label="已启用" size="small" color="success" variant="outlined" sx={{ fontSize: 11 }} />
                      ) : (
                        <Chip icon={<WarningIcon />} label="未启用（需 AI 模型）" size="small" color="warning" variant="outlined" sx={{ fontSize: 11 }} />
                      )}
                    </Box>
                    <Typography variant="caption" sx={{ color: '#999999' }}>
                      优先级: {rule.priority}
                    </Typography>
                  </Box>
                </CardContent>
              </Card>
            </Grid>
          ))}
        </Grid>
      )}

      {/* Tab 1: Custom Rules */}
      {tabValue === 1 && (
        <Box>
          <Box sx={{ display: 'flex', justifyContent: 'flex-end', mb: 2 }}>
            <Button
              variant="contained"
              startIcon={<AddIcon />}
              onClick={() => navigate('/rules/custom/new')}
              sx={{ bgcolor: '#2D6BE6' }}
            >
              新建规则
            </Button>
          </Box>

          {customRules.length === 0 ? (
            <Card sx={{ borderRadius: 2 }}>
              <CardContent sx={{ textAlign: 'center', py: 6 }}>
                <CodeIcon sx={{ fontSize: 48, color: '#CCCCCC', mb: 2 }} />
                <Typography variant="body1" sx={{ color: 'text.secondary', mb: 1 }}>
                  暂无自定义规则
                </Typography>
                <Typography variant="body2" sx={{ color: '#999999', mb: 2 }}>
                  点击「新建规则」创建您的第一条自定义规则
                </Typography>
              </CardContent>
            </Card>
          ) : (
            <Grid container spacing={2}>
              {customRules.map((rule) => (
                <Grid item xs={12} md={6} key={rule.rule_id}>
                  <Card sx={{ borderRadius: 2, border: '1px solid #E6E6E6' }}>
                    <CardContent>
                      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', mb: 1 }}>
                        <Box>
                          <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                            {rule.rule_name}
                          </Typography>
                          <Typography variant="caption" sx={{ color: 'text.secondary' }}>
                            {rule.rule_id}
                          </Typography>
                        </Box>
                        <Box sx={{ display: 'flex', gap: 0.5 }}>
                          <Chip
                            label={rule.match_type}
                            size="small"
                            sx={{ fontSize: 11, bgcolor: 'rgba(51, 153, 0, 0.10)', color: '#339900' }}
                          />
                          <Chip
                            label={rule.match_mode}
                            size="small"
                            sx={{ fontSize: 11, bgcolor: 'rgba(45, 107, 230, 0.08)', color: '#2D6BE6' }}
                          />
                          <Chip
                            label={severityLabel[rule.severity]}
                            size="small"
                            sx={{
                              fontSize: 11,
                              fontWeight: 500,
                              bgcolor: severityBg[rule.severity],
                              color: severityColor[rule.severity],
                            }}
                          />
                        </Box>
                      </Box>
                      <Typography variant="body2" sx={{ color: 'text.secondary', fontSize: 13, mb: 1 }}>
                        {rule.description}
                      </Typography>
                      <Typography variant="body2" sx={{ fontSize: 12, color: '#999999', mb: 1.5 }}>
                        建议: {rule.recommendation}
                      </Typography>
                      <Box sx={{ display: 'flex', gap: 0.5 }}>
                        <Chip
                          icon={<CodeIcon />}
                          label={`匹配: ${rule.pattern}`}
                          size="small"
                          variant="outlined"
                          sx={{ fontSize: 11 }}
                        />
                      </Box>
                      <Box sx={{ display: 'flex', justifyContent: 'flex-end', mt: 1, gap: 0.5 }}>
                        <Tooltip title="编辑">
                          <IconButton size="small" onClick={() => navigate(`/rules/custom/${rule.rule_id}`)}>
                            <EditIcon fontSize="small" />
                          </IconButton>
                        </Tooltip>
                        <Tooltip title="删除">
                          <IconButton size="small" onClick={() => handleDeleteRule(rule.rule_id)}>
                            <DeleteIcon fontSize="small" />
                          </IconButton>
                        </Tooltip>
                      </Box>
                    </CardContent>
                  </Card>
                </Grid>
              ))}
            </Grid>
          )}
        </Box>
      )}

      {/* Tab 2: Reference */}
      {tabValue === 2 && (
        <Grid container spacing={2}>
          {/* Match Types */}
          <Grid item xs={12} md={6}>
            <Card sx={{ borderRadius: 2, mb: 2 }}>
              <CardHeader title="匹配类型" titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }} />
              <CardContent sx={{ pt: 0 }}>
                <Table size="small">
                  <TableHead>
                    <TableRow>
                      <TableCell sx={{ fontWeight: 600 }}>类型</TableCell>
                      <TableCell sx={{ fontWeight: 600 }}>匹配字段</TableCell>
                      <TableCell sx={{ fontWeight: 600 }}>示例</TableCell>
                    </TableRow>
                  </TableHead>
                  <TableBody>
                    <TableRow><TableCell>component_name</TableCell><TableCell>组件名</TableCell><TableCell>lodash, express</TableCell></TableRow>
                    <TableRow><TableCell>vendor</TableCell><TableCell>厂商名</TableCell><TableCell>org.apache.logging</TableCell></TableRow>
                    <TableRow><TableCell>language</TableCell><TableCell>编程语言</TableCell><TableCell>java, python</TableCell></TableRow>
                    <TableRow><TableCell>license</TableCell><TableCell>许可证</TableCell><TableCell>GPL-3.0, MIT</TableCell></TableRow>
                  </TableBody>
                </Table>
              </CardContent>
            </Card>
            <Card sx={{ borderRadius: 2 }}>
              <CardHeader title="严重级别" titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }} />
              <CardContent sx={{ pt: 0 }}>
                {['critical', 'high', 'medium', 'low', 'info'].map((sev) => (
                  <Box key={sev} sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 1 }}>
                    <Chip
                      label={severityLabel[sev] || sev}
                      size="small"
                      sx={{
                        bgcolor: severityBg[sev],
                        color: severityColor[sev],
                        fontWeight: 600,
                        minWidth: 48,
                      }}
                    />
                    <Typography variant="body2" sx={{ color: 'text.secondary' }}>
                      {sev === 'critical' ? '严重' : sev === 'high' ? '高危' : sev === 'medium' ? '中危' : sev === 'low' ? '低危' : '信息'}
                    </Typography>
                  </Box>
                ))}
              </CardContent>
            </Card>
          </Grid>

          {/* Match Modes & Template Variables */}
          <Grid item xs={12} md={6}>
            <Card sx={{ borderRadius: 2, mb: 2 }}>
              <CardHeader title="匹配模式" titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }} />
              <CardContent sx={{ pt: 0 }}>
                <Table size="small">
                  <TableHead>
                    <TableRow>
                      <TableCell sx={{ fontWeight: 600 }}>模式</TableCell>
                      <TableCell sx={{ fontWeight: 600 }}>说明</TableCell>
                      <TableCell sx={{ fontWeight: 600 }}>示例</TableCell>
                    </TableRow>
                  </TableHead>
                  <TableBody>
                    <TableRow><TableCell>exact</TableCell><TableCell>精确匹配</TableCell><TableCell>lodash 仅匹配 lodash</TableCell></TableRow>
                    <TableRow><TableCell>contains</TableCell><TableCell>包含匹配</TableCell><TableCell>log 匹配 log4j</TableCell></TableRow>
                    <TableRow><TableCell>prefix</TableCell><TableCell>前缀匹配</TableCell><TableCell>apache 匹配 apache-log4j</TableCell></TableRow>
                    <TableRow><TableCell>suffix</TableCell><TableCell>后缀匹配</TableCell><TableCell>-core 匹配 log4j-core</TableCell></TableRow>
                    <TableRow><TableCell>regex</TableCell><TableCell>正则匹配</TableCell><TableCell>unknown\..*corp</TableCell></TableRow>
                  </TableBody>
                </Table>
              </CardContent>
            </Card>
            <Card sx={{ borderRadius: 2 }}>
              <CardHeader title="模板变量" titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }} />
              <CardContent sx={{ pt: 0 }}>
                <Table size="small">
                  <TableHead>
                    <TableRow>
                      <TableCell sx={{ fontWeight: 600 }}>变量</TableCell>
                      <TableCell sx={{ fontWeight: 600 }}>替换为</TableCell>
                    </TableRow>
                  </TableHead>
                  <TableBody>
                    <TableRow><TableCell><code>{'{{name}}'}</code></TableCell><TableCell>组件名</TableCell></TableRow>
                    <TableRow><TableCell><code>{'{{version}}'}</code></TableCell><TableCell>组件版本</TableCell></TableRow>
                    <TableRow><TableCell><code>{'{{vendor}}'}</code></TableCell><TableCell>厂商名</TableCell></TableRow>
                    <TableRow><TableCell><code>{'{{language}}'}</code></TableCell><TableCell>编程语言</TableCell></TableRow>
                  </TableBody>
                </Table>
              </CardContent>
            </Card>
          </Grid>
        </Grid>
      )}
    </Box>
  )
}
