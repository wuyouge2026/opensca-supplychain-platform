import React, { useState } from 'react'
import Grid from '@mui/material/Grid'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import CardHeader from '@mui/material/CardHeader'
import Typography from '@mui/material/Typography'
import TextField from '@mui/material/TextField'
import Button from '@mui/material/Button'
import Box from '@mui/material/Box'
import Chip from '@mui/material/Chip'
import Switch from '@mui/material/Switch'
import FormControlLabel from '@mui/material/FormControlLabel'
import Divider from '@mui/material/Divider'
import Tooltip from '@mui/material/Tooltip'
import Alert from '@mui/material/Alert'
import AlertTitle from '@mui/material/AlertTitle'
import CheckCircleOutlineIcon from '@mui/icons-material/CheckCircleOutline'
import CancelOutlinedIcon from '@mui/icons-material/CancelOutlined'
import HelpOutlineIcon from '@mui/icons-material/HelpOutline'
import AccountTreeIcon from '@mui/icons-material/AccountTree'
import SecurityIcon from '@mui/icons-material/Security'
import CodeIcon from '@mui/icons-material/Code'
import SearchIcon from '@mui/icons-material/Search'
import InsightsIcon from '@mui/icons-material/Insights'
import JavascriptIcon from '@mui/icons-material/Javascript'
import { engineInfo } from '../utils'

const engines = [
  { key: 'trivy', ...engineInfo.trivy, enabled: false, path: '/usr/bin/trivy', extraConfig: { scanType: 'fs' } },
  { key: 'semgrep', ...engineInfo.semgrep, enabled: false, path: '/usr/bin/semgrep', extraConfig: { config: 'auto' } },
  { key: 'depreach', ...engineInfo.depreach, enabled: false, path: '/path/to/DepReach/DepReach', extraConfig: {} },
  { key: 'osvscanner', ...engineInfo.osvscanner, enabled: false, path: '/usr/bin/osv-scanner', extraConfig: {} },
  { key: 'jelly', ...engineInfo.jelly, enabled: false, path: '/usr/bin/jelly', extraConfig: { vulnsPath: './vulnerability-patterns.json' } },
]

const engineIcons = {
  trivy: <SecurityIcon />,
  semgrep: <CodeIcon />,
  depreach: <AccountTreeIcon />,
  osvscanner: <SearchIcon />,
  jelly: <JavascriptIcon />,
}

const engineDocLinks = {
  trivy: 'https://github.com/aquasecurity/trivy',
  semgrep: 'https://semgrep.dev/',
  depreach: '#',
  osvscanner: 'https://github.com/google/osv-scanner',
  jelly: '#',
}

export default function Engines() {
  const [engineStates, setEngineStates] = useState(engines)
  const [saved, setSaved] = useState(false)

  const handleToggle = (key) => {
    setEngineStates(prev => prev.map(e => e.key === key ? { ...e, enabled: !e.enabled } : e))
  }

  const handlePathChange = (key, path) => {
    setEngineStates(prev => prev.map(e => e.key === key ? { ...e, path } : e))
  }

  const handleExtraChange = (key, field, value) => {
    setEngineStates(prev => prev.map(e =>
      e.key === key ? { ...e, extraConfig: { ...e.extraConfig, [field]: value } } : e
    ))
  }

  const handleSave = () => {
    setSaved(true)
    setTimeout(() => setSaved(false), 2000)
    console.log('保存引擎配置:', engineStates)
  }

  const handleTestConnection = (key) => {
    const engine = engineStates.find(e => e.key === key)
    if (!engine) return
    console.log(`测试 ${engine.name} 连接:`, engine.path)
  }

  return (
    <Box>
      <Typography variant="h5" sx={{ fontWeight: 600, mb: 3 }}>
        外部引擎管理
      </Typography>

      {/* Pipeline Flow Diagram */}
      <Card sx={{ borderRadius: 2, mb: 3 }}>
        <CardContent>
          <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 2 }}>
            引擎扫描顺序
          </Typography>
          <Box
            sx={{
              display: 'flex',
              alignItems: 'center',
              flexWrap: 'wrap',
              gap: 1,
              p: 2,
              bgcolor: '#f8fafc',
              borderRadius: 2,
            }}
          >
            <Chip label="输入" sx={{ bgcolor: '#2563eb', color: '#fff', fontWeight: 600 }} />
            <Chip label="→" sx={{ bgcolor: 'transparent', fontWeight: 700, minWidth: 0 }} />
            <Chip label="OpenSCA Wrapper" variant="outlined" />
            <Chip label="→" sx={{ bgcolor: 'transparent', fontWeight: 700, minWidth: 0 }} />
            <Chip label="Pipeline" variant="outlined" />
            <Chip label="→" sx={{ bgcolor: 'transparent', fontWeight: 700, minWidth: 0 }} />
            <Chip label="版本范围提取" variant="outlined" />
            <Chip label="→" sx={{ bgcolor: 'transparent', fontWeight: 700, minWidth: 0 }} />
            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.5, my: 1, width: '100%', pl: 4 }}>
              {engineStates.map((eng, i) => (
                <Box key={eng.key} sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                  <Chip label="└─" sx={{ bgcolor: 'transparent', minWidth: 0, fontSize: 12 }} />
                  <Chip
                    icon={engineIcons[eng.key]}
                    label={`${eng.name} (${eng.type})`}
                    size="small"
                    variant={eng.enabled ? 'filled' : 'outlined'}
                    sx={{
                      bgcolor: eng.enabled ? `${eng.color}15` : 'transparent',
                      color: eng.enabled ? eng.color : '#94a3b8',
                      borderColor: eng.enabled ? eng.color : '#e2e8f0',
                      fontWeight: eng.enabled ? 600 : 400,
                    }}
                  />
                  {i < engineStates.length - 1 && (
                    <Chip label="→" sx={{ bgcolor: 'transparent', minWidth: 0, fontSize: 11, color: '#94a3b8' }} />
                  )}
                </Box>
              ))}
            </Box>
            <Chip label="评分计算 → 报告生成" sx={{ bgcolor: '#16a34a', color: '#fff', fontWeight: 600 }} />
          </Box>
        </CardContent>
      </Card>

      {/* Engine Cards */}
      <Grid container spacing={2}>
        {engineStates.map((engine) => (
          <Grid item xs={12} key={engine.key}>
            <Card
              sx={{
                borderRadius: 2,
                border: `1px solid ${engine.enabled ? engine.color : '#e0e0e0'}`,
                opacity: engine.enabled ? 1 : 0.7,
                transition: 'all 0.2s',
              }}
            >
              <CardContent>
                <Grid container spacing={2} alignItems="flex-start">
                  {/* Engine Info */}
                  <Grid item xs={12} md={3}>
                    <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5, mb: 1 }}>
                      <Box sx={{ color: engine.color, '& .MuiSvgIcon-root': { fontSize: 32 } }}>
                        {engineIcons[engine.key]}
                      </Box>
                      <Box>
                        <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                          {engine.name}
                        </Typography>
                        <Typography variant="caption" sx={{ color: 'text.secondary' }}>
                          {engine.type}
                        </Typography>
                      </Box>
                    </Box>
                    <Typography variant="body2" sx={{ color: 'text.secondary', fontSize: 13, mb: 1 }}>
                      {engine.desc}
                    </Typography>
                    <Box sx={{ display: 'flex', gap: 0.5 }}>
                      <FormControlLabel
                        control={
                          <Switch
                            checked={engine.enabled}
                            onChange={() => handleToggle(engine.key)}
                            size="small"
                            sx={{ '& .MuiSwitch-thumb': { bgcolor: engine.enabled ? engine.color : undefined } }}
                          />
                        }
                        label={<Typography variant="body2" sx={{ fontSize: 13 }}>{engine.enabled ? '已启用' : '已禁用'}</Typography>}
                      />
                    </Box>
                  </Grid>

                  {/* Config Fields */}
                  <Grid item xs={12} md={6}>
                    <Typography variant="body2" sx={{ fontWeight: 500, mb: 1, color: 'text.secondary' }}>
                      配置参数
                    </Typography>
                    <TextField
                      fullWidth
                      size="small"
                      label={`${engine.name} CLI 路径`}
                      value={engine.path}
                      onChange={e => handlePathChange(engine.key, e.target.value)}
                      disabled={!engine.enabled}
                      sx={{ mb: 1.5 }}
                      placeholder={`--${engine.key}-path`}
                    />
                    {engine.key === 'trivy' && (
                      <TextField
                        fullWidth
                        size="small"
                        label="扫描模式"
                        value={engine.extraConfig.scanType}
                        onChange={e => handleExtraChange(engine.key, 'scanType', e.target.value)}
                        disabled={!engine.enabled}
                        helperText="fs=文件系统扫描, image=Docker 镜像扫描"
                      />
                    )}
                    {engine.key === 'semgrep' && (
                      <TextField
                        fullWidth
                        size="small"
                        label="规则配置"
                        value={engine.extraConfig.config}
                        onChange={e => handleExtraChange(engine.key, 'config', e.target.value)}
                        disabled={!engine.enabled}
                        helperText="auto=内置规则，或规则目录路径"
                      />
                    )}
                    {engine.key === 'jelly' && (
                      <TextField
                        fullWidth
                        size="small"
                        label="漏洞模式文件路径"
                        value={engine.extraConfig.vulnsPath}
                        onChange={e => handleExtraChange(engine.key, 'vulnsPath', e.target.value)}
                        disabled={!engine.enabled}
                        helperText="需与 --jelly-path 同时设置"
                      />
                    )}
                  </Grid>

                  {/* Status & Actions */}
                  <Grid item xs={12} md={3}>
                    <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1, alignItems: 'flex-end' }}>
                      {engine.enabled ? (
                        <Chip icon={<CheckCircleOutlineIcon />} label="就绪" color="success" size="small" variant="outlined" />
                      ) : (
                        <Chip icon={<CancelOutlinedIcon />} label="未启用" size="small" variant="outlined" sx={{ color: '#94a3b8' }} />
                      )}
                      <Box sx={{ display: 'flex', gap: 0.5 }}>
                        <Button
                          size="small"
                          variant="outlined"
                          onClick={() => handleTestConnection(engine.key)}
                          disabled={!engine.enabled}
                          sx={{ textTransform: 'none', fontSize: 12 }}
                        >
                          测试连接
                        </Button>
                        <Tooltip title="查看文档">
                          <Button
                            size="small"
                            variant="text"
                            href={engineDocLinks[engine.key]}
                            target="_blank"
                            sx={{ textTransform: 'none', fontSize: 12, minWidth: 0 }}
                          >
                            文档
                          </Button>
                        </Tooltip>
                      </Box>
                      {engine.key === 'depreach' && (
                        <Alert severity="info" sx={{ fontSize: 11, py: 0, width: '100%' }}>
                          通过 importlib 动态导入
                        </Alert>
                      )}
                      {engine.key === 'osvscanner' && (
                        <Alert severity="info" sx={{ fontSize: 11, py: 0, width: '100%' }}>
                          返回码 1 为正常行为
                        </Alert>
                      )}
                    </Box>
                  </Grid>
                </Grid>
              </CardContent>
            </Card>
          </Grid>
        ))}
      </Grid>

      {/* Save Button */}
      <Box sx={{ display: 'flex', justifyContent: 'flex-end', mt: 3 }}>
        <Button
          variant="contained"
          onClick={handleSave}
          sx={{ bgcolor: '#2563eb' }}
        >
          {saved ? '✓ 已保存' : '保存引擎配置'}
        </Button>
      </Box>
    </Box>
  )
}
