import React, { useState } from 'react'
import Grid from '@mui/material/Grid'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import CardHeader from '@mui/material/CardHeader'
import Typography from '@mui/material/Typography'
import TextField from '@mui/material/TextField'
import Button from '@mui/material/Button'
import Box from '@mui/material/Box'
import Slider from '@mui/material/Slider'
import Switch from '@mui/material/Switch'
import FormControlLabel from '@mui/material/FormControlLabel'
import Divider from '@mui/material/Divider'
import Chip from '@mui/material/Chip'
import Alert from '@mui/material/Alert'
import Tabs from '@mui/material/Tabs'
import Tab from '@mui/material/Tab'
import MenuItem from '@mui/material/MenuItem'
import SaveIcon from '@mui/icons-material/Save'
import RestartAltIcon from '@mui/icons-material/RestartAlt'

const defaultWeights = {
  vulnDensity: 25,
  exploitDifficulty: 20,
  malwareRisk: 20,
  licenseRisk: 15,
  sourceRisk: 10,
  versionPolicy: 10,
}

const weightLabels = {
  vulnDensity: '漏洞密度',
  exploitDifficulty: '利用难度',
  malwareRisk: '恶意风险',
  licenseRisk: '许可证风险',
  sourceRisk: '来源风险',
  versionPolicy: '版本策略',
}

const weightDescriptions = {
  vulnDensity: '存在漏洞的组件比例',
  exploitDifficulty: '漏洞利用的难易程度',
  malwareRisk: '恶意包/可疑包检测结果',
  licenseRisk: '许可证合规性',
  sourceRisk: '组件来源可信度',
  versionPolicy: '版本固定性与稳定性',
}

export default function Settings() {
  const [tabValue, setTabValue] = useState(0)
  const [saved, setSaved] = useState(false)

  // Engine Config
  const [cliPath, setCliPath] = useState('../opensca-cli')
  const [configPath, setConfigPath] = useState('../config.json')
  const [timeout, setTimeout_] = useState(300)
  const [dbDemoPath, setDbDemoPath] = useState('../db-demo.json')

  // Scoring Weights
  const [weights, setWeights] = useState(defaultWeights)

  // AI Config
  const [aiEnabled, setAiEnabled] = useState(false)
  const [aiModelPath, setAiModelPath] = useState('')
  const [aiThreshold, setAiThreshold] = useState(0.8)

  // Data Paths
  const [vulnDbPath, setVulnDbPath] = useState('rules/cn_vuln_db.json')
  const [malwareListPath, setMalwareListPath] = useState('rules/malicious_packages.json')
  const [licenseDbPath, setLicenseDbPath] = useState('rules/license_db.json')
  const [sourceRiskPath, setSourceRiskPath] = useState('rules/source_risk_domains.json')

  // API Service
  const [apiHost, setApiHost] = useState('127.0.0.1')
  const [apiPort, setApiPort] = useState('8000')
  const [apiReload, setApiReload] = useState(false)
  const [apiRunning, setApiRunning] = useState(false)

  const handleWeightChange = (key, value) => {
    setWeights(prev => ({ ...prev, [key]: value }))
  }

  const totalWeight = Object.values(weights).reduce((a, b) => a + b, 0)

  const handleSave = () => {
    setSaved(true)
    setTimeout(() => setSaved(false), 2000)
    const settings = {
      cli: { path: cliPath, config_path: configPath, timeout, db_demo_path: dbDemoPath },
      scoring: { weights },
      ai: { enabled: aiEnabled, model_path: aiModelPath, threshold: aiThreshold },
      rules: {
        malicious_packages: malwareListPath,
        source_risk_domains: sourceRiskPath,
        license_db: licenseDbPath,
        cn_vuln_db: vulnDbPath,
      },
      api: { host: apiHost, port: parseInt(apiPort), reload: apiReload },
    }
    console.log('保存设置:', settings)
  }

  const handleResetWeights = () => {
    setWeights(defaultWeights)
  }

  const handleToggleApi = () => {
    setApiRunning(!apiRunning)
  }

  return (
    <Box>
      <Typography variant="h5" sx={{ fontWeight: 600, mb: 3 }}>
        系统设置
      </Typography>

      <Tabs
        value={tabValue}
        onChange={(_, v) => setTabValue(v)}
        sx={{ mb: 3, borderBottom: 1, borderColor: 'divider' }}
        variant="scrollable"
        scrollButtons="auto"
      >
        <Tab label="扫描引擎" />
        <Tab label="评分权重" />
        <Tab label="AI 配置" />
        <Tab label="规则数据" />
        <Tab label="API 服务" />
      </Tabs>

      {/* Tab 0: 扫描引擎 */}
      {tabValue === 0 && (
        <Grid container spacing={2}>
          <Grid item xs={12} md={6}>
            <Card sx={{ borderRadius: 2 }}>
              <CardHeader title="OpenSCA CLI 配置" titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }} />
              <CardContent sx={{ pt: 0 }}>
                <TextField
                  fullWidth
                  label="CLI 路径"
                  size="small"
                  value={cliPath}
                  onChange={e => setCliPath(e.target.value)}
                  sx={{ mb: 2 }}
                  placeholder="../opensca-cli"
                />
                <TextField
                  fullWidth
                  label="原生配置文件路径"
                  size="small"
                  value={configPath}
                  onChange={e => setConfigPath(e.target.value)}
                  sx={{ mb: 2 }}
                  placeholder="../config.json"
                />
                <TextField
                  fullWidth
                  label="CLI 调用超时（秒）"
                  size="small"
                  type="number"
                  value={timeout}
                  onChange={e => setTimeout_(Number(e.target.value))}
                  sx={{ mb: 2 }}
                />
                <TextField
                  fullWidth
                  label="Demo 数据路径"
                  size="small"
                  value={dbDemoPath}
                  onChange={e => setDbDemoPath(e.target.value)}
                  placeholder="../db-demo.json"
                  helperText="Mock 模式使用的漏洞库示例数据"
                />
              </CardContent>
            </Card>
          </Grid>
          <Grid item xs={12} md={6}>
            <Card sx={{ borderRadius: 2 }}>
              <CardHeader title="输出配置" titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }} />
              <CardContent sx={{ pt: 0 }}>
                <Typography variant="body2" sx={{ color: 'text.secondary', mb: 2, fontSize: 13 }}>
                  输出目录和格式的默认配置，可在扫描时覆盖。
                </Typography>
                <TextField
                  fullWidth
                  label="默认输出目录"
                  size="small"
                  defaultValue="./output"
                  sx={{ mb: 2 }}
                  helperText="可在扫描时修改"
                />
                <TextField
                  fullWidth
                  select
                  size="small"
                  label="默认报告格式"
                  defaultValue="html,json"
                  sx={{ mb: 2 }}
                >
                  <MenuItem value="html,json">HTML + JSON</MenuItem>
                  <MenuItem value="json">仅 JSON</MenuItem>
                  <MenuItem value="html,json,pdf">HTML + JSON + PDF</MenuItem>
                </TextField>
              </CardContent>
            </Card>
          </Grid>
        </Grid>
      )}

      {/* Tab 1: 评分权重 */}
      {tabValue === 1 && (
        <Grid container spacing={2}>
          <Grid item xs={12} md={6}>
            <Card sx={{ borderRadius: 2 }}>
              <CardHeader
                title="六维评分权重"
                titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }}
                action={
                  <Button size="small" startIcon={<RestartAltIcon />} onClick={handleResetWeights} sx={{ textTransform: 'none' }}>
                    恢复默认
                  </Button>
                }
              />
              <CardContent sx={{ pt: 0 }}>
                {Object.entries(weightLabels).map(([key, label]) => (
                  <Box key={key} sx={{ mb: 2 }}>
                    <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 0.5 }}>
                      <Box>
                        <Typography variant="body2" sx={{ fontWeight: 500 }}>{label}</Typography>
                        <Typography variant="caption" sx={{ color: 'text.secondary', fontSize: 11 }}>
                          {weightDescriptions[key]}
                        </Typography>
                      </Box>
                      <Typography variant="body2" sx={{ fontWeight: 600, color: '#2563eb' }}>
                        {weights[key]}%
                      </Typography>
                    </Box>
                    <Slider
                      value={weights[key]}
                      onChange={(_, v) => handleWeightChange(key, v)}
                      min={0}
                      max={100}
                      valueLabelDisplay="auto"
                      valueLabelFormat={v => `${v}%`}
                      sx={{ color: '#2563eb' }}
                    />
                  </Box>
                ))}
                <Box sx={{ display: 'flex', justifyContent: 'flex-end', mt: 1 }}>
                  <Typography
                    variant="body2"
                    sx={{
                      fontWeight: 600,
                      color: totalWeight === 100 ? '#16a34a' : '#dc2626',
                    }}
                  >
                    总和: {totalWeight}% {totalWeight !== 100 && '(应为 100%)'}
                  </Typography>
                </Box>
              </CardContent>
            </Card>
          </Grid>
          <Grid item xs={12} md={6}>
            <Card sx={{ borderRadius: 2 }}>
              <CardHeader title="风险等级说明" titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }} />
              <CardContent sx={{ pt: 0 }}>
                {[
                  { label: '安全', range: '90-100', color: '#16a34a', desc: '安全，风险可控' },
                  { label: '低危', range: '75-89', color: '#22c55e', desc: '存在较低风险，关注即可' },
                  { label: '中危', range: '60-74', color: '#eab308', desc: '存在中等风险，安排处理' },
                  { label: '高危', range: '40-59', color: '#f97316', desc: '存在较高风险，尽快处理' },
                  { label: '极危', range: '0-39', color: '#dc2626', desc: '存在严重风险，需立即处理' },
                ].map((level) => (
                  <Box key={level.range} sx={{ display: 'flex', alignItems: 'center', gap: 2, mb: 1.5, p: 1.5, bgcolor: '#f8fafc', borderRadius: 1 }}>
                    <Chip label={level.label} size="small" sx={{ bgcolor: level.color, color: '#fff', fontWeight: 600, minWidth: 52 }} />
                    <Typography variant="body2" sx={{ fontWeight: 500, color: level.color }}>{level.range}</Typography>
                    <Typography variant="body2" sx={{ color: 'text.secondary', fontSize: 13 }}>{level.desc}</Typography>
                  </Box>
                ))}
              </CardContent>
            </Card>
          </Grid>
        </Grid>
      )}

      {/* Tab 2: AI 配置 */}
      {tabValue === 2 && (
        <Grid container spacing={2}>
          <Grid item xs={12} md={6}>
            <Card sx={{ borderRadius: 2, mb: 2 }}>
              <CardHeader
                title="AI 恶意包检测"
                titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }}
                action={
                  <FormControlLabel
                    control={<Switch checked={aiEnabled} onChange={() => setAiEnabled(!aiEnabled)} />}
                    label=""
                  />
                }
              />
              <CardContent sx={{ pt: 0 }}>
                <TextField
                  fullWidth
                  size="small"
                  label="模型路径"
                  value={aiModelPath}
                  onChange={e => setAiModelPath(e.target.value)}
                  sx={{ mb: 2 }}
                  disabled={!aiEnabled}
                  placeholder="./models/chinese-roberta-wwm-ext"
                />
                <Typography variant="body2" sx={{ mb: 1 }}>检测阈值</Typography>
                <Slider
                  value={aiThreshold}
                  onChange={(_, v) => setAiThreshold(v)}
                  min={0.5}
                  max={1.0}
                  step={0.05}
                  valueLabelDisplay="auto"
                  disabled={!aiEnabled}
                  sx={{ color: '#2563eb' }}
                />
                <Box sx={{ display: 'flex', justifyContent: 'space-between' }}>
                  <Typography variant="caption" sx={{ color: 'text.secondary' }}>0.5</Typography>
                  <Typography variant="caption" sx={{ color: 'text.secondary' }}>1.0</Typography>
                </Box>
              </CardContent>
            </Card>
          </Grid>
          <Grid item xs={12} md={6}>
            <Card sx={{ borderRadius: 2 }}>
              <CardHeader title="LLM 辅助配置" titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }} />
              <CardContent sx={{ pt: 0 }}>
                <Typography variant="body2" sx={{ color: 'text.secondary', mb: 2, fontSize: 13 }}>
                  LLM 辅助版本范围抽取，支持 DeepSeek / OpenAI 兼容 API。
                </Typography>
                <TextField
                  fullWidth
                  size="small"
                  label="LLM API Key"
                  type="password"
                  sx={{ mb: 2 }}
                  placeholder="sk-..."
                />
                <TextField
                  fullWidth
                  size="small"
                  label="API 端点"
                  defaultValue="https://api.deepseek.com/v1/chat/completions"
                  sx={{ mb: 2 }}
                />
                <Alert severity="info" sx={{ fontSize: 12 }}>
                  支持 DeepSeek / OpenAI 兼容 API，用于漏洞版本范围提取和执行摘要生成。
                </Alert>
              </CardContent>
            </Card>
          </Grid>
        </Grid>
      )}

      {/* Tab 3: 规则数据 */}
      {tabValue === 3 && (
        <Card sx={{ borderRadius: 2 }}>
          <CardHeader title="规则数据文件路径" titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }} />
          <CardContent sx={{ pt: 0 }}>
            <Grid container spacing={2}>
              <Grid item xs={12} md={6}>
                <TextField
                  fullWidth
                  label="国内漏洞库路径"
                  size="small"
                  value={vulnDbPath}
                  onChange={e => setVulnDbPath(e.target.value)}
                  sx={{ mb: 2 }}
                  helperText="CNNVD/CNVD 漏洞数据"
                />
                <TextField
                  fullWidth
                  label="恶意包黑名单路径"
                  size="small"
                  value={malwareListPath}
                  onChange={e => setMalwareListPath(e.target.value)}
                  sx={{ mb: 2 }}
                  helperText="恶意包精确匹配 + 模糊匹配"
                />
              </Grid>
              <Grid item xs={12} md={6}>
                <TextField
                  fullWidth
                  label="许可证数据库路径"
                  size="small"
                  value={licenseDbPath}
                  onChange={e => setLicenseDbPath(e.target.value)}
                  sx={{ mb: 2 }}
                  helperText="SPDX 许可证分类"
                />
                <TextField
                  fullWidth
                  label="来源风险域名路径"
                  size="small"
                  value={sourceRiskPath}
                  onChange={e => setSourceRiskPath(e.target.value)}
                  sx={{ mb: 2 }}
                  helperText="高风险来源 URL / 域名模式"
                />
              </Grid>
            </Grid>
          </CardContent>
        </Card>
      )}

      {/* Tab 4: API 服务 */}
      {tabValue === 4 && (
        <Grid container spacing={2}>
          <Grid item xs={12} md={6}>
            <Card sx={{ borderRadius: 2, mb: 2 }}>
              <CardHeader
                title="服务状态"
                titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }}
                action={
                  <Chip
                    icon={apiRunning ? <Box sx={{ width: 8, height: 8, borderRadius: '50%', bgcolor: '#22c55e' }} /> : <Box sx={{ width: 8, height: 8, borderRadius: '50%', bgcolor: '#9e9e9e' }} />}
                    label={apiRunning ? '运行中' : '已停止'}
                    size="small"
                    sx={{ bgcolor: apiRunning ? '#f0fdf4' : '#f5f5f5', color: apiRunning ? '#16a34a' : '#9e9e9e' }}
                  />
                }
              />
              <CardContent sx={{ pt: 0 }}>
                <Grid container spacing={2}>
                  <Grid item xs={6}>
                    <TextField
                      fullWidth
                      size="small"
                      label="监听地址"
                      value={apiHost}
                      onChange={e => setApiHost(e.target.value)}
                    />
                  </Grid>
                  <Grid item xs={6}>
                    <TextField
                      fullWidth
                      size="small"
                      label="监听端口"
                      value={apiPort}
                      onChange={e => setApiPort(e.target.value)}
                    />
                  </Grid>
                </Grid>
                <FormControlLabel
                  control={<Switch checked={apiReload} onChange={() => setApiReload(!apiReload)} />}
                  label={<Typography variant="body2">开发模式（热重载）</Typography>}
                  sx={{ mt: 1 }}
                />
                <Box sx={{ display: 'flex', gap: 1, mt: 2 }}>
                  <Button
                    variant={apiRunning ? 'outlined' : 'contained'}
                    onClick={handleToggleApi}
                    sx={{ textTransform: 'none' }}
                  >
                    {apiRunning ? '停止服务' : '启动服务'}
                  </Button>
                  <Button variant="text" href={`http://${apiHost}:${apiPort}/docs`} target="_blank" sx={{ textTransform: 'none' }}>
                    API 文档
                  </Button>
                  <Button variant="text" href={`http://${apiHost}:${apiPort}/health`} target="_blank" sx={{ textTransform: 'none' }}>
                    健康检查
                  </Button>
                </Box>
              </CardContent>
            </Card>
          </Grid>
          <Grid item xs={12} md={6}>
            <Card sx={{ borderRadius: 2 }}>
              <CardHeader title="API 端点" titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }} />
              <CardContent sx={{ pt: 0 }}>
                {[
                  { method: 'GET', path: '/health', desc: '健康检查' },
                  { method: 'POST', path: '/scan', desc: '提交扫描任务（异步执行）' },
                  { method: 'GET', path: '/scan/{scan_id}', desc: '查询扫描结果' },
                  { method: 'GET', path: '/scan', desc: '列出所有扫描任务' },
                ].map((ep, i) => (
                  <Box key={i} sx={{ display: 'flex', alignItems: 'center', gap: 1.5, mb: 1.5, p: 1.5, bgcolor: '#f8fafc', borderRadius: 1 }}>
                    <Chip
                      label={ep.method}
                      size="small"
                      sx={{
                        bgcolor: ep.method === 'GET' ? '#eff6ff' : '#f0fdf4',
                        color: ep.method === 'GET' ? '#2563eb' : '#16a34a',
                        fontWeight: 600,
                        fontSize: 11,
                        minWidth: 52,
                      }}
                    />
                    <Typography variant="body2" sx={{ fontFamily: 'monospace', fontSize: 12, flexGrow: 1 }}>
                      {ep.path}
                    </Typography>
                    <Typography variant="caption" sx={{ color: 'text.secondary' }}>{ep.desc}</Typography>
                  </Box>
                ))}
              </CardContent>
            </Card>
          </Grid>
        </Grid>
      )}

      {/* Save Button */}
      <Box sx={{ display: 'flex', justifyContent: 'flex-end', mt: 3 }}>
        <Button
          variant="contained"
          startIcon={<SaveIcon />}
          onClick={handleSave}
          sx={{ bgcolor: '#2563eb', px: 4 }}
        >
          {saved ? '✓ 已保存' : '保存设置'}
        </Button>
      </Box>
    </Box>
  )
}
