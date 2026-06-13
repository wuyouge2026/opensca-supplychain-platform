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

export default function Settings() {
  const [cliPath, setCliPath] = useState('/usr/local/bin/opensca-cli')
  const [configPath, setConfigPath] = useState('/etc/opensca/config.yaml')
  const [timeout, setTimeout_] = useState(300)
  const [weights, setWeights] = useState(defaultWeights)
  const [aiModelPath, setAiModelPath] = useState('')
  const [aiThreshold, setAiThreshold] = useState(0.8)
  const [aiEnabled, setAiEnabled] = useState(false)
  const [vulnDbPath, setVulnDbPath] = useState('/data/opensca/vulndb.json')
  const [malwareListPath, setMalwareListPath] = useState('/data/opensca/malware.json')
  const [licenseDbPath, setLicenseDbPath] = useState('/data/opensca/licenses.json')

  const handleWeightChange = (key, value) => {
    setWeights(prev => ({ ...prev, [key]: value }))
  }

  const totalWeight = Object.values(weights).reduce((a, b) => a + b, 0)

  const handleSave = () => {
    const settings = {
      cli_path: cliPath,
      config_path: configPath,
      timeout,
      weights,
      ai: { enabled: aiEnabled, model_path: aiModelPath, threshold: aiThreshold },
      data_paths: { vuln_db: vulnDbPath, malware_list: malwareListPath, license_db: licenseDbPath },
    }
    console.log('保存设置:', settings)
  }

  return (
    <Box>
      <Typography variant="h5" sx={{ fontWeight: 600, mb: 3 }}>
        系统设置
      </Typography>

      <Grid container spacing={2}>
        {/* 左侧 */}
        <Grid item xs={12} md={6}>
          {/* 扫描引擎配置 */}
          <Card sx={{ borderRadius: 2, mb: 2 }}>
            <CardHeader title="扫描引擎配置" titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }} />
            <CardContent sx={{ pt: 0 }}>
              <TextField
                fullWidth
                label="CLI 路径"
                size="small"
                value={cliPath}
                onChange={e => setCliPath(e.target.value)}
                sx={{ mb: 2 }}
              />
              <TextField
                fullWidth
                label="配置文件路径"
                size="small"
                value={configPath}
                onChange={e => setConfigPath(e.target.value)}
                sx={{ mb: 2 }}
              />
              <TextField
                fullWidth
                label="超时时间（秒）"
                size="small"
                type="number"
                value={timeout}
                onChange={e => setTimeout_(Number(e.target.value))}
              />
            </CardContent>
          </Card>

          {/* AI 分析配置 */}
          <Card sx={{ borderRadius: 2, mb: 2 }}>
            <CardHeader
              title="AI 分析配置"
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
                label="模型路径"
                size="small"
                value={aiModelPath}
                onChange={e => setAiModelPath(e.target.value)}
                sx={{ mb: 2 }}
              />
              <Typography variant="body2" sx={{ mb: 1 }}>检测阈值</Typography>
              <Slider
                value={aiThreshold}
                onChange={(_, v) => setAiThreshold(v)}
                min={0.5}
                max={1.0}
                step={0.05}
                valueLabelDisplay="auto"
                sx={{ color: '#2563eb' }}
              />
              <Box sx={{ display: 'flex', justifyContent: 'space-between' }}>
                <Typography variant="caption" sx={{ color: 'text.secondary' }}>0.5</Typography>
                <Typography variant="caption" sx={{ color: 'text.secondary' }}>1.0</Typography>
              </Box>
            </CardContent>
          </Card>
        </Grid>

        {/* 右侧 */}
        <Grid item xs={12} md={6}>
          {/* 评分权重 */}
          <Card sx={{ borderRadius: 2, mb: 2 }}>
            <CardHeader title="评分权重" titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }} />
            <CardContent sx={{ pt: 0 }}>
              {Object.entries(weightLabels).map(([key, label]) => (
                <Box key={key} sx={{ mb: 1.5 }}>
                  <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 0.5 }}>
                    <Typography variant="body2">{label}</Typography>
                    <Typography variant="body2" sx={{ fontWeight: 500, color: '#2563eb' }}>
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
                    color: totalWeight === 100 ? '#22c55e' : '#dc2626',
                  }}
                >
                  总和: {totalWeight}%
                </Typography>
              </Box>
            </CardContent>
          </Card>

          {/* 规则数据文件路径 */}
          <Card sx={{ borderRadius: 2 }}>
            <CardHeader title="规则数据文件路径" titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }} />
            <CardContent sx={{ pt: 0 }}>
              <TextField
                fullWidth
                label="漏洞库路径"
                size="small"
                value={vulnDbPath}
                onChange={e => setVulnDbPath(e.target.value)}
                sx={{ mb: 2 }}
              />
              <TextField
                fullWidth
                label="恶意包名单路径"
                size="small"
                value={malwareListPath}
                onChange={e => setMalwareListPath(e.target.value)}
                sx={{ mb: 2 }}
              />
              <TextField
                fullWidth
                label="许可证库路径"
                size="small"
                value={licenseDbPath}
                onChange={e => setLicenseDbPath(e.target.value)}
              />
            </CardContent>
          </Card>
        </Grid>
      </Grid>

      {/* 保存按钮 */}
      <Box sx={{ display: 'flex', justifyContent: 'flex-end', mt: 2 }}>
        <Button
          variant="contained"
          sx={{ textTransform: 'none', bgcolor: '#2563eb' }}
          onClick={handleSave}
        >
          保存设置
        </Button>
      </Box>
    </Box>
  )
}
