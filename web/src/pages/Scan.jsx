import React, { useState } from 'react'
import Grid from '@mui/material/Grid'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import CardHeader from '@mui/material/CardHeader'
import Typography from '@mui/material/Typography'
import TextField from '@mui/material/TextField'
import Button from '@mui/material/Button'
import Box from '@mui/material/Box'
import Checkbox from '@mui/material/Checkbox'
import FormGroup from '@mui/material/FormGroup'
import FormControlLabel from '@mui/material/FormControlLabel'
import Switch from '@mui/material/Switch'
import Slider from '@mui/material/Slider'
import CloudUploadIcon from '@mui/icons-material/CloudUpload'

const reportFormats = ['HTML', 'JSON', 'PDF']

const ruleSwitches = [
  { label: '国内漏洞库匹配', key: 'cnVulnDb', default: true },
  { label: '恶意包检测', key: 'malwareCheck', default: true },
  { label: '来源风险检测', key: 'sourceRisk', default: false },
  { label: '版本策略检测', key: 'versionPolicy', default: true },
  { label: '许可证合规分析', key: 'licenseCheck', default: true },
  { label: 'AI 恶意包检测', key: 'aiMalwareCheck', default: false },
]

export default function Scan() {
  const [projectName, setProjectName] = useState('')
  const [projectPath, setProjectPath] = useState('')
  const [formats, setFormats] = useState({ HTML: true, JSON: true, PDF: false })
  const [outputDir, setOutputDir] = useState('./reports')
  const [demoPath, setDemoPath] = useState('')
  const [rules, setRules] = useState(
    Object.fromEntries(ruleSwitches.map(r => [r.key, r.default]))
  )
  const [customRulesDir, setCustomRulesDir] = useState('')
  const [aiModelPath, setAiModelPath] = useState('')
  const [aiThreshold, setAiThreshold] = useState(0.8)

  const handleFormatToggle = (fmt) => {
    setFormats(prev => ({ ...prev, [fmt]: !prev[fmt] }))
  }

  const handleRuleToggle = (key) => {
    setRules(prev => ({ ...prev, [key]: !prev[key] }))
  }

  const handleStartScan = () => {
    const config = {
      project_name: projectName,
      project_path: projectPath,
      formats: Object.keys(formats).filter(f => formats[f]).map(f => f.toLowerCase()),
      output_dir: outputDir,
      demo_path: demoPath,
      rules,
      custom_rules_dir: customRulesDir,
      ai_model_path: aiModelPath,
      ai_threshold: aiThreshold,
    }
    console.log('提交扫描配置:', config)
  }

  return (
    <Box>
      <Typography variant="h5" sx={{ fontWeight: 600, mb: 3 }}>
        新建扫描
      </Typography>

      <Grid container spacing={2}>
        {/* 左侧 */}
        <Grid item xs={12} md={6}>
          {/* 项目信息 */}
          <Card sx={{ borderRadius: 2, mb: 2 }}>
            <CardHeader title="项目信息" titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }} />
            <CardContent sx={{ pt: 0 }}>
              <TextField
                fullWidth
                label="项目名称"
                size="small"
                value={projectName}
                onChange={e => setProjectName(e.target.value)}
                sx={{ mb: 2 }}
              />
              <TextField
                fullWidth
                label="项目路径"
                size="small"
                value={projectPath}
                onChange={e => setProjectPath(e.target.value)}
                sx={{ mb: 2 }}
              />
              <Box
                sx={{
                  border: '2px dashed #ccc',
                  borderRadius: 2,
                  p: 3,
                  textAlign: 'center',
                  cursor: 'pointer',
                  '&:hover': { borderColor: '#2563eb', bgcolor: '#f0f7ff' },
                }}
              >
                <CloudUploadIcon sx={{ fontSize: 40, color: '#bbb', mb: 1 }} />
                <Typography variant="body2" sx={{ color: 'text.secondary' }}>
                  拖拽文件到此处上传，或点击选择文件
                </Typography>
              </Box>
            </CardContent>
          </Card>

          {/* 检测规则配置 */}
          <Card sx={{ borderRadius: 2, mb: 2 }}>
            <CardHeader title="检测规则配置" titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }} />
            <CardContent sx={{ pt: 0 }}>
              <Grid container spacing={1}>
                {ruleSwitches.map((rule) => (
                  <Grid item xs={12} sm={6} md={4} key={rule.key}>
                    <FormControlLabel
                      control={
                        <Switch
                          checked={rules[rule.key]}
                          onChange={() => handleRuleToggle(rule.key)}
                          size="small"
                        />
                      }
                      label={<Typography variant="body2">{rule.label}</Typography>}
                    />
                  </Grid>
                ))}
              </Grid>
            </CardContent>
          </Card>

          {/* 高级配置 */}
          <Card sx={{ borderRadius: 2 }}>
            <CardHeader title="高级配置" titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }} />
            <CardContent sx={{ pt: 0 }}>
              <TextField
                fullWidth
                label="自定义规则目录"
                size="small"
                value={customRulesDir}
                onChange={e => setCustomRulesDir(e.target.value)}
                sx={{ mb: 2 }}
              />
              <TextField
                fullWidth
                label="AI 模型路径"
                size="small"
                value={aiModelPath}
                onChange={e => setAiModelPath(e.target.value)}
                sx={{ mb: 2 }}
              />
              <Typography variant="body2" sx={{ mb: 1 }}>AI 检测阈值</Typography>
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
          {/* 输出配置 */}
          <Card sx={{ borderRadius: 2, mb: 2 }}>
            <CardHeader title="输出配置" titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }} />
            <CardContent sx={{ pt: 0 }}>
              <Typography variant="body2" sx={{ mb: 1, fontWeight: 500 }}>
                报告格式
              </Typography>
              <FormGroup row sx={{ mb: 2 }}>
                {reportFormats.map(fmt => (
                  <FormControlLabel
                    key={fmt}
                    control={
                      <Checkbox
                        checked={formats[fmt]}
                        onChange={() => handleFormatToggle(fmt)}
                        size="small"
                      />
                    }
                    label={<Typography variant="body2">{fmt}</Typography>}
                  />
                ))}
              </FormGroup>
              <TextField
                fullWidth
                label="输出目录"
                size="small"
                value={outputDir}
                onChange={e => setOutputDir(e.target.value)}
                sx={{ mb: 2 }}
              />
              <TextField
                fullWidth
                label="Demo 路径"
                size="small"
                value={demoPath}
                onChange={e => setDemoPath(e.target.value)}
              />
            </CardContent>
          </Card>
        </Grid>
      </Grid>

      {/* 操作按钮 */}
      <Box sx={{ display: 'flex', justifyContent: 'flex-end', gap: 2, mt: 2 }}>
        <Button variant="outlined" sx={{ textTransform: 'none' }}>
          取消
        </Button>
        <Button
          variant="contained"
          sx={{ textTransform: 'none', bgcolor: '#2563eb' }}
          onClick={handleStartScan}
        >
          开始扫描
        </Button>
      </Box>
    </Box>
  )
}
