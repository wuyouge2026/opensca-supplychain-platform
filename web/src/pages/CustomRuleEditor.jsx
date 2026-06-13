import React, { useState } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import Grid from '@mui/material/Grid'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import CardHeader from '@mui/material/CardHeader'
import Typography from '@mui/material/Typography'
import TextField from '@mui/material/TextField'
import Button from '@mui/material/Button'
import Box from '@mui/material/Box'
import MenuItem from '@mui/material/MenuItem'
import Chip from '@mui/material/Chip'
import Divider from '@mui/material/Divider'
import IconButton from '@mui/material/IconButton'
import Alert from '@mui/material/Alert'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import SaveIcon from '@mui/icons-material/Save'
import PreviewIcon from '@mui/icons-material/Preview'
import ContentCopyIcon from '@mui/icons-material/ContentCopy'
import { severityLabel, severityColor, matchTypeLabel, matchModeLabel } from '../utils'

const severityOptions = ['critical', 'high', 'medium', 'low', 'info']
const matchTypeOptions = ['component_name', 'vendor', 'language', 'license']
const matchModeOptions = ['exact', 'contains', 'prefix', 'suffix', 'regex']

const yamlTemplate = `# rules/custom/my-rule.yaml
rules:
  - rule_id: "CUSTOM-001"
    rule_name: "禁止使用 lodash"
    severity: "medium"
    priority: 35
    description: "检测到组件 {{name}} (v{{version}})"
    recommendation: "建议替换为原生 Array/Object 方法"
    match:
      type: "component_name"
      pattern: "lodash"
      mode: "exact"`

export default function CustomRuleEditor() {
  const { ruleId } = useParams()
  const navigate = useNavigate()
  const isNew = !ruleId || ruleId === 'new'

  const [formData, setFormData] = useState({
    rule_id: ruleId && ruleId !== 'new' ? ruleId : '',
    rule_name: '',
    severity: 'medium',
    priority: 35,
    description: '',
    recommendation: '',
    match_type: 'component_name',
    match_pattern: '',
    match_mode: 'exact',
  })
  const [showPreview, setShowPreview] = useState(false)
  const [saved, setSaved] = useState(false)

  const handleChange = (field) => (e) => {
    setFormData(prev => ({ ...prev, [field]: e.target.value }))
  }

  const handleGenerateYaml = () => {
    const yaml = `rules:
  - rule_id: "${formData.rule_id}"
    rule_name: "${formData.rule_name}"
    severity: "${formData.severity}"
    priority: ${formData.priority}
    description: "${formData.description}"
    recommendation: "${formData.recommendation}"
    match:
      type: "${formData.match_type}"
      pattern: "${formData.match_pattern}"
      mode: "${formData.match_mode}"`
    return yaml
  }

  const handleSave = () => {
    setSaved(true)
    setTimeout(() => setSaved(false), 2000)
    console.log('保存规则:', formData)
    setTimeout(() => navigate('/rules'), 1500)
  }

  const handleCopyYaml = () => {
    navigator.clipboard?.writeText(handleGenerateYaml())
  }

  const yamlPreview = handleGenerateYaml()

  return (
    <Box>
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 3 }}>
        <IconButton onClick={() => navigate('/rules')} size="small">
          <ArrowBackIcon />
        </IconButton>
        <Typography variant="h5" sx={{ fontWeight: 600, flexGrow: 1 }}>
          {isNew ? '新建自定义规则' : `编辑规则: ${ruleId}`}
        </Typography>
      </Box>

      <Grid container spacing={2}>
        {/* Editor Form */}
        <Grid item xs={12} md={7}>
          <Card sx={{ borderRadius: 2, mb: 2 }}>
            <CardHeader title="规则配置" titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }} />
            <CardContent sx={{ pt: 0 }}>
              <Grid container spacing={2}>
                <Grid item xs={6}>
                  <TextField
                    fullWidth
                    size="small"
                    label="规则 ID"
                    value={formData.rule_id}
                    onChange={handleChange('rule_id')}
                    placeholder="CUSTOM-001"
                    sx={{ mb: 2 }}
                  />
                </Grid>
                <Grid item xs={6}>
                  <TextField
                    fullWidth
                    size="small"
                    label="优先级"
                    type="number"
                    value={formData.priority}
                    onChange={handleChange('priority')}
                    sx={{ mb: 2 }}
                  />
                </Grid>
              </Grid>
              <TextField
                fullWidth
                size="small"
                label="规则名称"
                value={formData.rule_name}
                onChange={handleChange('rule_name')}
                placeholder="禁止使用 lodash"
                sx={{ mb: 2 }}
              />
              <Grid container spacing={2}>
                <Grid item xs={6}>
                  <TextField
                    fullWidth
                    select
                    size="small"
                    label="严重级别"
                    value={formData.severity}
                    onChange={handleChange('severity')}
                    sx={{ mb: 2 }}
                  >
                    {severityOptions.map(sev => (
                      <MenuItem key={sev} value={sev}>
                        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                          <Chip label={severityLabel[sev]} size="small" sx={{ bgcolor: severityColor[sev], color: '#fff', fontSize: 11 }} />
                          {severityLabel[sev]}
                        </Box>
                      </MenuItem>
                    ))}
                  </TextField>
                </Grid>
                <Grid item xs={6}>
                  <TextField
                    fullWidth
                    size="small"
                    label="匹配类型"
                    select
                    value={formData.match_type}
                    onChange={handleChange('match_type')}
                    sx={{ mb: 2 }}
                  >
                    {matchTypeOptions.map(type => (
                      <MenuItem key={type} value={type}>{matchTypeLabel[type]} ({type})</MenuItem>
                    ))}
                  </TextField>
                </Grid>
              </Grid>
              <Grid container spacing={2}>
                <Grid item xs={6}>
                  <TextField
                    fullWidth
                    size="small"
                    label="匹配模式"
                    select
                    value={formData.match_mode}
                    onChange={handleChange('match_mode')}
                    sx={{ mb: 2 }}
                  >
                    {matchModeOptions.map(mode => (
                      <MenuItem key={mode} value={mode}>{matchModeLabel[mode]} ({mode})</MenuItem>
                    ))}
                  </TextField>
                </Grid>
                <Grid item xs={6}>
                  <TextField
                    fullWidth
                    size="small"
                    label="匹配模式值"
                    value={formData.match_pattern}
                    onChange={handleChange('match_pattern')}
                    placeholder="lodash"
                    sx={{ mb: 2 }}
                  />
                </Grid>
              </Grid>
              <TextField
                fullWidth
                size="small"
                label="描述（支持模板变量）"
                value={formData.description}
                onChange={handleChange('description')}
                placeholder="检测到组件 {{name}} (v{{version}})"
                multiline
                rows={2}
                sx={{ mb: 2 }}
              />
              <TextField
                fullWidth
                size="small"
                label="修复建议"
                value={formData.recommendation}
                onChange={handleChange('recommendation')}
                placeholder="建议替换为..."
                multiline
                rows={2}
              />
            </CardContent>
          </Card>

          {/* Template Variables Reference */}
          <Card sx={{ borderRadius: 2 }}>
            <CardHeader title="模板变量参考" titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }} />
            <CardContent sx={{ pt: 0 }}>
              <Grid container spacing={1}>
                {[
                  { var: '{{name}}', desc: '组件名' },
                  { var: '{{version}}', desc: '组件版本' },
                  { var: '{{vendor}}', desc: '厂商名' },
                  { var: '{{language}}', desc: '编程语言' },
                ].map(tpl => (
                  <Grid item xs={6} key={tpl.var}>
                    <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, p: 1, bgcolor: '#f8fafc', borderRadius: 1 }}>
                      <code style={{ fontSize: 13, color: '#2563eb', fontWeight: 600 }}>{tpl.var}</code>
                      <Typography variant="caption" sx={{ color: 'text.secondary' }}>{tpl.desc}</Typography>
                    </Box>
                  </Grid>
                ))}
              </Grid>
            </CardContent>
          </Card>
        </Grid>

        {/* Preview Panel */}
        <Grid item xs={12} md={5}>
          <Card sx={{ borderRadius: 2, mb: 2 }}>
            <CardHeader
              title="YAML 预览"
              titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }}
              action={
                <IconButton size="small" onClick={handleCopyYaml} title="复制 YAML">
                  <ContentCopyIcon fontSize="small" />
                </IconButton>
              }
            />
            <CardContent sx={{ pt: 0 }}>
              <Box
                sx={{
                  p: 2,
                  bgcolor: '#1e293b',
                  color: '#e2e8f0',
                  borderRadius: 1,
                  fontFamily: 'monospace',
                  fontSize: 12,
                  lineHeight: 1.8,
                  minHeight: 300,
                  overflow: 'auto',
                  whiteSpace: 'pre',
                }}
              >
                {yamlPreview}
              </Box>
            </CardContent>
          </Card>

          {/* Tips */}
          <Card sx={{ borderRadius: 2 }}>
            <CardContent>
              <Alert severity="info" sx={{ fontSize: 12, mb: 1 }}>
                规则文件可保存为 <strong>.yaml</strong>、<strong>.yml</strong> 或 <strong>.json</strong> 格式
              </Alert>
              <Alert severity="info" sx={{ fontSize: 12 }}>
                将规则文件放在自定义规则目录中，扫描时使用 <code style={{ fontSize: 11 }}>--custom-rules ./my-rules/</code> 参数加载
              </Alert>
            </CardContent>
          </Card>

          {/* Action Buttons */}
          <Box sx={{ display: 'flex', gap: 1, mt: 2 }}>
            <Button
              fullWidth
              variant="outlined"
              onClick={() => navigate('/rules')}
            >
              取消
            </Button>
            <Button
              fullWidth
              variant="contained"
              startIcon={<SaveIcon />}
              onClick={handleSave}
              sx={{ bgcolor: '#2563eb' }}
            >
              {saved ? '✓ 已保存' : '保存规则'}
            </Button>
          </Box>
        </Grid>
      </Grid>
    </Box>
  )
}
