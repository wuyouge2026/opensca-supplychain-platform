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
import Chip from '@mui/material/Chip'
import Alert from '@mui/material/Alert'
import AlertTitle from '@mui/material/AlertTitle'
import Divider from '@mui/material/Divider'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableContainer from '@mui/material/TableContainer'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import SmartToyIcon from '@mui/icons-material/SmartToy'
import PsychologyIcon from '@mui/icons-material/Psychology'
import ScienceIcon from '@mui/icons-material/Science'
import TuneIcon from '@mui/icons-material/Tune'

export default function AiDetection() {
  const [aiEnabled, setAiEnabled] = useState(false)
  const [modelPath, setModelPath] = useState('./models/chinese-roberta-wwm-ext')
  const [threshold, setThreshold] = useState(0.8)
  const [llmEnabled, setLlmEnabled] = useState(false)
  const [llmApiKey, setLlmApiKey] = useState('')
  const [llmEndpoint, setLlmEndpoint] = useState('https://api.deepseek.com/v1/chat/completions')
  const [anonymizePaths, setAnonymizePaths] = useState(false)
  const [auditLogPath, setAuditLogPath] = useState('')
  const [saved, setSaved] = useState(false)

  const handleSave = () => {
    setSaved(true)
    setTimeout(() => setSaved(false), 2000)
    console.log('保存 AI 配置:', { aiEnabled, modelPath, threshold, llmEnabled, llmApiKey, llmEndpoint, anonymizePaths, auditLogPath })
  }

  return (
    <Box>
      <Typography variant="h5" sx={{ fontWeight: 600, mb: 3 }}>
        AI 检测管理
      </Typography>

      <Grid container spacing={2}>
        {/* Left Column */}
        <Grid item xs={12} md={6}>
          {/* AI Model Config */}
          <Card sx={{ borderRadius: 2, mb: 2 }}>
            <CardHeader
              title="AI 恶意包检测"
              titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }}
              avatar={<PsychologyIcon sx={{ color: '#7c3aed' }} />}
              action={
                <FormControlLabel
                  control={<Switch checked={aiEnabled} onChange={() => setAiEnabled(!aiEnabled)} />}
                  label=""
                />
              }
            />
            <CardContent sx={{ pt: 0 }}>
              <Typography variant="body2" sx={{ color: 'text.secondary', mb: 2, fontSize: 13 }}>
                基于 Chinese RoBERTa 预训练模型的恶意包智能检测系统，作为黑名单匹配的补充，可以发现尚未收录黑名单的新型恶意包。
              </Typography>

              <TextField
                fullWidth
                size="small"
                label="模型路径"
                value={modelPath}
                onChange={e => setModelPath(e.target.value)}
                disabled={!aiEnabled}
                sx={{ mb: 2 }}
                helperText="支持 Chinese RoBERTa 等预训练模型"
              />

              <Typography variant="body2" sx={{ mb: 1, fontWeight: 500 }}>
                检测阈值: <Chip label={threshold} size="small" sx={{ bgcolor: '#eff6ff', color: '#2563eb', fontWeight: 600 }} />
              </Typography>
              <Slider
                value={threshold}
                onChange={(_, v) => setThreshold(v)}
                min={0.5}
                max={1.0}
                step={0.05}
                valueLabelDisplay="auto"
                disabled={!aiEnabled}
                sx={{ color: '#7c3aed' }}
              />
              <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 2 }}>
                <Typography variant="caption" sx={{ color: 'text.secondary' }}>0.5 (高召回)</Typography>
                <Typography variant="caption" sx={{ color: 'text.secondary' }}>0.8 (平衡)</Typography>
                <Typography variant="caption" sx={{ color: 'text.secondary' }}>1.0 (高精度)</Typography>
              </Box>

              {/* Threshold Reference */}
              <Alert severity="info" sx={{ fontSize: 12 }}>
                <AlertTitle sx={{ fontSize: 13, fontWeight: 600 }}>阈值说明</AlertTitle>
                <Table size="small" sx={{ '& .MuiTableCell-root': { border: 'none', py: 0.5, fontSize: 12 } }}>
                  <TableBody>
                    <TableRow>
                      <TableCell sx={{ fontWeight: 500 }}>0.9</TableCell>
                      <TableCell>高精度、低召回</TableCell>
                      <TableCell>生产环境，宁漏勿误</TableCell>
                    </TableRow>
                    <TableRow>
                      <TableCell sx={{ fontWeight: 500 }}>0.8</TableCell>
                      <TableCell>平衡模式</TableCell>
                      <TableCell>默认推荐</TableCell>
                    </TableRow>
                    <TableRow>
                      <TableCell sx={{ fontWeight: 500 }}>0.7</TableCell>
                      <TableCell>高召回、低精度</TableCell>
                      <TableCell>安全审计，勿漏过任何可疑包</TableCell>
                    </TableRow>
                  </TableBody>
                </Table>
              </Alert>
            </CardContent>
          </Card>

          {/* Model Fine-tuning Guide */}
          <Card sx={{ borderRadius: 2 }}>
            <CardHeader
              title="模型微调引导"
              titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }}
              avatar={<ScienceIcon sx={{ color: '#0891b2' }} />}
            />
            <CardContent sx={{ pt: 0 }}>
              <Alert severity="warning" sx={{ mb: 2, fontSize: 13 }}>
                <AlertTitle sx={{ fontSize: 13, fontWeight: 600 }}>注意</AlertTitle>
                默认加载的预训练模型分类头未经过微调，不会产生检测结果。如需启用实际的 AI 检测能力，需用收集的数据微调分类头。
              </Alert>

              <Typography variant="body2" sx={{ fontWeight: 500, mb: 1 }}>微调步骤</Typography>
              <Box
                sx={{
                  p: 2,
                  bgcolor: '#1e293b',
                  color: '#e2e8f0',
                  borderRadius: 1,
                  fontFamily: 'monospace',
                  fontSize: 12,
                  lineHeight: 1.8,
                  mb: 2,
                }}
              >
                <Typography variant="caption" sx={{ color: '#94a3b8', display: 'block' }}>
                  # 微调示例代码
                </Typography>
                from transformers import AutoModelForSequenceClassification, Trainer<br />
                {'\n'}
                model = AutoModelForSequenceClassification.from_pretrained(<br />
                &nbsp;&nbsp;&nbsp;&nbsp;"./models/chinese-roberta-wwm-ext", num_labels=2<br />
                )<br />
                {'\n'}
                # ... 使用您的训练数据进行微调 ...<br />
                trainer.train()<br />
                model.save_pretrained("./models/fine-tuned-model")
              </Box>

              <Typography variant="body2" sx={{ fontSize: 13, color: 'text.secondary' }}>
                微调后，在扫描时指定微调后的模型路径即可启用 AI 检测：
                <Box component="code" sx={{ display: 'block', mt: 0.5, p: 1, bgcolor: '#f1f5f9', borderRadius: 1, fontSize: 12 }}>
                  opensca-scanner scan ./project --ai --ai-model-path ./models/fine-tuned-model
                </Box>
              </Typography>
            </CardContent>
          </Card>
        </Grid>

        {/* Right Column */}
        <Grid item xs={12} md={6}>
          {/* LLM Config */}
          <Card sx={{ borderRadius: 2, mb: 2 }}>
            <CardHeader
              title="LLM 辅助配置"
              titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }}
              avatar={<SmartToyIcon sx={{ color: '#2563eb' }} />}
              action={
                <FormControlLabel
                  control={<Switch checked={llmEnabled} onChange={() => setLlmEnabled(!llmEnabled)} />}
                  label=""
                />
              }
            />
            <CardContent sx={{ pt: 0 }}>
              <Typography variant="body2" sx={{ color: 'text.secondary', mb: 2, fontSize: 13 }}>
                LLM 辅助版本范围抽取与执行摘要生成，支持 DeepSeek / OpenAI 兼容 API。
              </Typography>

              <TextField
                fullWidth
                size="small"
                label="API Key"
                type="password"
                value={llmApiKey}
                onChange={e => setLlmApiKey(e.target.value)}
                disabled={!llmEnabled}
                sx={{ mb: 2 }}
              />
              <TextField
                fullWidth
                size="small"
                label="API 端点"
                value={llmEndpoint}
                onChange={e => setLlmEndpoint(e.target.value)}
                disabled={!llmEnabled}
                sx={{ mb: 2 }}
                helperText="支持 DeepSeek / OpenAI 兼容 API"
              />
              <Alert severity="info" sx={{ fontSize: 12 }}>
                <AlertTitle sx={{ fontSize: 13, fontWeight: 600 }}>版本范围抽取</AlertTitle>
                引擎会自动对每个漏洞的 CVE 描述进行版本范围提取。支持的模式：
                <Box sx={{ mt: 0.5 }}>
                  • 英文：before X, X through Y, prior to X, fixed in version X<br />
                  • 中文：影响版本 X 至 Y, 在 X 之前, 修复于版本 X
                </Box>
              </Alert>
            </CardContent>
          </Card>

          {/* Data Privacy */}
          <Card sx={{ borderRadius: 2, mb: 2 }}>
            <CardHeader
              title="数据隐私与审计"
              titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }}
              avatar={<TuneIcon sx={{ color: '#059669' }} />}
            />
            <CardContent sx={{ pt: 0 }}>
              <FormControlLabel
                control={
                  <Switch
                    checked={anonymizePaths}
                    onChange={() => setAnonymizePaths(!anonymizePaths)}
                  />
                }
                label={
                  <Box>
                    <Typography variant="body2" sx={{ fontWeight: 500 }}>路径脱敏</Typography>
                    <Typography variant="caption" sx={{ color: 'text.secondary' }}>
                      将扫描结果中的绝对路径替换为相对路径
                    </Typography>
                  </Box>
                }
                sx={{ mb: 2, alignItems: 'flex-start', '& .MuiFormControlLabel-label': { ml: 1 } }}
              />
              <TextField
                fullWidth
                size="small"
                label="审计日志输出路径"
                value={auditLogPath}
                onChange={e => setAuditLogPath(e.target.value)}
                helperText="留空则不记录审计日志"
              />
            </CardContent>
          </Card>

          {/* Model Architecture */}
          <Card sx={{ borderRadius: 2 }}>
            <CardHeader
              title="检测架构"
              titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }}
            />
            <CardContent sx={{ pt: 0 }}>
              <Box
                sx={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: 1,
                  flexWrap: 'wrap',
                  p: 2,
                  bgcolor: '#f8fafc',
                  borderRadius: 2,
                  justifyContent: 'center',
                }}
              >
                <Chip label="组件信息" variant="outlined" color="primary" />
                <Chip label="→" sx={{ bgcolor: 'transparent', fontWeight: 700, minWidth: 0 }} />
                <Chip label="MaliciousDetector" color="secondary" />
                <Chip label="→" sx={{ bgcolor: 'transparent', fontWeight: 700, minWidth: 0 }} />
                <Chip label="BERT 模型推理" sx={{ bgcolor: '#7c3aed', color: '#fff' }} />
                <Chip label="→" sx={{ bgcolor: 'transparent', fontWeight: 700, minWidth: 0 }} />
                <Chip label="恶意概率" variant="outlined" color="warning" />
                <Chip label="→" sx={{ bgcolor: 'transparent', fontWeight: 700, minWidth: 0 }} />
                <Chip label="Finding" variant="outlined" color="error" />
              </Box>
            </CardContent>
          </Card>
        </Grid>
      </Grid>

      {/* Save Button */}
      <Box sx={{ display: 'flex', justifyContent: 'flex-end', mt: 3 }}>
        <Button variant="contained" onClick={handleSave} sx={{ bgcolor: '#7c3aed' }}>
          {saved ? '✓ 已保存' : '保存 AI 配置'}
        </Button>
      </Box>
    </Box>
  )
}
