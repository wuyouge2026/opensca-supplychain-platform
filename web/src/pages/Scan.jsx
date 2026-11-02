import React, { useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { submitScan, buildScanRequest, checkBackendStatus, uploadFileDirect, createObjectScan } from '../api/client'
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
import Chip from '@mui/material/Chip'
import MenuItem from '@mui/material/MenuItem'
import Divider from '@mui/material/Divider'
import CloudUploadIcon from '@mui/icons-material/CloudUpload'
import PlayArrowIcon from '@mui/icons-material/PlayArrow'
import BatchPredictionIcon from '@mui/icons-material/BatchPrediction'

const reportFormats = ['HTML', 'JSON', 'PDF']

const ruleSwitches = [
  { label: '国内漏洞库匹配', key: 'cnVulnDb', default: true },
  { label: '恶意包检测', key: 'malwareCheck', default: true },
  { label: '来源风险检测', key: 'sourceRisk', default: true },
  { label: '版本策略检测', key: 'versionPolicy', default: true },
  { label: '许可证合规分析', key: 'licenseCheck', default: true },
  { label: 'AI 恶意包检测', key: 'aiMalwareCheck', default: false },
]

/**
 * 引擎级开关：与后端 ScanController.ScanFlags 一一对应。
 *
 * <p>默认全部关闭——这些引擎要么依赖外部二进制、要么耗时明显；默认值与后端保持一致，
 * 避免出现「界面关了但后端开着」这种不一致。
 */
const engineSwitches = [
  { key: 'secretScan', label: '密钥/凭据泄露（内置）', field: 'enableSecretScan' },
  { key: 'misconfigCheck', label: 'IaC/镜像配置合规（trivy config）', field: 'enableMisconfigCheck' },
  { key: 'provenanceCheck', label: '来源证明检查（SLSA/in-toto）', field: 'enableProvenanceCheck' },
  { key: 'codeClone', label: '代码克隆检测（scancode/MinHash）', field: 'enableCodeClone' },
  { key: 'containerCheck', label: '容器配置检查', field: 'enableContainerCheck' },
  { key: 'lifecycleCheck', label: '组件生命周期（EOL/弃用）', field: 'enableLifecycleCheck' },
  { key: 'activityCheck', label: '维护活跃度评分', field: 'enableActivityCheck' },
]

export default function Scan() {
  const navigate = useNavigate()
  const [projectName, setProjectName] = useState('')
  const [projectPath, setProjectPath] = useState('')
  const [formats, setFormats] = useState({ HTML: true, JSON: true, PDF: false })
  const [outputDir, setOutputDir] = useState('./output')
  const [demoPath, setDemoPath] = useState('')
  const [rules, setRules] = useState(
    Object.fromEntries(ruleSwitches.map(r => [r.key, r.default]))
  )
  const [customRulesDir, setCustomRulesDir] = useState('')
  const [aiModelPath, setAiModelPath] = useState('')
  const [aiThreshold, setAiThreshold] = useState(0.8)
  const [reportTemplate, setReportTemplate] = useState('default')
  const [enableLlm, setEnableLlm] = useState(false)
  const [enableCicdCheck, setEnableCicdCheck] = useState(false)
  // G-17：扫描范围 —— all=全量依赖；direct_only=仅直接依赖（按 trivy 依赖图剔除传递依赖）
  const [scanScope, setScanScope] = useState('all')
  // DAST（动态测试）：目标 URL + 工具路径；两者都填才会真正执行（后端 ScanController 已透传）
  const [dastUrl, setDastUrl] = useState('')
  const [dastPath, setDastPath] = useState('')
  // IAST / 模糊测试（与 DAST 同一“外部工具接入”口径）：平台只负责下发参数与接收产物
  const [enableIast, setEnableIast] = useState(false)
  const [iastPath, setIastPath] = useState('')
  const [iastReportPath, setIastReportPath] = useState('')
  const [enableFuzzing, setEnableFuzzing] = useState(false)
  const [fuzzingPath, setFuzzingPath] = useState('')
  const [fuzzingCorpusPath, setFuzzingCorpusPath] = useState('')
  const [engineFlags, setEngineFlags] = useState(
    Object.fromEntries(engineSwitches.map((s) => [s.key, false])),
  )
  const [llmApiKey, setLlmApiKey] = useState('')
  const [selectedFile, setSelectedFile] = useState(null)
  const [scanning, setScanning] = useState(false)
  const fileInputRef = useRef(null)

  const handleFormatToggle = (fmt) => {
    setFormats(prev => ({ ...prev, [fmt]: !prev[fmt] }))
  }

  const handleRuleToggle = (key) => {
    setRules(prev => ({ ...prev, [key]: !prev[key] }))
  }

  const handleStartScan = async () => {
    setScanning(true)
    const formData = {
      projectName,
      projectPath,
      formats,
      outputDir,
      demoPath,
      rules,
      customRulesDir,
      aiModelPath,
      aiThreshold,
      reportTemplate,
      enableCicdCheck,
      enableLlm,
      llmApiKey,
    }

    if (selectedFile) {
      try {
        // A-04：大文件（>50MB）走预签名直传通道——绕开 nginx body/proxy 超时与
        // Spring multipart 的三层限制链（扫描 #90 的 600MB 包修复了三处才通），
        // 文件不经过应用进程；小文件保持原 multipart 通道兼容。
        const DIRECT_UPLOAD_THRESHOLD = 50 * 1024 * 1024
        if (selectedFile.size > DIRECT_UPLOAD_THRESHOLD) {
          const objectKey = await uploadFileDirect(selectedFile)
          const task = await createObjectScan({
            projectName: projectName || selectedFile.name,
            inputObjectKey: objectKey,
            sourceObjectName: selectedFile.name,
            formats: Object.keys(formats).filter(f => formats[f]).map(f => f.toLowerCase()).join(','),
            reportTemplate,
            enableAi: Boolean(rules.aiMalwareCheck),
            flags: {
              cnVuln: Boolean(rules.cnVulnDb),
              malicious: Boolean(rules.malwareCheck),
              sourceRisk: Boolean(rules.sourceRisk),
              versionPolicy: Boolean(rules.versionPolicy),
              licenseCheck: Boolean(rules.licenseCheck),
              secretScan: Boolean(engineFlags.secretScan),
              provenanceCheck: Boolean(engineFlags.provenanceCheck),
              codeClone: Boolean(engineFlags.codeClone),
              containerCheck: Boolean(engineFlags.containerCheck),
              lifecycleCheck: Boolean(engineFlags.lifecycleCheck),
              activityCheck: Boolean(engineFlags.activityCheck),
              cicdCheck: Boolean(enableCicdCheck),
              misconfigCheck: Boolean(engineFlags.misconfigCheck),
            },
            dastUrl: dastUrl.trim(),
            dastPath: dastPath.trim(),
            enableIast: Boolean(enableIast),
            iastPath: iastPath.trim(),
            iastReportPath: iastReportPath.trim(),
            enableFuzzing: Boolean(enableFuzzing),
            fuzzingPath: fuzzingPath.trim(),
            fuzzingCorpusPath: fuzzingCorpusPath.trim(),
            scanScope,
          })
          setScanning(false)
          navigate(`/scans/${task.id}`)
          return
        }
        const upload = new FormData()
        upload.append('file', selectedFile)
        upload.append('projectName', projectName || selectedFile.name)
        upload.append('formats', Object.keys(formats).filter(f => formats[f]).map(f => f.toLowerCase()).join(','))
        upload.append('reportTemplate', reportTemplate)
        upload.append('enableAi', String(Boolean(rules.aiMalwareCheck)))
        upload.append('enableCicdCheck', String(Boolean(enableCicdCheck)))
        // G-17：扫描范围（all | direct_only）—— 后端 ScanController 已透传
        upload.append('scanScope', scanScope)
        // 规则级开关：后端默认 true，这里显式发送当前勾选值（以前前端勾了也传不到后端）
        upload.append('enableCnVuln', String(Boolean(rules.cnVulnDb)))
        upload.append('enableMalicious', String(Boolean(rules.malwareCheck)))
        upload.append('enableSourceRisk', String(Boolean(rules.sourceRisk)))
        upload.append('enableVersionPolicy', String(Boolean(rules.versionPolicy)))
        upload.append('enableLicenseCheck', String(Boolean(rules.licenseCheck)))
        // 引擎级开关：后端默认 false，显式开启才传 true；field 是写死的字段名，便于 grep 与产物自检
        engineSwitches.forEach((s) => {
          upload.append(s.field, String(Boolean(engineFlags[s.key])))
        })
        // DAST 参数：此前 Java 侧没有这两个字段，前端传了也被丢弃；现在逐字透传到扫描器
        if (dastUrl.trim()) upload.append('dastUrl', dastUrl.trim())
        if (dastPath.trim()) upload.append('dastPath', dastPath.trim())
        // IAST / 模糊测试参数（与 DAST 同一通道）：Java 侧原先没有这些字段，web 发了也被丢弃
        upload.append('enableIast', String(enableIast))
        if (iastPath.trim()) upload.append('iastPath', iastPath.trim())
        if (iastReportPath.trim()) upload.append('iastReportPath', iastReportPath.trim())
        upload.append('enableFuzzing', String(enableFuzzing))
        if (fuzzingPath.trim()) upload.append('fuzzingPath', fuzzingPath.trim())
        if (fuzzingCorpusPath.trim()) upload.append('fuzzingCorpusPath', fuzzingCorpusPath.trim())
        const task = await submitScan(upload)
        setScanning(false)
        navigate(`/scans/${task.id}`)
        return
      } catch (err) {
        // SpringBoot 扫描提交失败，回退到旧接口
      }
    }

    // Try to submit to legacy backend
    const payload = buildScanRequest(formData)

    const backendStatus = await checkBackendStatus()
    if (backendStatus.online) {
      try {
        const result = await submitScan(payload)
        if (result && result.scan_id) {
          setTimeout(() => {
            setScanning(false)
            navigate(`/history/${result.scan_id}`)
          }, 500)
          return
        }
      } catch (err) {
        // 旧接口失败，进入模拟模式
      }
    }

    // Fallback: Simulate scan submission
    setTimeout(() => {
      setScanning(false)
      navigate('/history')
    }, 2000)
  }

  return (
    <Box>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 3 }}>
        <Typography variant="h5" sx={{ fontWeight: 600 }}>
          新建扫描
        </Typography>
        <Button
          variant="outlined"
          size="small"
          startIcon={<BatchPredictionIcon />}
          onClick={() => navigate('/scan/batch')}
          sx={{ textTransform: 'none' }}
        >
          批量扫描模式
        </Button>
      </Box>

      <Grid container spacing={2}>
        {/* Left Column */}
        <Grid item xs={12} md={6}>
          {/* Project Info */}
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
                placeholder="/path/to/my-project"
              />
              <Box
                onClick={() => fileInputRef.current?.click()}
                sx={{
                  border: '2px dashed #ccc',
                  borderRadius: 2,
                  p: 3,
                  textAlign: 'center',
                  cursor: 'pointer',
                  '&:hover': { borderColor: '#2D6BE6', bgcolor: 'rgba(45, 107, 230, 0.08)' },
                }}
              >
                <CloudUploadIcon sx={{ fontSize: 40, color: '#bbb', mb: 1 }} />
                <Typography variant="body2" sx={{ color: 'text.secondary' }}>
                  {selectedFile ? selectedFile.name : '点击选择源代码压缩包或待评估文件'}
                </Typography>
                <input
                  ref={fileInputRef}
                  type="file"
                  hidden
                  onChange={(event) => setSelectedFile(event.target.files?.[0] || null)}
                />
              </Box>
            </CardContent>
          </Card>

          {/* Detection Rules */}
          <Card sx={{ borderRadius: 2, mb: 2 }}>
            <CardHeader title="检测规则配置" titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }} />
            <CardContent sx={{ pt: 0 }}>
              <Grid container spacing={1}>
                {ruleSwitches.map((rule) => (
                  <Grid item xs={12} sm={6} key={rule.key}>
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

          {/* Advanced Config */}
          <Card sx={{ borderRadius: 2 }}>
            <CardHeader title="高级配置" titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }} />
            <CardContent sx={{ pt: 0 }}>
              <TextField
                fullWidth
                size="small"
                label="自定义规则目录"
                value={customRulesDir}
                onChange={e => setCustomRulesDir(e.target.value)}
                sx={{ mb: 2 }}
                placeholder="./my-rules/"
              />
              <Grid container spacing={2} sx={{ mb: 2 }}>
                <Grid item xs={6}>
                  <TextField
                    fullWidth
                    size="small"
                    label="报告模板"
                    select
                    value={reportTemplate}
                    onChange={e => setReportTemplate(e.target.value)}
                  >
                    <MenuItem value="default">通用模板</MenuItem>
                    <MenuItem value="evaluation">评估专用</MenuItem>
                  </TextField>
                </Grid>
                <Grid item xs={6}>
                  <TextField
                    fullWidth
                    size="small"
                    label="Demo 路径"
                    value={demoPath}
                    onChange={e => setDemoPath(e.target.value)}
                    placeholder="./db-demo.json"
                  />
                </Grid>
              </Grid>

              <FormControlLabel
                control={
                  <Switch
                    checked={enableCicdCheck}
                    onChange={() => setEnableCicdCheck(!enableCicdCheck)}
                    size="small"
                  />
                }
                label={<Typography variant="body2">CI/CD 工作流安全检测（zizmor，需已安装二进制）</Typography>}
              />

              <Grid container spacing={1} sx={{ mt: 1 }}>
                <Grid item xs={12} sm={6}>
                  <TextField
                    select
                    fullWidth
                    size="small"
                    label="扫描范围"
                    value={scanScope}
                    onChange={(event) => setScanScope(event.target.value)}
                    helperText="direct_only：仅直接依赖（按依赖图剔除传递依赖，需提供依赖清单文件）"
                  >
                    <MenuItem value="all">全部依赖（默认）</MenuItem>
                    <MenuItem value="direct_only">仅直接依赖（direct_only）</MenuItem>
                  </TextField>
                </Grid>
              </Grid>

              <Divider sx={{ my: 2 }} />
              <Typography variant="body2" sx={{ fontWeight: 500, mb: 1 }}>
                扩展检测引擎
              </Typography>
              <Grid container spacing={1}>
                {engineSwitches.map((s) => (
                  <Grid item xs={12} sm={6} key={s.key}>
                    <FormControlLabel
                      control={(
                        <Switch
                          size="small"
                          aria-label={`engine-${s.key}`}
                          checked={Boolean(engineFlags[s.key])}
                          onChange={() => setEngineFlags((prev) => ({ ...prev, [s.key]: !prev[s.key] }))}
                        />
                      )}
                      label={<Typography variant="body2">{s.label}</Typography>}
                    />
                  </Grid>
                ))}
              </Grid>

              <Grid container spacing={1} sx={{ mt: 1 }}>
                <Grid item xs={12} sm={6}>
                  <TextField
                    fullWidth
                    size="small"
                    label="DAST 目标 URL（如 http://app:8080）"
                    value={dastUrl}
                    onChange={(event) => setDastUrl(event.target.value)}
                    helperText="填了才会执行动态测试；本地无 nuclei/ZAP 时自动走 Docker 镜像"
                  />
                </Grid>
                <Grid item xs={12} sm={6}>
                  <TextField
                    fullWidth
                    size="small"
                    label="DAST 工具路径（可选，如 /usr/local/bin/nuclei）"
                    value={dastPath}
                    onChange={(event) => setDastPath(event.target.value)}
                    helperText="留空则用 Docker 镜像；两者都不具备时扫描会登记降级项"
                  />
                </Grid>
              </Grid>

              <Divider sx={{ my: 2 }} />
              <Typography variant="body2" sx={{ fontWeight: 500, mb: 1 }}>
                IAST / 模糊测试（需外部探针或工具；未接入时扫描会登记降级项）
              </Typography>
              <FormControlLabel
                control={<Switch size="small" checked={enableIast} onChange={() => setEnableIast(!enableIast)} />}
                label={<Typography variant="body2">接入 IAST 运行时探针产物</Typography>}
              />
              <FormControlLabel
                control={<Switch size="small" checked={enableFuzzing} onChange={() => setEnableFuzzing(!enableFuzzing)} />}
                label={<Typography variant="body2">接入模糊测试结果</Typography>}
              />
              <Grid container spacing={1} sx={{ mt: 0.5 }}>
                <Grid item xs={12} sm={6}>
                  <TextField fullWidth size="small" label="IAST 探针报告路径（如 /data/iast/report.json）"
                    value={iastReportPath} onChange={(event) => setIastReportPath(event.target.value)} />
                </Grid>
                <Grid item xs={12} sm={6}>
                  <TextField fullWidth size="small" label="IAST 工具路径（可选）"
                    value={iastPath} onChange={(event) => setIastPath(event.target.value)} />
                </Grid>
                <Grid item xs={12} sm={6}>
                  <TextField fullWidth size="small" label="模糊测试工具路径（如 /usr/local/bin/atheris）"
                    value={fuzzingPath} onChange={(event) => setFuzzingPath(event.target.value)} />
                </Grid>
                <Grid item xs={12} sm={6}>
                  <TextField fullWidth size="small" label="模糊测试语料目录"
                    value={fuzzingCorpusPath} onChange={(event) => setFuzzingCorpusPath(event.target.value)} />
                </Grid>
              </Grid>

              <Divider sx={{ my: 2 }} />
              <Typography variant="body2" sx={{ fontWeight: 500, mb: 1 }}>
                LLM 辅助
              </Typography>
              <FormControlLabel
                control={<Switch checked={enableLlm} onChange={() => setEnableLlm(!enableLlm)} size="small" />}
                label={<Typography variant="body2">启用 LLM 版本范围抽取</Typography>}
                sx={{ mb: 1 }}
              />
              {enableLlm && (
                <TextField
                  fullWidth
                  size="small"
                  label="LLM API Key"
                  value={llmApiKey}
                  onChange={e => setLlmApiKey(e.target.value)}
                  type="password"
                  sx={{ mb: 1 }}
                />
              )}
            </CardContent>
          </Card>
        </Grid>

        {/* Right Column */}
        <Grid item xs={12} md={6}>
          {/* Output Config */}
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
            </CardContent>
          </Card>

          {/* AI Config */}
          <Card sx={{ borderRadius: 2, mb: 2 }}>
            <CardHeader title="AI 检测配置" titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }} />
            <CardContent sx={{ pt: 0 }}>
              <TextField
                fullWidth
                size="small"
                label="AI 模型路径"
                value={aiModelPath}
                onChange={e => setAiModelPath(e.target.value)}
                sx={{ mb: 2 }}
                placeholder="./models/chinese-roberta-wwm-ext"
                helperText="启用 AI 检测需同时开启上方规则开关"
              />
              <Typography variant="body2" sx={{ mb: 1 }}>AI 检测阈值</Typography>
              <Slider
                value={aiThreshold}
                onChange={(_, v) => setAiThreshold(v)}
                min={0.5}
                max={1.0}
                step={0.05}
                valueLabelDisplay="auto"
                sx={{ color: '#2D6BE6' }}
              />
              <Box sx={{ display: 'flex', justifyContent: 'space-between' }}>
                <Typography variant="caption" sx={{ color: 'text.secondary' }}>0.5 (高召回)</Typography>
                <Typography variant="caption" sx={{ color: 'text.secondary' }}>0.8 (平衡)</Typography>
                <Typography variant="caption" sx={{ color: 'text.secondary' }}>1.0 (高精度)</Typography>
              </Box>
            </CardContent>
          </Card>

          {/* Scan Info */}
          <Card sx={{ borderRadius: 2 }}>
            <CardContent>
              <Typography variant="body2" sx={{ fontWeight: 500, mb: 1 }}>扫描参数摘要</Typography>
              <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 0.5, mb: 2 }}>
                {Object.keys(formats).filter(f => formats[f]).map(f => (
                  <Chip key={f} label={f} size="small" sx={{ bgcolor: 'rgba(45, 107, 230, 0.08)', color: '#2D6BE6', fontSize: 11 }} />
                ))}
                {Object.entries(rules).filter(([, v]) => v).map(([k]) => (
                  <Chip key={k} label={k} size="small" variant="outlined" sx={{ fontSize: 11 }} />
                ))}
              </Box>
              {enableLlm && <Chip label="LLM 已启用" size="small" color="secondary" sx={{ fontSize: 11 }} />}
            </CardContent>
          </Card>

          {/* Actions */}
          <Box sx={{ display: 'flex', justifyContent: 'flex-end', gap: 2, mt: 2 }}>
            <Button
              variant="outlined"
              onClick={() => {
                setProjectName(''); setProjectPath('')
                setFormats({ HTML: true, JSON: true, PDF: false })
                setSelectedFile(null)
              }}
              sx={{ textTransform: 'none' }}
            >
              重置
            </Button>
            <Button
              variant="contained"
              startIcon={scanning ? null : <PlayArrowIcon />}
              onClick={handleStartScan}
              disabled={scanning || (!selectedFile && !projectPath)}
              sx={{ bgcolor: '#2D6BE6', px: 4 }}
            >
              {scanning ? '扫描中...' : '开始扫描'}
            </Button>
          </Box>
        </Grid>
      </Grid>
    </Box>
  )
}