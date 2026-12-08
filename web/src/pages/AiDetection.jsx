import React, { useCallback, useEffect, useState } from 'react'
import Alert from '@mui/material/Alert'
import AlertTitle from '@mui/material/AlertTitle'
import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import CardHeader from '@mui/material/CardHeader'
import Chip from '@mui/material/Chip'
import CircularProgress from '@mui/material/CircularProgress'
import Divider from '@mui/material/Divider'
import FormControlLabel from '@mui/material/FormControlLabel'
import Grid from '@mui/material/Grid'
import Slider from '@mui/material/Slider'
import Switch from '@mui/material/Switch'
import TextField from '@mui/material/TextField'
import Typography from '@mui/material/Typography'
import DeleteOutlineIcon from '@mui/icons-material/DeleteOutline'
import PsychologyIcon from '@mui/icons-material/Psychology'
import RefreshIcon from '@mui/icons-material/Refresh'
import NetworkCheckIcon from '@mui/icons-material/NetworkCheck'
import SaveIcon from '@mui/icons-material/Save'
import SmartToyIcon from '@mui/icons-material/SmartToy'
import Tab from '@mui/material/Tab'
import Tabs from '@mui/material/Tabs'
import { getAiConfig, updateAiConfig, testAiConfig } from '../api/client'
import ModelManagement from '../components/ModelManagement'

/** 表单默认值（与服务端 present() 的默认值保持一致）。 */
const EMPTY_FORM = {
  ai_enabled: false,
  ai_model_path: '/models/chinese-roberta-wwm-ext',
  ai_threshold: 0.8,
  llm_enabled: false,
  llm_endpoint: 'https://api.deepseek.com/v1/chat/completions',
  llm_model: '',
  llm_temperature: 0.2,
  llm_timeout_seconds: 60,
  llm_anonymize_paths: false,
  llm_audit_log_path: '',
}

/**
 * AI 大模型配置（独立功能入口）。
 *
 * 配置由后端持久化（管理员专用接口），并作为**扫描任务的默认值**生效：
 * 扫描未显式指定时使用这里的本地模型 / LLM 参数。
 *
 * 密钥处理：`llm_api_key` 只写不回显 —— 页面只显示"已配置/未配置"，
 * 输入框仅用于设置新密钥，密钥不会被写进 localStorage。
 */
function AiConfigPanel() {
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [testing, setTesting] = useState(false)
  const [testResult, setTestResult] = useState(null)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')

  const [forbidden, setForbidden] = useState(false)
  const [hasApiKey, setHasApiKey] = useState(false)
  const [form, setForm] = useState(EMPTY_FORM)
  // 仅在本次输入时存在；保存成功后立即清空，不回填、不落 localStorage
  const [apiKeyInput, setApiKeyInput] = useState('')

  const load = useCallback(async () => {
    setLoading(true)
    setError('')
    try {
      const data = await getAiConfig()
      setForm({ ...EMPTY_FORM, ...pickConfigFields(data) })
      setHasApiKey(Boolean(data?.hasLlmApiKey))
      setForbidden(false)
    } catch (err) {
      const status = err?.status || err?.response?.status
      if (status === 403) {
        setForbidden(true)
      } else {
        setError(err.message || '读取 AI 配置失败')
      }
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    load()
  }, [load])

  const setField = (key, value) => setForm((prev) => ({ ...prev, [key]: value }))

  const handleSave = async () => {
    setSaving(true)
    setError('')
    setNotice('')
    try {
      const payload = { ...form }
      // 仅在用户输入了新密钥时下发；不输入即保持原密钥不变
      if (apiKeyInput.trim()) payload.llm_api_key = apiKeyInput.trim()
      const data = await updateAiConfig(payload)
      setHasApiKey(Boolean(data?.hasLlmApiKey))
      setForm({ ...EMPTY_FORM, ...pickConfigFields(data) })
      setApiKeyInput('')
      setNotice('已保存：后续新建的扫描任务将使用上述全局配置')
    } catch (err) {
      setError(err.message || '保存失败')
    } finally {
      setSaving(false)
    }
  }

  // 连接测试：用表单当前值（未保存也可）向 LLM 端点发最小请求，验证连通/鉴权/模型
  const handleTestConnection = async () => {
    setTesting(true)
    setNotice('')
    setError('')
    setTestResult(null)
    try {
      const payload = {
        llm_endpoint: form.llm_endpoint,
        llm_model: form.llm_model,
        llm_timeout_seconds: form.llm_timeout_seconds,
      }
      // 用户本次输入了新密钥就用新密钥测试；否则用已存密钥（后端兑底）
      if (apiKeyInput.trim()) payload.llm_api_key = apiKeyInput.trim()
      const data = await testAiConfig(payload)
      setTestResult(data)
      if (data?.ok) {
        setNotice(`连接成功：${data.model || form.llm_model} · ${data.latencyMs}ms`)
      }
    } catch (err) {
      setTestResult({ ok: false, error: err.message || '测试请求失败' })
    } finally {
      setTesting(false)
    }
  }

  const handleClearApiKey = async () => {
    setSaving(true)
    setError('')
    setNotice('')
    try {
      const data = await updateAiConfig({ llm_api_key: '' })
      setHasApiKey(Boolean(data?.hasLlmApiKey))
      setApiKeyInput('')
      setNotice('已清除已保存的 LLM API Key')
    } catch (err) {
      setError(err.message || '清除密钥失败')
    } finally {
      setSaving(false)
    }
  }

  if (loading) {
    return (
      <Box sx={{ display: 'flex', justifyContent: 'center', py: 6 }}>
        <CircularProgress />
      </Box>
    )
  }

  if (forbidden) {
    return (
      <Box>
        <Typography variant="h5" sx={{ fontWeight: 600, mb: 3 }}>AI 大模型配置</Typography>
        <Alert severity="warning">
          <AlertTitle>需要管理员权限</AlertTitle>
          AI 大模型配置涉及模型路径与访问密钥，仅管理员可查看和修改。请使用管理员账号登录后再试。
        </Alert>
      </Box>
    )
  }

  return (
    <Box>
      <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', mb: 1 }}>
        <Typography variant="h5" sx={{ fontWeight: 600 }}>AI 大模型配置</Typography>
        <Box sx={{ display: 'flex', gap: 1 }}>
          <Button size="small" startIcon={<RefreshIcon />} onClick={load} disabled={saving || testing}>重新加载</Button>
          <Button
            size="small" startIcon={<NetworkCheckIcon />}
            onClick={handleTestConnection} disabled={saving || testing}
            data-testid="ai-config-test"
          >
            {testing ? '测试中…' : '测试连接'}
          </Button>
          <Button size="small" variant="contained" startIcon={<SaveIcon />} onClick={handleSave} disabled={saving || testing}>
            {saving ? '保存中…' : '保存'}
          </Button>
        </Box>
      </Box>

      <Alert severity="info" sx={{ mb: 2 }}>
        <AlertTitle>这些配置是扫描任务的默认值</AlertTitle>
        新建扫描时若未显式指定 AI 参数，将使用此处的本地模型与 LLM 配置。
        密钥（API Key）<b>只写不回显</b>：保存后页面只显示是否已配置，不会显示明文，也不会保存在浏览器本地。
      </Alert>

      {notice && <Alert severity="success" sx={{ mb: 2 }} onClose={() => setNotice('')}>{notice}</Alert>}
      {error && <Alert severity="error" sx={{ mb: 2 }} onClose={() => setError('')}>{error}</Alert>}
      {testResult && (
        <Alert
          severity={testResult.ok ? 'success' : 'error'}
          sx={{ mb: 2 }} onClose={() => setTestResult(null)}
          data-testid="ai-config-test-result"
        >
          {testResult.ok ? (
            <>
              <AlertTitle>连接成功（{testResult.latencyMs}ms）</AlertTitle>
              模型 <b>{testResult.model}</b> 已可达；返回示例：{testResult.sample || '（空回复）'}
              {testResult.normalizedEndpoint && (
                <Typography variant="caption" sx={{ display: 'block', mt: 0.5, color: 'text.secondary' }}>
                  实际请求：{testResult.normalizedEndpoint}
                </Typography>
              )}
            </>
          ) : (
            <>
              <AlertTitle>连接失败{testResult.status ? `（HTTP ${testResult.status}）` : ''}</AlertTitle>
              {testResult.error || '未知错误'}
            </>
          )}
        </Alert>
      )}

      <Grid container spacing={2}>
        <Grid item xs={12} md={6}>
          <Card sx={{ borderRadius: 2 }}>
            <CardHeader
              title="本地模型（AI 恶意包检测）"
              titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }}
              avatar={<PsychologyIcon sx={{ color: '#7c3aed' }} />}
              action={
                <FormControlLabel
                  control={<Switch checked={form.ai_enabled} onChange={(e) => setField('ai_enabled', e.target.checked)} />}
                  label=""
                />
              }
            />
            <CardContent sx={{ pt: 0 }}>
              <Typography variant="body2" sx={{ color: 'text.secondary', mb: 2, fontSize: 13 }}>
                基于 Chinese RoBERTa 预训练模型的恶意包智能检测，作为黑名单匹配的补充。
              </Typography>
              <TextField
                fullWidth
                size="small"
                label="模型路径（容器内绝对路径）"
                value={form.ai_model_path}
                onChange={(e) => setField('ai_model_path', e.target.value)}
                helperText="默认 /models/chinese-roberta-wwm-ext（由部署时的模型目录挂载提供）"
                sx={{ mb: 2 }}
              />
              <Typography variant="body2" sx={{ fontSize: 13, color: 'text.secondary' }}>
                误报判定阈值：{Number(form.ai_threshold).toFixed(2)}
              </Typography>
              <Slider
                value={Number(form.ai_threshold)}
                min={0}
                max={1}
                step={0.05}
                onChange={(_, value) => setField('ai_threshold', value)}
                valueLabelDisplay="auto"
              />
              <Typography variant="caption" sx={{ color: 'text.secondary' }}>
                阈值越高越保守（越少判为误报）
              </Typography>
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12} md={6}>
          <Card sx={{ borderRadius: 2 }}>
            <CardHeader
              title="LLM 大模型（AI 修复建议 / 智能分析）"
              titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }}
              avatar={<SmartToyIcon sx={{ color: 'var(--os-accent)' }} />}
              action={
                <FormControlLabel
                  control={<Switch checked={form.llm_enabled} onChange={(e) => setField('llm_enabled', e.target.checked)} />}
                  label=""
                />
              }
            />
            <CardContent sx={{ pt: 0 }}>
              <TextField
                fullWidth
                size="small"
                label="接口地址（Endpoint）"
                value={form.llm_endpoint}
                onChange={(e) => setField('llm_endpoint', e.target.value)}
                helperText="支持 base URL（如 https://host/v1）或完整 chat/completions 地址，测试时自动补全"
                sx={{ mb: 2 }}
              />
              <Grid container spacing={2} sx={{ mb: 1 }}>
                <Grid item xs={12} sm={6}>
                  <TextField
                    fullWidth size="small" label="模型名称"
                    value={form.llm_model}
                    onChange={(e) => setField('llm_model', e.target.value)}
                    placeholder="如 deepseek-chat"
                  />
                </Grid>
                <Grid item xs={6} sm={3}>
                  <TextField
                    fullWidth size="small" type="number" label="温度"
                    value={form.llm_temperature}
                    onChange={(e) => setField('llm_temperature', Number(e.target.value))}
                    inputProps={{ min: 0, max: 2, step: 0.1 }}
                  />
                </Grid>
                <Grid item xs={6} sm={3}>
                  <TextField
                    fullWidth size="small" type="number" label="超时(秒)"
                    value={form.llm_timeout_seconds}
                    onChange={(e) => setField('llm_timeout_seconds', Number(e.target.value))}
                    inputProps={{ min: 1, max: 600 }}
                  />
                </Grid>
              </Grid>
              <FormControlLabel
                control={
                  <Switch
                    size="small"
                    checked={form.llm_anonymize_paths}
                    onChange={(e) => setField('llm_anonymize_paths', e.target.checked)}
                  />
                }
                label={<Typography variant="body2">发送前匿名化本地路径（避免泄露目录结构）</Typography>}
              />
              <TextField
                fullWidth
                size="small"
                label="LLM 调用审计日志路径（可选）"
                value={form.llm_audit_log_path}
                onChange={(e) => setField('llm_audit_log_path', e.target.value)}
                placeholder="留空则不额外落盘"
                sx={{ mt: 2, mb: 2 }}
              />
              <Divider sx={{ mb: 2 }} />
              <Typography variant="body2" sx={{ fontSize: 13, color: 'text.secondary', mb: 1 }}>
                API Key（只写不回显）
              </Typography>
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                <TextField
                  fullWidth
                  size="small"
                  type="password"
                  label="输入新密钥"
                  value={apiKeyInput}
                  onChange={(e) => setApiKeyInput(e.target.value)}
                  placeholder={hasApiKey ? '已配置（留空即保持不变）' : '尚未配置'}
                  autoComplete="new-password"
                />
                <Button
                  size="small"
                  color="warning"
                  startIcon={<DeleteOutlineIcon />}
                  onClick={handleClearApiKey}
                  disabled={saving || !hasApiKey}
                >
                  清除
                </Button>
              </Box>
              <Box sx={{ mt: 1 }}>
                {hasApiKey
                  ? <Chip size="small" color="success" label="已配置密钥" />
                  : <Chip size="small" label="未配置密钥" />}
              </Box>
            </CardContent>
          </Card>
        </Grid>
      </Grid>
    </Box>
  )
}

/** 从服务端脱敏配置中挑选表单字段（忽略未知键，避免脏数据进入表单）。 */
function pickConfigFields(data) {
  if (!data || typeof data !== 'object') return {}
  const picked = {}
  Object.keys(EMPTY_FORM).forEach((key) => {
    if (data[key] !== undefined && data[key] !== null) picked[key] = data[key]
  })
  return picked
}
/**
 * 「AI 大模型配置」功能页（功能栏「AI 能力」→「AI 大模型配置」）。
 *
 * 两个标签页：
 * - 模型配置：本地模型与 LLM 参数（作为扫描任务的默认值）；
 * - 模型管理：数据集 → 训练作业 → 模型产物（启用 / 回滚）。
 */
export default function AiDetection() {
  // 支持 ?tab=1 直开「模型管理」标签页（可分享链接，也便于自动化渲染验收）
  const [tab, setTab] = useState(() => {
    if (typeof window === 'undefined') return 0
    const value = new URLSearchParams(window.location.search).get('tab')
    return value === '1' ? 1 : 0
  })
  return (
    <Box>
      <Tabs value={tab} onChange={(_, value) => setTab(value)} sx={{ mb: 2 }}>
        <Tab label="模型配置" />
        <Tab label="模型管理" />
      </Tabs>
      {tab === 0 ? <AiConfigPanel /> : <ModelManagement />}
    </Box>
  )
}