import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import Alert from '@mui/material/Alert'
import AlertTitle from '@mui/material/AlertTitle'
import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import CardHeader from '@mui/material/CardHeader'
import Chip from '@mui/material/Chip'
import CircularProgress from '@mui/material/CircularProgress'
import FormControl from '@mui/material/FormControl'
import Grid from '@mui/material/Grid'
import InputLabel from '@mui/material/InputLabel'
import LinearProgress from '@mui/material/LinearProgress'
import MenuItem from '@mui/material/MenuItem'
import Select from '@mui/material/Select'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableContainer from '@mui/material/TableContainer'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import TextField from '@mui/material/TextField'
import Typography from '@mui/material/Typography'
import CloudUploadIcon from '@mui/icons-material/CloudUpload'
import PlayArrowIcon from '@mui/icons-material/PlayArrow'
import RefreshIcon from '@mui/icons-material/Refresh'
import RestoreIcon from '@mui/icons-material/Restore'
import SmartToyIcon from '@mui/icons-material/SmartToy'
import {
  activateModelArtifact,
  getAiConfig,
  listDatasets,
  listModelArtifacts,
  listTrainingJobs,
  submitTrainingJob,
  updateAiConfig,
  uploadDataset,
  exportModelOnnx,
  getOnnxDownloadUrl,
  downloadWithAuth,
} from '../api/client'
/** 默认（预训练）模型路径：「切回预训练模型」即回滚到它。 */
const DEFAULT_MODEL_PATH = '/models/chinese-roberta-wwm-ext'

const PARAM_LIMITS = {
  num_epochs: { min: 1, max: 5, step: 1, label: '训练轮次', helper: '1~5' },
  batch_size: { min: 2, max: 64, step: 1, label: '批大小', helper: '2~64（CPU 建议 2~8）' },
  learning_rate: { min: 0.000001, max: 0.001, step: 0.000001, label: '学习率', helper: '1e-6 ~ 1e-3' },
  max_length: { min: 64, max: 512, step: 32, label: '最大长度', helper: '64~512' },
}

const STATUS_COLOR = { queued: 'default', running: 'info', succeeded: 'success', failed: 'error' }
const STATUS_TEXT = { queued: '排队中', running: '训练中', succeeded: '已完成', failed: '失败' }

function formatBytes(bytes) {
  const value = Number(bytes) || 0
  if (value >= 1024 * 1024 * 1024) return (value / 1024 / 1024 / 1024).toFixed(2) + ' GB'
  if (value >= 1024 * 1024) return (value / 1024 / 1024).toFixed(1) + ' MB'
  if (value >= 1024) return (value / 1024).toFixed(1) + ' KB'
  return value + ' B'
}

/**
 * 模型管理：数据集 → 训练作业 → 模型产物（启用/回滚）。
 *
 * 设计要点：
 * - 训练在扫描服务的**独立队列**执行（不挤占扫描），本页面只提交作业与查看状态；
 * - 训练参数由服务端白名单+区间校验，页面上的限值仅作提示；
 * - 「启用」= 把全局 ai_model_path 指向该产物；「切回预训练模型」即回滚；
 * - 仅管理员可用，403 时降级为只读提示。
 */
export default function ModelManagement() {
  const [loading, setLoading] = useState(true)
  const [forbidden, setForbidden] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [busy, setBusy] = useState('')
  const [datasets, setDatasets] = useState([])
  const [jobs, setJobs] = useState([])
  const [artifacts, setArtifacts] = useState([])
  const [currentModelPath, setCurrentModelPath] = useState('')
  const [form, setForm] = useState({
    dataset_id: '',
    num_epochs: 1,
    batch_size: 4,
    learning_rate: 0.00002,
    max_length: 128,
  })
  const fileInputRef = useRef(null)

  const refresh = useCallback(async (options = {}) => {
    if (!options.silent) setLoading(true)
    try {
      const [ds, js, arts, cfg] = await Promise.all([
        listDatasets(),
        listTrainingJobs(),
        listModelArtifacts(),
        getAiConfig(),
      ])
      setDatasets(Array.isArray(ds) ? ds : [])
      setJobs(Array.isArray(js) ? js : [])
      setArtifacts(Array.isArray(arts) ? arts : [])
      setCurrentModelPath(cfg?.ai_model_path || '')
      setForbidden(false)
      setError('')
      setForm((prev) => (prev.dataset_id ? prev : { ...prev, dataset_id: (Array.isArray(ds) && ds[0]?.dataset_id) || '' }))
    } catch (err) {
      if (err?.status === 403) setForbidden(true)
      else if (!options.silent) setError(err.message || '加载模型管理数据失败')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    refresh()
  }, [refresh])

  const hasActiveJob = useMemo(
    () => jobs.some((job) => job.status === 'queued' || job.status === 'running'),
    [jobs]
  )

  // 有进行中的作业时自动轮询（静默刷新，不打断操作）
  useEffect(() => {
    if (!hasActiveJob) return undefined
    const timer = setInterval(() => refresh({ silent: true }), 5000)
    return () => clearInterval(timer)
  }, [hasActiveJob, refresh])

  const handleUpload = async (event) => {
    const file = event.target.files?.[0]
    if (event.target) event.target.value = ''
    if (!file) return
    setBusy('upload')
    setError('')
    setNotice('')
    try {
      const meta = await uploadDataset(file)
      const stats = meta?.stats || {}
      setNotice(
        `数据集已导入：有效 ${stats.valid ?? 0} 条（恶意 ${stats.positive ?? 0} / 正常 ${stats.negative ?? 0}，不合格 ${stats.invalid ?? 0}）`
      )
      await refresh({ silent: true })
    } catch (err) {
      setError(err.message || '数据集导入失败')
    } finally {
      setBusy('')
    }
  }

  const handleSubmit = async () => {
    if (!form.dataset_id) {
      setError('请先上传并选择数据集')
      return
    }
    setBusy('submit')
    setError('')
    setNotice('')
    try {
      const job = await submitTrainingJob({
        dataset_id: form.dataset_id,
        params: {
          num_epochs: Number(form.num_epochs),
          batch_size: Number(form.batch_size),
          learning_rate: Number(form.learning_rate),
          max_length: Number(form.max_length),
        },
      })
      setNotice(`训练作业已提交（${job?.job_id || ''}），正在后台训练，可离开本页稍后回来查看`)
      await refresh({ silent: true })
    } catch (err) {
      setError(err.message || '提交训练作业失败')
    } finally {
      setBusy('')
    }
  }

  const handleActivate = async (version) => {
    setBusy('activate:' + version)
    setError('')
    setNotice('')
    try {
      const result = await activateModelArtifact(version)
      setNotice(`已启用模型 ${version}；后续扫描将使用：${result?.ai_model_path || ''}`)
      await refresh({ silent: true })
    } catch (err) {
      setError(err.message || '启用模型失败')
    } finally {
      setBusy('')
    }
  }

  const handleRestoreDefault = async () => {
    setBusy('restore')
    setError('')
    setNotice('')
    try {
      await updateAiConfig({ ai_model_path: DEFAULT_MODEL_PATH })
      setNotice(`已切回预训练模型：${DEFAULT_MODEL_PATH}`)
      await refresh({ silent: true })
    } catch (err) {
      setError(err.message || '切回预训练模型失败')
    } finally {
      setBusy('')
    }
  }

  /**
   * 导出并**下载** ONNX（加速推理用）。
   *
   * 为什么导出后要立即下载：产物目录在服务端容器内，界面不给路径也没法让用户自己取；
   * 导出功能的交付形态统一为“附件下载到本地”——后端 `onnx/download` 带
   * Content-Disposition: attachment，拿到的是 ZIP（模型 + 外部权重 + tokenizer）。
   */
  const handleExportOnnx = async (version, quantize = '') => {
    const busyKey = quantize === 'int8' ? 'onnx-int8:' + version : 'onnx:' + version
    setBusy(busyKey)
    setError('')
    setNotice('')
    try {
      const result = await exportModelOnnx(version, quantize)
      const artifact = result?.artifact || {}
      const files = artifact?.onnx?.files || []
      const quant = artifact?.quantization || {}
      const agreement =
        quant.disagreements !== undefined
          ? `；INT8 与 FP32 判定不一致 ${quant.disagreements}/${quant.samples} 条`
          : ''
      // 导出成功即取回附件（ZIP）：让“导出”的产物直接落到用户本地，而不是只留在服务端目录
      await downloadWithAuth(getOnnxDownloadUrl(version, quantize))
      setNotice(
        `${quantize === 'int8' ? '已导出 ONNX（INT8 量化）' : '已导出 ONNX'}，共 ${files.length} 个文件${agreement}，已开始下载`,
      )
      await refresh({ silent: true })
    } catch (err) {
      setError(err.message || 'ONNX 导出失败')
    } finally {
      setBusy('')
    }
  }

  if (forbidden) {
    return (
      <Alert severity="warning">
        <AlertTitle>需要管理员权限</AlertTitle>
        模型管理涉及训练数据、训练作业与模型启用，仅管理员可用。请使用管理员账号登录后再试。
      </Alert>
    )
  }

  return (
    <Box>
      <Alert severity="info" sx={{ mb: 2 }}>
        <AlertTitle>模型管理：数据集 → 训练 → 启用</AlertTitle>
        训练在扫描服务的<b>独立队列</b>中执行（不影响扫描吞吐）；本机为 CPU 训练，样本多时较慢。
        产物登记后会记录文件指纹、数据集指纹、训练参数与评估指标；<b>启用</b>即把全局模型路径切到该产物，
        「切回预训练模型」即回滚。
      </Alert>

      {notice && <Alert severity="success" sx={{ mb: 2 }} onClose={() => setNotice('')}>{notice}</Alert>}
      {error && <Alert severity="error" sx={{ mb: 2 }} onClose={() => setError('')}>{error}</Alert>}

      <Box sx={{ display: 'flex', justifyContent: 'flex-end', mb: 1 }}>
        <Button size="small" startIcon={<RefreshIcon />} onClick={() => refresh()} disabled={loading}>
          刷新
        </Button>
      </Box>

      {loading ? (
        <Box sx={{ display: 'flex', justifyContent: 'center', py: 6 }}><CircularProgress /></Box>
      ) : (
        <Grid container spacing={2}>
          {/* ── 数据集 ── */}
          <Grid item xs={12}>
            <Card sx={{ borderRadius: 2 }}>
              <CardHeader
                title="训练数据集"
                titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }}
                avatar={<CloudUploadIcon sx={{ color: '#2D6BE6' }} />}
                action={
                  <>
                    <input
                      ref={fileInputRef}
                      type="file"
                      accept=".json,.jsonl,.csv"
                      style={{ display: 'none' }}
                      onChange={handleUpload}
                    />
                    <Button
                      size="small"
                      variant="contained"
                      startIcon={<CloudUploadIcon />}
                      disabled={busy === 'upload'}
                      onClick={() => fileInputRef.current?.click()}
                    >
                      {busy === 'upload' ? '上传中…' : '上传数据集'}
                    </Button>
                  </>
                }
              />
              <CardContent sx={{ pt: 0 }}>
                <Typography variant="caption" sx={{ color: 'text.secondary' }}>
                  支持 CSV / JSON / JSONL；标签字段可用 label / is_malicious / malicious / target / class，
                  取值支持 1/0、true/false、malicious/benign 等写法。要求恶意与正常样本同时存在且有效样本 ≥10 条。
                </Typography>
                {datasets.length > 0 && Number(datasets[0].stats?.valid ?? 0) < 200 ? (
                  <Alert severity="warning" sx={{ mt: 1 }}>
                    最新数据集的样本偏少（有效 {Number(datasets[0].stats?.valid ?? 0)} 条）：适合做链路验证。
                    真实效果建议<b>恶意/正常样本各 ≥500 条</b>（数据源可用 PyPI 恶意包清单、npm/GitHub Advisory 等），
                    或改用 GPU 环境训练更大规模数据。
                  </Alert>
                ) : null}
                <TableContainer sx={{ mt: 1 }}>
                  <Table size="small">
                    <TableHead>
                      <TableRow>
                        <TableCell>数据集 ID</TableCell>
                        <TableCell>文件</TableCell>
                        <TableCell align="right">有效 / 恶意 / 正常</TableCell>
                        <TableCell>sha256</TableCell>
                        <TableCell>导入人</TableCell>
                        <TableCell>时间</TableCell>
                      </TableRow>
                    </TableHead>
                    <TableBody>
                      {datasets.length === 0 ? (
                        <TableRow><TableCell colSpan={6}><Typography variant="body2" sx={{ color: 'text.secondary' }}>暂无数据集，请先上传</Typography></TableCell></TableRow>
                      ) : datasets.map((ds) => (
                        <TableRow key={ds.dataset_id} hover>
                          <TableCell sx={{ fontFamily: 'monospace', fontSize: 12 }}>{ds.dataset_id}</TableCell>
                          <TableCell>{ds.filename}</TableCell>
                          <TableCell align="right">
                            {ds.stats?.valid ?? 0} / {ds.stats?.positive ?? 0} / {ds.stats?.negative ?? 0}
                            {ds.stats?.invalid ? <Chip size="small" color="warning" label={`不合格 ${ds.stats.invalid}`} sx={{ ml: 1 }} /> : null}
                          </TableCell>
                          <TableCell sx={{ fontFamily: 'monospace', fontSize: 12 }}>{String(ds.sha256 || '').slice(0, 8)}</TableCell>
                          <TableCell>{ds.created_by}</TableCell>
                          <TableCell>{ds.created_at}</TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </TableContainer>
              </CardContent>
            </Card>
          </Grid>

          {/* ── 训练作业 ── */}
          <Grid item xs={12}>
            <Card sx={{ borderRadius: 2 }}>
              <CardHeader
                title="训练作业"
                titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }}
                avatar={<PlayArrowIcon sx={{ color: '#339900' }} />}
                action={
                  <Button
                    size="small"
                    variant="contained"
                    startIcon={<PlayArrowIcon />}
                    disabled={busy === 'submit' || !datasets.length}
                    onClick={handleSubmit}
                  >
                    {busy === 'submit' ? '提交中…' : '提交训练'}
                  </Button>
                }
              />
              <CardContent sx={{ pt: 0 }}>
                <Grid container spacing={2} sx={{ mb: 1 }}>
                  <Grid item xs={12} sm={4}>
                    <FormControl fullWidth size="small">
                      <InputLabel id="ds-label">数据集</InputLabel>
                      <Select
                        labelId="ds-label"
                        label="数据集"
                        value={form.dataset_id}
                        onChange={(e) => setForm({ ...form, dataset_id: e.target.value })}
                      >
                        {datasets.map((ds) => (
                          <MenuItem key={ds.dataset_id} value={ds.dataset_id}>
                            {ds.dataset_id}（有效 {ds.stats?.valid ?? 0} 条）
                          </MenuItem>
                        ))}
                      </Select>
                    </FormControl>
                  </Grid>
                  {Object.entries(PARAM_LIMITS).map(([key, meta]) => (
                    <Grid item xs={6} sm={2} key={key}>
                      <TextField
                        fullWidth
                        size="small"
                        type="number"
                        label={meta.label}
                        helperText={meta.helper}
                        value={form[key]}
                        onChange={(e) => setForm({ ...form, [key]: e.target.value })}
                        inputProps={{ min: meta.min, max: meta.max, step: meta.step }}
                      />
                    </Grid>
                  ))}
                </Grid>
                <TableContainer>
                  <Table size="small">
                    <TableHead>
                      <TableRow>
                        <TableCell>作业 ID</TableCell>
                        <TableCell>数据集</TableCell>
                        <TableCell>状态</TableCell>
                        <TableCell sx={{ width: 140 }}>进度</TableCell>
                        <TableCell>说明</TableCell>
                        <TableCell>提交人 / 时间</TableCell>
                      </TableRow>
                    </TableHead>
                    <TableBody>
                      {jobs.length === 0 ? (
                        <TableRow><TableCell colSpan={6}><Typography variant="body2" sx={{ color: 'text.secondary' }}>暂无训练作业</Typography></TableCell></TableRow>
                      ) : jobs.slice(0, 8).map((job) => (
                        <TableRow key={job.job_id} hover>
                          <TableCell sx={{ fontFamily: 'monospace', fontSize: 12 }}>{job.job_id}</TableCell>
                          <TableCell sx={{ fontFamily: 'monospace', fontSize: 12 }}>{job.dataset_id}</TableCell>
                          <TableCell>
                            <Chip size="small" color={STATUS_COLOR[job.status] || 'default'} label={STATUS_TEXT[job.status] || job.status} />
                          </TableCell>
                          <TableCell>
                            <LinearProgress
                              variant="determinate"
                              value={Number(job.progress) || 0}
                              color={job.status === 'failed' ? 'error' : 'primary'}
                            />
                          </TableCell>
                          <TableCell sx={{ fontSize: 12 }}>{job.message}</TableCell>
                          <TableCell sx={{ fontSize: 12 }}>{job.created_by}<br />{job.created_at}</TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </TableContainer>
              </CardContent>
            </Card>
          </Grid>

          {/* ── 模型产物 ── */}
          <Grid item xs={12}>
            <Card sx={{ borderRadius: 2 }}>
              <CardHeader
                title="模型产物（启用 / 回滚）"
                titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }}
                avatar={<SmartToyIcon sx={{ color: '#3377FF' }} />}
                action={
                  <Button
                    size="small"
                    startIcon={<RestoreIcon />}
                    disabled={busy === 'restore' || currentModelPath === DEFAULT_MODEL_PATH}
                    onClick={handleRestoreDefault}
                  >
                    切回预训练模型
                  </Button>
                }
              />
              <CardContent sx={{ pt: 0 }}>
                <Typography variant="body2" sx={{ mb: 1 }}>
                  当前在用模型路径：<code>{currentModelPath || '（未设置）'}</code>
                </Typography>
                <TableContainer>
                  <Table size="small">
                    <TableHead>
                      <TableRow>
                        <TableCell>版本</TableCell>
                        <TableCell>评估指标</TableCell>
                        <TableCell align="right">文件 / 体积</TableCell>
                        <TableCell>数据集</TableCell>
                        <TableCell>训练参数</TableCell>
                        <TableCell>操作人 / 时间</TableCell>
                        <TableCell align="right">操作</TableCell>
                      </TableRow>
                    </TableHead>
                    <TableBody>
                      {artifacts.length === 0 ? (
                        <TableRow><TableCell colSpan={7}><Typography variant="body2" sx={{ color: 'text.secondary' }}>暂无模型产物，训练完成后会自动登记</Typography></TableCell></TableRow>
                      ) : artifacts.map((art) => {
                        const active = currentModelPath === art.path
                        const metrics = art.metrics || {}
                        return (
                          <TableRow key={art.version} hover selected={active}>
                            <TableCell sx={{ fontFamily: 'monospace', fontSize: 12 }}>
                              {art.version}
                              {active ? <Chip size="small" color="success" label="在用" sx={{ ml: 1 }} /> : null}
                              {art.onnx ? <Chip size="small" color="info" label={`ONNX ×${art.onnx.files?.length ?? 0}`} sx={{ ml: 1 }} /> : null}
                              {art.quantization && !art.quantization.error ? (
                                <Chip
                                  size="small"
                                  color={art.quantization.disagreements === 0 ? 'success' : 'warning'}
                                  label={`INT8 不一致 ${art.quantization.disagreements}/${art.quantization.samples}`}
                                  sx={{ ml: 1 }}
                                />
                              ) : null}
                            </TableCell>
                            <TableCell sx={{ fontSize: 12 }}>
                              f1 {Number(metrics.f1 ?? 0).toFixed(3)} / acc {Number(metrics.accuracy ?? 0).toFixed(3)}
                              <br />P {Number(metrics.precision ?? 0).toFixed(3)} / R {Number(metrics.recall ?? 0).toFixed(3)}
                            </TableCell>
                            <TableCell align="right" sx={{ fontSize: 12 }}>
                              {art.fingerprint?.file_count ?? 0} 个
                              <br />{formatBytes(art.fingerprint?.total_bytes)}
                            </TableCell>
                            <TableCell sx={{ fontFamily: 'monospace', fontSize: 12 }}>
                              {art.dataset_id}<br />{String(art.dataset_sha256 || '').slice(0, 8)}
                            </TableCell>
                            <TableCell sx={{ fontSize: 12 }}>
                              {Object.entries(art.params || {}).map(([k, v]) => `${k}=${v}`).join(' ')}
                            </TableCell>
                            <TableCell sx={{ fontSize: 12 }}>{art.created_by}<br />{art.created_at}</TableCell>
                            <TableCell align="right">
                              <Button
                                size="small"
                                variant={active ? 'outlined' : 'contained'}
                                disabled={active || busy === 'activate:' + art.version}
                                onClick={() => handleActivate(art.version)}
                              >
                                {active ? '已启用' : busy === 'activate:' + art.version ? '启用中…' : '启用'}
                              </Button>
                              <Button
                                size="small"
                                sx={{ ml: 1 }}
                                disabled={busy === 'onnx:' + art.version}
                                onClick={() => handleExportOnnx(art.version)}
                              >
                                {busy === 'onnx:' + art.version ? '导出中…' : art.onnx ? '重新导出并下载' : '导出并下载'}
                              </Button>
                              <Button
                                size="small"
                                sx={{ ml: 1 }}
                                disabled={busy === 'onnx-int8:' + art.version || !art.onnx}
                                onClick={() => handleExportOnnx(art.version, 'int8')}
                                title="INT8 动态量化：体积更小、CPU 提速；导出后会给出与 FP32 的判定一致性对比"
                              >
                                {busy === 'onnx-int8:' + art.version ? '量化中…' : '导出并下载(INT8)'}
                              </Button>
                            </TableCell>
                          </TableRow>
                        )
                      })}
                    </TableBody>
                  </Table>
                </TableContainer>
              </CardContent>
            </Card>
          </Grid>
        </Grid>
      )}
    </Box>
  )
}