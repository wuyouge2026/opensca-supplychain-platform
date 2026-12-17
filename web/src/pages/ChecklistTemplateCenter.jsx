import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import Alert from '@mui/material/Alert'
import AlertTitle from '@mui/material/AlertTitle'
import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Chip from '@mui/material/Chip'
import CircularProgress from '@mui/material/CircularProgress'
import Divider from '@mui/material/Divider'
import Grid from '@mui/material/Grid'
import Link from '@mui/material/Link'
import Stack from '@mui/material/Stack'
import Step from '@mui/material/Step'
import StepLabel from '@mui/material/StepLabel'
import Stepper from '@mui/material/Stepper'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import TextField from '@mui/material/TextField'
import Tooltip from '@mui/material/Tooltip'
import Typography from '@mui/material/Typography'
import {
  commitChecklistTemplate,
  fetchChecklistTemplates,
  previewChecklistTemplate,
  releaseChecklistVersion,
} from '../api/client'
import { usePermissions } from '../hooks/usePermissions'

/**
 * 检查表模板中心：上传 → 解析预览 → 确认入库 → 发布版本。
 *
 * 这是"检查表导入"的界面入口。三步的边界刻意与后端接口一一对应：
 *  - **预览不落库**：只解析并把原件放到对象存储，页面上先把"要入库什么"摊开给管理员看；
 *  - **入库**：用 preview 返回的载荷提交（服务端已校验过绑定表，`bindingProblems` 非空时预览就会失败）；
 *  - **发布**：只有 RELEASED 版本能建评估作业，因此把发布放在同一页，避免"导入完就卡住"。
 */
const STEPS = ['上传检查表', '核对解析结果', '入库并发布版本']

/** 术语替换命中：按次数降序，只展示前若干条（全量在返回值里）。 */
function substitutionRows(substitutions = []) {
  return [...substitutions].sort((left, right) => right.count - left.count).slice(0, 8)
}

/** 模块分布：对象 → 数组，按模块号排序（A1..C5）。 */
function moduleRows(modules = {}) {
  return Object.entries(modules)
    .sort(([left], [right]) => left.localeCompare(right, 'en'))
    .map(([name, count]) => ({ name, count }))
}

export default function ChecklistTemplateCenter() {
  const fileRef = useRef(null)
  // 导入预览不入库（preview 端点无注解），但入库/发布挂 checklist:manage（后端同码）：
  // 没权限时禁用「确认入库」与「发布该版本」，并说明原因——不再让人点了 403
  const { has } = usePermissions()
  const canManageChecklist = has('checklist:manage')
  const [active, setActive] = useState(0)
  const [file, setFile] = useState(null)
  const [preview, setPreview] = useState(null)
  const [committed, setCommitted] = useState(null)
  const [released, setReleased] = useState(null)
  const [templates, setTemplates] = useState([])
  const [templatesError, setTemplatesError] = useState('')
  const [templateCode, setTemplateCode] = useState('SUPPLY-CHAIN-CHECKLIST')
  const [templateName, setTemplateName] = useState('供应链安全检查表')
  // 这张检查表本身是通用的，不预设任何领域；只有确实要按行业分版时才填（仅展示用，不参与判定）
  const [domainLabel, setDomainLabel] = useState('')
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')

  const modules = useMemo(() => moduleRows(preview?.moduleCounts), [preview])
  const bound = useMemo(() => Object.entries(preview?.autoBound || {}), [preview])

  /** 已有模板与最新版本（列表接口已带 latestVersion，不必再去拉详情）。 */
  const loadTemplates = useCallback(async () => {
    try {
      const data = await fetchChecklistTemplates()
      setTemplates(Array.isArray(data) ? data : [])
      setTemplatesError('')
    } catch (err) {
      setTemplates([])
      setTemplatesError(err?.response?.data?.message || err?.message || '模板列表加载失败')
    }
  }, [])

  // 进页就拉一次；入库/发布后也重拉（见 doCommit / doRelease），保证看到的是最新版本
  useEffect(() => {
    loadTemplates()
  }, [loadTemplates])

  const onPick = useCallback((event) => {
    const picked = event.target.files && event.target.files[0]
    setFile(picked || null)
    setPreview(null)
    setCommitted(null)
    setReleased(null)
    setError('')
    setActive(picked ? 0 : 0)
  }, [])

  /** 第 1 步：解析预览（不落库）。 */
  const doPreview = useCallback(async () => {
    if (!file) {
      setError('请先选择检查表 docx 文件')
      return
    }
    setBusy('preview')
    setError('')
    try {
      const data = await previewChecklistTemplate(file)
      setPreview(data)
      setActive(1)
    } catch (err) {
      // 解析被拒（文件不合法 / 绑定校验未通过）时后端会给出可读原因，原样展示
      setError(err?.response?.data?.message || err?.message || '解析失败')
    } finally {
      setBusy('')
    }
  }, [file])

  /** 第 2 步：确认入库。 */
  const doCommit = useCallback(async () => {
    if (!preview) {
      setError('请先解析检查表')
      return
    }
    setBusy('commit')
    setError('')
    try {
      const data = await commitChecklistTemplate({
        templateCode,
        templateName,
        domainLabel,
        objectKey: preview.objectKey,
        checksum: preview.checksum,
        versionNote: `上传文件：${file?.name || ''}`,
        sections: preview.sections,
        items: preview.items,
      })
      setCommitted(data)
      setActive(2)
      loadTemplates()
    } catch (err) {
      setError(err?.response?.data?.message || err?.message || '入库失败')
    } finally {
      setBusy('')
    }
  }, [preview, templateCode, templateName, domainLabel, file, loadTemplates])

  /** 第 3 步：发布版本（发布后才能建评估作业）。 */
  const doRelease = useCallback(async () => {
    if (!committed?.versionId) {
      setError('还没有可发布的版本')
      return
    }
    setBusy('release')
    setError('')
    try {
      setReleased(await releaseChecklistVersion(committed.versionId))
      loadTemplates()
    } catch (err) {
      setError(err?.response?.data?.message || err?.message || '发布失败')
    } finally {
      setBusy('')
    }
  }, [committed, loadTemplates])

  return (
    <Box>
      <Typography variant="h5" sx={{ fontWeight: 700, mb: 0.5 }}>
        检查表模板中心
      </Typography>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
        上传检查表 → 核对条款/术语替换/自动回填绑定 → 入库 → 发布版本。发布后才能基于该版本建评估作业。
      </Typography>

      <Card sx={{ borderRadius: 2, mb: 2 }}>
        <CardContent>
          <Stack direction="row" spacing={1} alignItems="center" sx={{ mb: 1 }}>
            <Typography variant="subtitle1" sx={{ fontWeight: 600 }}>
              已有模板与版本
            </Typography>
            <Button size="small" onClick={loadTemplates}>
              刷新
            </Button>
          </Stack>
          {templatesError ? (
            <Alert severity="warning" sx={{ mb: 1 }}>
              {templatesError}
            </Alert>
          ) : null}
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>模板</TableCell>
                <TableCell>领域</TableCell>
                <TableCell>最新版本</TableCell>
                <TableCell>条款</TableCell>
                <TableCell>版本状态</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {templates.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={5}>
                    <Typography variant="body2" color="text.secondary">
                      暂无模板——用下面的向导导入一份检查表。
                    </Typography>
                  </TableCell>
                </TableRow>
              ) : (
                templates.map((template) => {
                  const version = template.latestVersion
                  return (
                    <TableRow key={template.templateId} hover>
                      <TableCell>
                        <Typography variant="body2" sx={{ fontWeight: 600 }}>
                          {template.name}
                        </Typography>
                        <Typography variant="caption" color="text.secondary">
                          {template.code}
                        </Typography>
                      </TableCell>
                      <TableCell>{template.domainLabel || '—'}</TableCell>
                      <TableCell>
                        {version ? `v${version.versionNo}（版本 #${version.versionId}）` : '未建版本'}
                      </TableCell>
                      <TableCell>{version ? `${version.itemCount} 条` : '—'}</TableCell>
                      <TableCell>
                        {version ? (
                          <Chip
                            size="small"
                            variant="outlined"
                            color={version.status === 'RELEASED' ? 'success' : 'default'}
                            label={version.status}
                          />
                        ) : (
                          '—'
                        )}
                        {version?.releasedBy ? (
                          <Typography variant="caption" color="text.secondary" sx={{ ml: 1 }}>
                            发布人 {version.releasedBy}
                          </Typography>
                        ) : null}
                      </TableCell>
                    </TableRow>
                  )
                })
              )}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      <Card sx={{ borderRadius: 2, mb: 2 }}>
        <CardContent>
          <Stepper activeStep={active} alternativeLabel sx={{ mb: 2 }}>
            {STEPS.map((label) => (
              <Step key={label}>
                <StepLabel>{label}</StepLabel>
              </Step>
            ))}
          </Stepper>

          {error ? (
            <Alert severity="error" sx={{ mb: 2 }}>
              <AlertTitle>没能继续</AlertTitle>
              {error}
            </Alert>
          ) : null}

          <Grid container spacing={2} alignItems="center">
            <Grid item>
              <input
                ref={fileRef}
                type="file"
                accept=".docx,application/vnd.openxmlformats-officedocument.wordprocessingml.document"
                hidden
                onChange={onPick}
              />
              <Button variant="outlined" onClick={() => fileRef.current && fileRef.current.click()}>
                选择检查表（.docx）
              </Button>
            </Grid>
            <Grid item xs>
              <Typography variant="body2" color="text.secondary">
                {file ? `已选：${file.name}（${Math.round(file.size / 1024)} KB）` : '未选择文件'}
              </Typography>
            </Grid>
            <Grid item>
              <Button variant="contained" disabled={!file || busy === 'preview'} onClick={doPreview}>
                {busy === 'preview' ? <CircularProgress size={18} /> : '解析预览'}
              </Button>
            </Grid>
          </Grid>
        </CardContent>
      </Card>

      {preview ? (
        <Card sx={{ borderRadius: 2, mb: 2 }}>
          <CardContent>
            <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 1 }}>
              解析结果（预览不落库）
            </Typography>

            <Stack direction="row" spacing={1} flexWrap="wrap" sx={{ mb: 1.5 }}>
              <Chip color="primary" label={`条款 ${preview.itemCount} 条`} />
              <Chip label={`分组 ${preview.sections?.length || 0} 个`} />
              <Chip label={`checksum ${preview.checksum}`} />
              <Chip
                color="secondary"
                label={preview.autoRulesStatus || '绑定表状态未知'}
              />
              <Chip
                color={bound.length ? 'success' : 'default'}
                label={`自动回填绑定 ${bound.length} 条`}
              />
              {preview.bindingProblems?.length ? (
                <Chip color="error" label={`绑定校验问题 ${preview.bindingProblems.length} 项`} />
              ) : (
                <Chip color="success" variant="outlined" label="绑定校验通过" />
              )}
            </Stack>

            <Grid container spacing={2}>
              <Grid item xs={12} md={5}>
                <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                  模块分布
                </Typography>
                <Table size="small">
                  <TableBody>
                    {modules.map((row) => (
                      <TableRow key={row.name}>
                        <TableCell>{row.name}</TableCell>
                        <TableCell align="right">{row.count} 条</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </Grid>

              <Grid item xs={12} md={7}>
                <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                  术语替换命中（去领域化）
                </Typography>
                {substitutionRows(preview.substitutions).length ? (
                  <Table size="small">
                    <TableHead>
                      <TableRow>
                        <TableCell>原文</TableCell>
                        <TableCell>替换为</TableCell>
                        <TableCell align="right">次数</TableCell>
                      </TableRow>
                    </TableHead>
                    <TableBody>
                      {substitutionRows(preview.substitutions).map((row) => (
                        <TableRow key={row.pattern}>
                          <TableCell>{row.pattern}</TableCell>
                          <TableCell>{row.replacement}</TableCell>
                          <TableCell align="right">{row.count}</TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                ) : (
                  <Typography variant="body2" color="text.secondary">
                    本次没有命中替换规则
                  </Typography>
                )}

                <Typography variant="subtitle2" sx={{ fontWeight: 600, mt: 2 }}>
                  自动回填绑定（机器可判定的条款）
                </Typography>
                <Typography variant="body2" color="text.secondary">
                  {bound.length
                    ? bound.map(([itemNo, rule]) => `${itemNo}→${rule}`).join('、')
                    : '没有任何条款绑定规则（全部需人工判定）'}
                </Typography>
                {preview.unboundRules?.length ? (
                  <Typography variant="caption" color="text.secondary">
                    注册表里未被绑定的规则：{preview.unboundRules.join('、')}
                  </Typography>
                ) : null}
              </Grid>
            </Grid>

            {preview.warnings?.length ? (
              <Alert severity="warning" sx={{ mt: 2 }}>
                <AlertTitle>导入提示（{preview.warnings.length} 条）</AlertTitle>
                <Box component="ul" sx={{ pl: 2, m: 0 }}>
                  {preview.warnings.slice(0, 6).map((text) => (
                    <li key={text}>
                      <Typography variant="body2">{text}</Typography>
                    </li>
                  ))}
                </Box>
              </Alert>
            ) : null}

            <Divider sx={{ my: 2 }} />

            <Grid container spacing={2} alignItems="center">
              <Grid item xs={12} sm={4}>
                <TextField
                  fullWidth
                  size="small"
                  label="模板编码（租户内唯一）"
                  value={templateCode}
                  onChange={(event) => setTemplateCode(event.target.value)}
                />
              </Grid>
              <Grid item xs={12} sm={4}>
                <TextField
                  fullWidth
                  size="small"
                  label="模板名称"
                  value={templateName}
                  onChange={(event) => setTemplateName(event.target.value)}
                />
              </Grid>
              <Grid item xs={12} sm={2}>
                <TextField
                  fullWidth
                  size="small"
                  label="领域标签"
                  placeholder="通用（可留空）"
                  value={domainLabel}
                  onChange={(event) => setDomainLabel(event.target.value)}
                />
              </Grid>
              <Grid item xs={12} sm={2}>
                <Tooltip title={canManageChecklist ? '' : '当前账号没有「检查表管理」权限（checklist:manage）'}>
                  <span>
                    <Button
                      fullWidth
                      variant="contained"
                      disabled={busy === 'commit' || !templateCode || !canManageChecklist}
                      onClick={doCommit}
                    >
                      {busy === 'commit' ? <CircularProgress size={18} /> : '确认入库'}
                    </Button>
                  </span>
                </Tooltip>
              </Grid>
            </Grid>
          </CardContent>
        </Card>
      ) : null}

      {committed ? (
        <Card sx={{ borderRadius: 2 }}>
          <CardContent>
            <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 1 }}>
              入库结果
            </Typography>
            <Stack direction="row" spacing={1} flexWrap="wrap" sx={{ mb: 1 }}>
              <Chip label={`模板 #${committed.templateId}`} />
              <Chip label={`版本 #${committed.versionId}（v${committed.versionNo}）`} />
              <Chip color="primary" label={`条款 ${committed.itemCount} 条`} />
              <Chip label={`分组 ${committed.sectionCount} 个`} />
              <Chip color="success" label={`自动回填绑定 ${committed.boundCount} 条`} />
              {committed.idempotent ? <Chip color="info" label="幂等命中（复用既有版本）" /> : null}
              {released ? <Chip color="success" label={`版本状态 ${released.status}`} /> : null}
            </Stack>

            {committed.boundCount === 0 ? (
              <Alert severity="warning" sx={{ mb: 1 }}>
                没有任何条款绑定自动回填规则——请确认导入映射的 <code>auto_rules</code> 段是否匹配本检查表。
              </Alert>
            ) : null}

            <Stack direction="row" spacing={1} alignItems="center">
              <Tooltip title={canManageChecklist ? '' : '当前账号没有「检查表管理」权限（checklist:manage）'}>
                <span>
                  <Button
                    variant="contained"
                    color="secondary"
                    disabled={busy === 'release' || Boolean(released) || committed.idempotent || !canManageChecklist}
                    onClick={doRelease}
                  >
                    {busy === 'release' ? <CircularProgress size={18} /> : '发布该版本'}
                  </Button>
                </span>
              </Tooltip>
              {!canManageChecklist ? (
                <Typography variant="caption" color="text.secondary">
                  当前账号没有「检查表管理」权限（checklist:manage），发布请联系管理员授予
                </Typography>
              ) : (
                <Typography variant="body2" color="text.secondary">
                  {released
                    ? '已发布——可以去建评估作业了（检查表评估作业接口）。'
                    : committed.idempotent
                      ? '该版本此前已入库，发布状态请以接口返回为准。'
                      : '未发布前不能基于此版本建作业。'}
                </Typography>
              )}
            </Stack>
          </CardContent>
        </Card>
      ) : null}

      <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mt: 2 }}>
        说明：预览不会写任何库表；入库会写模板/版本/分组/条款（含 <code>auto_rule_code</code>）。
        相关接口见 <Link href="/api-docs" underline="hover">接口文档</Link>。
      </Typography>
    </Box>
  )
}