import React, { useCallback, useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import CircularProgress from '@mui/material/CircularProgress'
import Typography from '@mui/material/Typography'
import Chip from '@mui/material/Chip'
import Alert from '@mui/material/Alert'
import Dialog from '@mui/material/Dialog'
import DialogTitle from '@mui/material/DialogTitle'
import DialogContent from '@mui/material/DialogContent'
import DialogActions from '@mui/material/DialogActions'
import TextField from '@mui/material/TextField'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import { PageHeader, SectionCard, ErrorBanner, StatusTag } from '../../components/ui'
import { TOOL_INVENTORY } from '../../constants/toolInventory'
import useCapabilities from '../../hooks/useCapabilities'
import { usePermissions } from '../../hooks/usePermissions'
import {
  fetchCopilotSkills,
  fetchCopilotSkill,
  createCopilotSkill,
  updateCopilotSkill,
  deleteCopilotSkill,
  uploadCopilotSkill,
  SKILL_MD_TEMPLATE,
} from '../../api/skills'

/**
 * 技能页：Copilot 内置工具 + 检测引擎 + Copilot 技能包管理（2026-12-19 补 UI）。
 *
 * 技能包列表/详情对所有登录用户可见；创建/编辑/删除/上传仅 ADMIN（后端 AdminGuard）。
 * 技能包是文件目录（<skills-dir>/<name>/SKILL.md + scripts/refs 附件），宿主卷持久化。
 */
export default function SkillsPage() {
  const navigate = useNavigate()
  const { caps, loading, error, reload } = useCapabilities()
  const { isAdmin } = usePermissions()

  const engineItems = TOOL_INVENTORY.filter((t) => t.kind === 'engine' || t.kind === 'detector')

  const [skills, setSkills] = useState([])
  const [skillsLoading, setSkillsLoading] = useState(true)
  const [skillsError, setSkillsError] = useState('')
  const [notice, setNotice] = useState('')
  const [noticeSeverity, setNoticeSeverity] = useState('success')

  // 编辑/新建对话框
  const [editorOpen, setEditorOpen] = useState(false)
  const [editorMode, setEditorMode] = useState('create') // create | edit
  const [editorName, setEditorName] = useState('')
  const [editorMd, setEditorMd] = useState('')
  const [editorFiles, setEditorFiles] = useState([]) // 现有附件路径（编辑时保留）
  const [saving, setSaving] = useState(false)
  const [editorError, setEditorError] = useState('')

  const loadSkills = useCallback(() => {
    setSkillsLoading(true)
    setSkillsError('')
    fetchCopilotSkills()
      .then((data) => setSkills(Array.isArray(data?.items) ? data.items : []))
      .catch((err) => setSkillsError(err.message || '技能列表加载失败'))
      .finally(() => setSkillsLoading(false))
  }, [])

  useEffect(() => {
    loadSkills()
  }, [loadSkills])

  const openCreate = () => {
    setEditorMode('create')
    setEditorName('')
    setEditorMd(SKILL_MD_TEMPLATE)
    setEditorFiles([])
    setEditorError('')
    setEditorOpen(true)
  }

  const openEdit = async (name) => {
    setEditorMode('edit')
    setEditorName(name)
    setEditorMd('')
    setEditorFiles([])
    setEditorError('')
    setEditorOpen(true)
    try {
      const detail = await fetchCopilotSkill(name)
      setEditorMd(detail?.skillMd || '')
      setEditorFiles(Array.isArray(detail?.files) ? detail.files : [])
    } catch (err) {
      setEditorError(err.message || '技能详情加载失败')
    }
  }

  const handleSave = async () => {
    const name = editorName.trim()
    if (!name) {
      setEditorError('技能名不能为空（[a-z0-9-]+）')
      return
    }
    if (!editorMd.trim()) {
      setEditorError('SKILL.md 内容不能为空')
      return
    }
    setSaving(true)
    setEditorError('')
    try {
      if (editorMode === 'create') {
        await createCopilotSkill({ name, skillMd: editorMd, files: [] })
        setNotice(`技能已创建：${name}`)
      } else {
        await updateCopilotSkill(name, { name, skillMd: editorMd, files: [] })
        setNotice(`技能已更新：${name}`)
      }
      setEditorOpen(false)
      setNoticeSeverity('success')
      loadSkills()
    } catch (err) {
      setEditorError(err.message || '保存技能失败')
    } finally {
      setSaving(false)
    }
  }

  const handleDelete = async (name) => {
    setNoticeSeverity('success')
    try {
      await deleteCopilotSkill(name)
      setNotice(`技能已删除：${name}`)
      loadSkills()
    } catch (err) {
      setNoticeError(err.message || '删除技能失败')
    }
  }

  const setNoticeError = (msg) => {
    setNoticeSeverity('error')
    setNotice(msg)
  }

  const [uploading, setUploading] = useState(false)
  const handleUpload = async (event) => {
    const files = Array.from(event.target.files || [])
    event.target.value = ''
    if (files.length === 0) return
    const skillMdFile = files.find((f) => f.name.toLowerCase() === 'skill.md')
    if (!skillMdFile) {
      setNoticeError('上传技能包必须包含 SKILL.md 文件')
      return
    }
    setUploading(true)
    try {
      const form = new FormData()
      form.append('SKILL.md', skillMdFile)
      for (const f of files) {
        if (f !== skillMdFile) form.append('files', f)
      }
      const created = await uploadCopilotSkill(form)
      setNoticeSeverity('success')
      setNotice(`技能包已上传：${created?.name || ''}`)
      loadSkills()
    } catch (err) {
      setNoticeError(err.message || '上传技能包失败')
    } finally {
      setUploading(false)
    }
  }

  return (
    <Box>
      <Button startIcon={<ArrowBackIcon />} onClick={() => navigate('/capabilities')} sx={{ textTransform: 'none', mb: 1, color: 'text.secondary' }}>
        返回能力中心
      </Button>
      <PageHeader
        title="技能"
        description="平台的可执行能力：智能体工具 + 检测引擎 + Copilot 技能包"
      />
      <ErrorBanner error={error} onRetry={reload} />
      {notice && (
        <Alert severity={noticeSeverity} sx={{ mb: 2 }} onClose={() => setNotice('')}
          data-testid="skills-notice">
          {notice}
        </Alert>
      )}

      {/* Copilot 技能包（2026-12-19 管理 UI：列表/新建/编辑/删除/上传） */}
      <SectionCard
        title="Copilot 技能包"
        description={`智能体按需加载的技能说明与脚本，共 ${skills.length} 个`}
        extra={(
          <Box sx={{ display: 'flex', gap: 1 }}>
            {isAdmin && (
              <>
                <Button size="small" variant="contained" onClick={openCreate}
                  data-testid="skills-create">
                  新建技能
                </Button>
                <Button size="small" variant="outlined" component="label" disabled={uploading}
                  data-testid="skills-upload">
                  {uploading ? '上传中…' : '上传技能包'}
                  <input type="file" hidden multiple
                    data-testid="skills-upload-input" onChange={handleUpload} />
                </Button>
              </>
            )}
          </Box>
        )}
      >
        {skillsLoading ? (
          <Box sx={{ display: 'flex', justifyContent: 'center', py: 3 }}><CircularProgress size={24} /></Box>
        ) : skillsError ? (
          <Alert severity="error" data-testid="skills-error">{skillsError}</Alert>
        ) : skills.length === 0 ? (
          <Typography variant="body2" color="text.secondary" data-testid="skills-empty">
            暂无技能包
          </Typography>
        ) : (
          <Box data-testid="skills-list">
            {skills.map((s) => (
              <Box
                key={s.name}
                data-testid={`skill-row-${s.name}`}
                sx={{
                  display: 'flex', alignItems: 'flex-start', gap: 1.5, py: 1.25,
                  borderBottom: '1px solid', borderColor: 'divider',
                  '&:last-of-type': { borderBottom: 'none' },
                }}
              >
                <Box sx={{ flex: 1, minWidth: 0 }}>
                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
                    <Typography variant="body2" sx={{ fontWeight: 600 }}>{s.name}</Typography>
                    {s.valid === false && (
                      <Chip label="包不合法" size="small" color="error" variant="outlined" />
                    )}
                    <Typography variant="caption" color="text.secondary">
                      文件 {s.fileCount ?? 0} · 脚本 {s.scriptCount ?? 0}
                    </Typography>
                  </Box>
                  <Typography variant="body2" color="text.secondary" sx={{ mt: 0.25 }}>
                    {s.description || '（无描述）'}
                  </Typography>
                </Box>
                {isAdmin && (
                  <Box sx={{ display: 'flex', gap: 0.5, flexShrink: 0 }}>
                    <Button size="small" onClick={() => openEdit(s.name)}
                      data-testid={`skill-edit-${s.name}`}>编辑</Button>
                    <Button size="small" color="error" onClick={() => handleDelete(s.name)}
                      data-testid={`skill-delete-${s.name}`}>删除</Button>
                  </Box>
                )}
              </Box>
            ))}
          </Box>
        )}
      </SectionCard>

      <Dialog open={editorOpen} onClose={() => setEditorOpen(false)} maxWidth="md" fullWidth>
        <DialogTitle>{editorMode === 'create' ? '新建技能' : `编辑技能：${editorName}`}</DialogTitle>
        <DialogContent dividers>
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.5, pt: 1 }}>
            <TextField
              label="技能名（[a-z0-9-]+，与 SKILL.md front matter 的 name 一致）"
              size="small"
              value={editorName}
              onChange={(e) => setEditorName(e.target.value)}
              disabled={editorMode === 'edit'}
              inputProps={{ 'data-testid': 'skill-editor-name' }}
            />
            <TextField
              label="SKILL.md 全文（含 YAML front matter：name / description）"
              multiline
              minRows={14}
              value={editorMd}
              onChange={(e) => setEditorMd(e.target.value)}
              inputProps={{ 'data-testid': 'skill-editor-md' }}
            />
            {editorFiles.length > 0 && (
              <Typography variant="caption" color="text.secondary">
                现有附件（保存会保留）：{editorFiles.join('、')}
              </Typography>
            )}
            {editorError && (
              <Alert severity="error" data-testid="skill-editor-error">{editorError}</Alert>
            )}
          </Box>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setEditorOpen(false)} disabled={saving}>取消</Button>
          <Button variant="contained" onClick={handleSave} disabled={saving}
            data-testid="skill-editor-save">
            {saving ? '保存中…' : '保存'}
          </Button>
        </DialogActions>
      </Dialog>

      {loading ? (
        <Box sx={{ display: 'flex', justifyContent: 'center', py: 6 }}><CircularProgress /></Box>
      ) : (
        <>
          <SectionCard
            title="智能体工具"
            description={`Copilot 可调用的平台查询工具，共 ${caps?.skills?.copilotTools?.length ?? 0} 个`}
            sx={{ mt: 2 }}
          >
            <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 1 }}>
              {(caps?.skills?.copilotTools || []).map((name) => (
                <Chip key={name} label={name} variant="outlined" size="small" sx={{ fontWeight: 500 }} />
              ))}
            </Box>
          </SectionCard>

          <SectionCard
            title="检测引擎"
            description={`共 ${engineItems.length} 项 · 点击进入工具详情`}
            sx={{ mt: 2 }}
          >
            <Box sx={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(200px, 1fr))', gap: 1.5 }}>
              {engineItems.map((t) => (
                <Box
                  key={t.key}
                  onClick={() => t.nav && navigate(t.nav)}
                  sx={{
                    p: 1.5, border: '1px solid', borderColor: 'var(--os-border)', borderRadius: 2,
                    cursor: t.nav ? 'pointer' : 'default',
                    '&:hover': t.nav ? { bgcolor: 'var(--os-fill-0)' } : {},
                  }}
                >
                  <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <Typography variant="body2" sx={{ fontWeight: 600 }}>{t.name}</Typography>
                    <StatusTag status={t.status} label={t.status === 'ready' ? '已就绪' : t.status} size="small" />
                  </Box>
                </Box>
              ))}
            </Box>
            <Button size="small" sx={{ mt: 2, textTransform: 'none' }} onClick={() => navigate('/tools')}>
              工具与引擎总览 →
            </Button>
          </SectionCard>
        </>
      )}
    </Box>
  )
}
