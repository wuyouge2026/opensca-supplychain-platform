import React, { useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import Box from '@mui/material/Box'
import Chip from '@mui/material/Chip'
import Button from '@mui/material/Button'
import CircularProgress from '@mui/material/CircularProgress'
import Typography from '@mui/material/Typography'
import Grid from '@mui/material/Grid'
import Alert from '@mui/material/Alert'
import Dialog from '@mui/material/Dialog'
import DialogTitle from '@mui/material/DialogTitle'
import DialogContent from '@mui/material/DialogContent'
import DialogActions from '@mui/material/DialogActions'
import TextField from '@mui/material/TextField'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import { PageHeader, SectionCard, StatGrid, KeyValueList, ErrorBanner } from '../../components/ui'
import useCapabilities from '../../hooks/useCapabilities'
import {
  collectIntel, collectIntelStatus, getIntelSources,
  getCopilotKnowledge, updateCopilotKnowledge, restoreCopilotKnowledge,
} from '../../api/client'

/** 知识资产页：漏洞情报 / 许可策略 / 检查表模板 / Copilot 知识库（知识域）。 */
export default function KnowledgePage() {
  const navigate = useNavigate()
  const { caps, loading, error, reload } = useCapabilities()
  const k = caps?.knowledge

  // ── 情报库手动采集（2026-12-13）──
  // 采集在扫描服务侧同步执行、耗时不可控，因此接口只「触发」，这里轮询状态。
  const [collecting, setCollecting] = useState(false)
  const [collectError, setCollectError] = useState('')
  const [collectNotice, setCollectNotice] = useState('')
  // 情报源清单（含国内源启用状态）：用户看不到清单就不知道"为什么没有国内情报"
  const [sources, setSources] = useState([])
  const pollRef = useRef(null)

  const stopPolling = () => {
    if (pollRef.current) {
      window.clearInterval(pollRef.current)
      pollRef.current = null
    }
  }

  // 组件卸载时停掉轮询，避免定时器泄漏到已卸载页面
  useEffect(() => stopPolling, [])

  useEffect(() => {
    let cancelled = false
    getIntelSources()
      .then((data) => {
        if (!cancelled) setSources(Array.isArray(data?.sources) ? data.sources : [])
      })
      // 非管理员会 403：源清单是管理信息，静默不展示即可
      .catch(() => {})
    return () => { cancelled = true }
  }, [])

  const finishCollect = (message, isError) => {
    stopPolling()
    setCollecting(false)
    if (isError) setCollectError(message)
    else setCollectNotice(message)
    reload()
  }

  const triggerCollect = async () => {
    setCollectError('')
    setCollectNotice('')
    try {
      await collectIntel()
      setCollecting(true)
      setCollectNotice('已触发采集，正在等待扫描服务返回结果…')
      let rounds = 0
      pollRef.current = window.setInterval(async () => {
        rounds += 1
        try {
          const status = await collectIntelStatus()
          if (!status?.running) {
            const ok = status?.ok !== false
            const result = status?.result || {}
            const detail = ok
              ? `新增漏洞 ${result.new_vulns ?? 0} 个，生成风险 ${result.findings_created ?? 0} 条`
              : `采集失败：${status?.error || '未知原因'}`
            finishCollect(ok ? `采集完成（${detail}）` : detail, !ok)
          } else if (rounds >= 100) {
            // 5 分钟仍未结束：停止轮询但保留提示（后台可能仍在跑）
            finishCollect('采集仍在进行，可稍后刷新查看最后采集时间', false)
          }
        } catch (err) {
          finishCollect(err.message || '查询采集状态失败', true)
        }
      }, 3000)
    } catch (err) {
      // 409：已有采集在跑；其他错误原样展示
      setCollectError(err.message || '触发采集失败（需管理员权限）')
    }
  }

  // ── 知识库在线编辑（2026-12-13）──
  const [knowledge, setKnowledge] = useState(null)
  const [editorOpen, setEditorOpen] = useState(false)
  const [draft, setDraft] = useState('')
  const [saving, setSaving] = useState(false)
  const [saveError, setSaveError] = useState('')
  const [saveNotice, setSaveNotice] = useState('')

  // 采集型源才会让情报条目增长；query/enrich 型（OSV/EPSS/KEV）不产生新增，
  // 不区分会让用户误以为"采集没生效"
  const collectingCount = sources.filter(
    (s) => s.enabled && (s.role ?? 'collect') === 'collect').length

  const sourceChipLabel = (source) => {
    const base = source.name || source.id
    if (!source.enabled) return `${base}（未启用）`
    if (source.role === 'query') return `${base}（按需查询）`
    if (source.role === 'enrich') return `${base}（仅富化）`
    return base
  }

  const knowledgeSourceLabel = (source) => {
    if (source === 'db') return '在线编辑版'
    if (source === 'packaged') return '内置默认版'
    return '—'
  }

  const openEditor = async () => {
    setSaveError('')
    setSaveNotice('')
    setEditorOpen(true)
    try {
      const data = await getCopilotKnowledge()
      setKnowledge(data)
      setDraft(data?.content || '')
    } catch (err) {
      setSaveError(err.message || '读取知识库失败（需管理员权限）')
    }
  }

  const submitKnowledge = async () => {
    setSaving(true)
    setSaveError('')
    setSaveNotice('')
    try {
      const saved = await updateCopilotKnowledge(draft)
      setKnowledge((prev) => ({ ...prev, ...saved }))
      setSaveNotice(`已保存，版本 ${saved?.version || '—'}，即刻生效（无需重启）`)
      await reload()
    } catch (err) {
      // 后端的校验失败原因直接展示：内容超长/缺 version 行/改了内容没改版本
      setSaveError(err.message || '保存失败')
    } finally {
      setSaving(false)
    }
  }

  const restoreKnowledge = async () => {
    setSaving(true)
    setSaveError('')
    try {
      const restored = await restoreCopilotKnowledge()
      setKnowledge((prev) => ({ ...prev, ...restored }))
      const data = await getCopilotKnowledge()
      setKnowledge(data)
      setDraft(data?.content || '')
      setSaveNotice(`已恢复内置默认版（版本 ${restored?.version || '—'}）`)
      await reload()
    } catch (err) {
      setSaveError(err.message || '恢复失败')
    } finally {
      setSaving(false)
    }
  }

  return (
    <Box>
      <Button startIcon={<ArrowBackIcon />} onClick={() => navigate('/capabilities')} sx={{ textTransform: 'none', mb: 1, color: 'text.secondary' }}>
        返回能力中心
      </Button>
      <PageHeader
        title="知识资产"
        description="驱动检测与评估的知识来源：漏洞情报、许可策略、检查表模板、助手知识库"
      />
      <ErrorBanner error={error} onRetry={reload} />
      {loading ? (
        <Box sx={{ display: 'flex', justifyContent: 'center', py: 6 }}><CircularProgress /></Box>
      ) : (
        <>
          <StatGrid columns={4} metrics={[
            {
              id: 'intel',
              label: '已知漏洞（去重）',
              // 显示上限，让人知道这个数字是"已记录的去重数"而不是漏洞库总量
              value: k?.intelVulnCount == null
                ? '—'
                : `${k.intelVulnCount}${k?.intelKnownIdsLimit ? ` / ${k.intelKnownIdsLimit}` : ''}`,
            },
            { id: 'license', label: '许可策略', value: k?.licensePolicyCount ?? '—' },
            { id: 'template', label: '检查表模板', value: k?.checklistTemplateCount ?? '—' },
            { id: 'kbver', label: '助手知识库版本', value: k?.copilotKnowledgeVersion || '—' },
          ]} />

          <Grid container spacing={2} sx={{ mt: 1 }}>
            <Grid item xs={12} md={6}>
              <SectionCard
                title="漏洞情报库"
                description="每日自动采集 CVE 预警，扫描时用于风险匹配"
                extra={(
                  <Button
                    size="small"
                    variant="outlined"
                    disabled={collecting}
                    onClick={triggerCollect}
                    sx={{ textTransform: 'none' }}
                  >
                    {collecting ? '采集中…' : '立即采集'}
                  </Button>
                )}
              >
                <KeyValueList items={[
                  { label: '最后采集时间', value: (k?.intelLastCollect || '—').slice(0, 19).replace('T', ' ') },
                  { label: '漏洞条目', value: k?.intelVulnCount ?? '—' },
                ]} />
                <Typography variant="caption" sx={{ color: 'text.secondary', display: 'block', mt: 1 }}>
                  状态由扫描服务每日报送；也可手动触发现采（管理员）。
                </Typography>
                {collectError && <Alert severity="error" sx={{ mt: 1.5 }}>{collectError}</Alert>}
                {collectNotice && <Alert severity="success" sx={{ mt: 1.5 }}>{collectNotice}</Alert>}
                {sources.length > 0 && (
                  <Box sx={{ mt: 2 }}>
                    <Typography variant="caption" sx={{ color: 'text.secondary', display: 'block', mb: 0.75 }}>
                      情报源（采集型 {collectingCount} 个 / 共 {sources.length} 个）
                    </Typography>
                    <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 0.75 }}>
                      {sources.map((source) => (
                        <Chip
                          key={source.id}
                          size="small"
                          data-testid={`intel-source-${source.id}`}
                          label={sourceChipLabel(source)}
                          title={source.enabled ? source.base_url : (source.note || '')}
                          color="default"
                          variant={source.enabled ? 'filled' : 'outlined'}
                          sx={{ fontSize: 11.5, height: 22 }}
                        />
                      ))}
                    </Box>
                  </Box>
                )}
              </SectionCard>
            </Grid>
            <Grid item xs={12} md={6}>
              <SectionCard
                title="知识库"
                description="智能体回答所依赖的平台口径文档（改动必须改版本号，可归因）"
                extra={(
                  <Button size="small" variant="outlined" onClick={openEditor} sx={{ textTransform: 'none' }}>
                    编辑
                  </Button>
                )}
              >
                <KeyValueList items={[
                  { label: '知识库版本', value: k?.copilotKnowledgeVersion || '—' },
                  { label: '内容来源', value: knowledgeSourceLabel(k?.copilotKnowledgeSource || knowledge?.source) },
                ]} />
                {k?.copilotKnowledgeVersion && k.copilotKnowledgeVersion !== 'unknown' && (
                  <Typography variant="caption" sx={{ color: 'text.secondary', display: 'block', mt: 1 }}>
                    版本随口径文档更新而变化；回答与口径冲突时可按版本归因。
                  </Typography>
                )}
              </SectionCard>
            </Grid>
            <Grid item xs={12} md={6}>
              <SectionCard title="合规知识" description="许可判定依据与评估标准">
                <Button size="small" sx={{ textTransform: 'none', mb: 1 }} onClick={() => navigate('/license-policy')}>
                  许可证策略 →
                </Button>
                <Button size="small" sx={{ textTransform: 'none', mb: 1 }} onClick={() => navigate('/compliance')}>
                  合规中心 →
                </Button>
                <Button size="small" sx={{ textTransform: 'none' }} onClick={() => navigate('/checklist')}>
                  检查表评估 →
                </Button>
              </SectionCard>
            </Grid>
          </Grid>
        </>
      )}

      {/* 知识库在线编辑（仅管理员）：正文含 version: 行，改内容必须同时改版本号 */}
      <Dialog open={editorOpen} onClose={() => !saving && setEditorOpen(false)} maxWidth="md" fullWidth>
        <DialogTitle sx={{ fontSize: 16, fontWeight: 600 }}>
          编辑知识库
          {knowledge?.version ? `（当前版本 ${knowledge.version}）` : ''}
        </DialogTitle>
        <DialogContent>
          <Typography variant="caption" sx={{ color: 'text.secondary', display: 'block', mb: 1.5 }}>
            正文是 Markdown，第一段需保留 <code>version:</code> 行。**修改内容必须同时改版本号**，
            否则保存会被拒绝（事后要能按版本归因）。保存后即刻生效，无需重启。
            上限 {knowledge?.maxChars ?? '—'} 字符，超长会被拒绝而非静默截断。
          </Typography>
          <TextField
            fullWidth
            multiline
            minRows={16}
            maxRows={26}
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            inputProps={{ 'aria-label': 'knowledge-content' }}
            placeholder={'version: 2026-12-13a\n\n# 平台口径\n...'}
            sx={{
              '& textarea': {
                fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace',
                fontSize: 12.5,
                lineHeight: 1.6,
              },
            }}
          />
          <Typography variant="caption" sx={{ color: 'text.secondary', display: 'block', mt: 1 }}>
            当前 {draft.length} / {knowledge?.maxChars ?? '—'} 字符
          </Typography>
          {saveError && <Alert severity="error" sx={{ mt: 1.5 }}>{saveError}</Alert>}
          {saveNotice && <Alert severity="success" sx={{ mt: 1.5 }}>{saveNotice}</Alert>}
        </DialogContent>
        <DialogActions sx={{ px: 3, pb: 2 }}>
          <Button
            onClick={restoreKnowledge}
            disabled={saving || knowledge?.source === 'packaged'}
            sx={{ textTransform: 'none', mr: 'auto' }}
          >
            恢复内置默认
          </Button>
          <Button onClick={() => setEditorOpen(false)} disabled={saving} sx={{ textTransform: 'none' }}>
            关闭
          </Button>
          <Button
            variant="contained"
            onClick={submitKnowledge}
            disabled={saving || !draft.trim()}
            sx={{ textTransform: 'none' }}
          >
            {saving ? '保存中…' : '保存'}
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  )
}
