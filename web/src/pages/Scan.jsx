import React, { useEffect, useRef, useState, useCallback } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { submitScan, uploadFileDirect, createObjectScan, fetchProjects, fetchRecentUploads, listCustomRuleDirectories, addCustomRuleDirectory, removeCustomRuleDirectory } from '../api/client'
import { useActiveCustomer } from '../hooks/useActiveCustomer'
import { usePermissions } from '../hooks/usePermissions'
import { Permission } from '../access/permissions'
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
import Alert from '@mui/material/Alert'
import Chip from '@mui/material/Chip'
import MenuItem from '@mui/material/MenuItem'
import Divider from '@mui/material/Divider'
import Dialog from '@mui/material/Dialog'
import DialogTitle from '@mui/material/DialogTitle'
import DialogContent from '@mui/material/DialogContent'
import DialogActions from '@mui/material/DialogActions'
import Autocomplete from '@mui/material/Autocomplete'
import CloudUploadIcon from '@mui/icons-material/CloudUpload'
import PlayArrowIcon from '@mui/icons-material/PlayArrow'
import ArrowBackIcon from '@mui/icons-material/ArrowBack'
import SettingsIcon from '@mui/icons-material/Settings'

const reportFormats = ['HTML', 'JSON', 'PDF', 'CYCLONEDX']

/**
 * 扫描引擎（per-engine selection）：决定这次「跑不跑」哪个引擎。
 *
 * <p>键名必须与 scanner 的 stage 注册表逐字一致
 * （`core/engine_selection.py` 的 `SELECTABLE_ENGINES`，Spring 侧同名同序在 `ScanEngines`）；
 * 拼错会被后端 400 拒绝并列合法值，不会静默忽略。
 *
 * <p>默认全勾：改造前 5 个核心引擎每次必跑，全勾 = 行为与改造前一致，
 * 点了「提交」却少跑引擎才是欺骗。
 *
 * <p>刻意**不含** `guarddog`：它只在 `supported_engines` 里声明、没有 Stage，
 * 未接入引擎编排，产出仍由下方「恶意包检测」开关控制。
 * 也不含 `builtin-rules` / `sbom` / `auto-fix`——它们不是扫描引擎。
 */
const scanEngines = [
  { key: 'trivy', label: 'Trivy（依赖/容器漏洞）', hint: '核心引擎，原来必跑' },
  { key: 'semgrep', label: 'Semgrep（代码规则）', hint: '核心引擎，原来必跑' },
  { key: 'depreach', label: '可达性分析（DepReach）', hint: '核心引擎，原来必跑' },
  { key: 'osvscanner', label: 'OSV 漏洞库', hint: '核心引擎，原来必跑' },
  { key: 'provenance', label: '构建溯源（SLSA/in-toto）', hint: '另需开启「来源证明检查」' },
  { key: 'code_clone', label: '代码克隆检测（scancode/MinHash）', hint: '另需开启「代码克隆检测」' },
  { key: 'dast', label: 'DAST 动态扫描', hint: '需目标地址，常无结果' },
  { key: 'zizmor', label: 'zizmor（GitHub Actions 审计）', hint: '仅在含 workflow 文件时有结果' },
]

const ALL_ENGINE_KEYS = scanEngines.map((engine) => engine.key)

/** 空选拦截的可读原因：前端先拦，不指望后端 400 当交互（契约验收项 9） */
const EMPTY_ENGINE_SELECTION_ERROR =
  '至少选择一个扫描引擎：全部取消勾选时不会启动任何引擎，也就不会有任何检测结果。'
  + '请在上方「扫描引擎」卡片里至少保留一个（默认全选）。'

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
  { key: 'provenanceCheck', label: '来源证明检查（SLSA/in-toto）', field: 'enableProvenanceCheck' },
  { key: 'codeClone', label: '代码克隆检测（scancode/MinHash）', field: 'enableCodeClone' },
  { key: 'containerCheck', label: '容器配置检查', field: 'enableContainerCheck' },
  { key: 'lifecycleCheck', label: '组件生命周期（EOL/弃用）', field: 'enableLifecycleCheck' },
  { key: 'activityCheck', label: '维护活跃度评分', field: 'enableActivityCheck' },
  { key: 'misconfigCheck', label: 'IaC/镜像配置检查（misconfig）', field: 'enableMisconfigCheck' },
]

export default function Scan() {
  const navigate = useNavigate()
  // 深链上下文（2026-12-17 资产梳理导航重构）：
  // - ?projectId=<id>：ProjectDetail 的「发起扫描」与资产侧入口都会带上，此前被本页丢弃
  //   （审计项）——现在预填关联项目下拉。项目列表回来后仍保持预填值（null 判定防覆盖）。
  // - ?from=assets：来自资产梳理分组入口（/scans/upload），给一条回到资产中心的路径。
  const [searchParams] = useSearchParams()
  const deepLinkProjectId = searchParams.get('projectId') || ''
  const cameFromAssets = searchParams.get('from') === 'assets'
  const [projectName, setProjectName] = useState('')
  const [projectId, setProjectId] = useState('')
  const [projects, setProjects] = useState([])
  const [projectPath, setProjectPath] = useState('')
  const [formats, setFormats] = useState({ HTML: true, JSON: true, PDF: false, CYCLONEDX: true })
  const [outputDir, setOutputDir] = useState('./output')
  const [demoPath, setDemoPath] = useState('')
  const [rules, setRules] = useState(
    Object.fromEntries(ruleSwitches.map(r => [r.key, r.default]))
  )
  // 引擎勾选：默认全选（8 个），保持改造前的「全跑」行为
  const [selectedEngines, setSelectedEngines] = useState(ALL_ENGINE_KEYS)
  const [customRulesDir, setCustomRulesDir] = useState('')
  const [reportTemplate, setReportTemplate] = useState('default')
  const [scanScope, setScanScope] = useState('all')
  // 动态测试/运行时报告接入（后端已支持）：此前在 Scan.jsx 没有输入口。
  const [dastUrl, setDastUrl] = useState('')
  const [dastPath, setDastPath] = useState('')
  const [enableIast, setEnableIast] = useState(false)
  const [iastPath, setIastPath] = useState('')
  const [iastReportPath, setIastReportPath] = useState('')
  const [enableFuzzing, setEnableFuzzing] = useState(false)
  const [fuzzingPath, setFuzzingPath] = useState('')
  const [fuzzingCorpusPath, setFuzzingCorpusPath] = useState('')
  const [enableCicdCheck, setEnableCicdCheck] = useState(false)
  const [engineFlags, setEngineFlags] = useState(
    Object.fromEntries(engineSwitches.map((s) => [s.key, false])),
  )
  const [selectedFile, setSelectedFile] = useState(null)
  const [scanning, setScanning] = useState(false)
  const [uploadProgress, setUploadProgress] = useState(0)
  // ── 选择已上传制品（方案 A，2026-12-17）：上传过一次的制品免重复上传 ──
  // 列表来自 GET /scans/recent-uploads（scan_task 按 input_object_key 去重）。
  // 选中后填 objectKey/sourceObjectName、禁用文件上传；提交走 createObjectScan，
  // 与全新直传是同一条服务端路径（引擎/格式/配额行为完全一致）。
  const [recentUploadsOpen, setRecentUploadsOpen] = useState(false)
  const [recentUploads, setRecentUploads] = useState([])
  const [recentLoading, setRecentLoading] = useState(false)
  const [selectedUpload, setSelectedUpload] = useState(null)
  // 提交失败原因：此前失败会被静默吞掉并跳页，用户误以为已提交（问题清单第 10 项）
  const [submitError, setSubmitError] = useState('')
  const fileInputRef = useRef(null)
  // R1：客户上下文——当前激活客户下的项目列表，供"关联项目"下拉选择
  const customerId = useActiveCustomer()
  // 发起扫描的入口显隐（fail-closed）：服务端 POST /api/scans 要 scan:create，
  // 没权限时直接不渲染提交按钮，而不是让人填完表单再吃 403。
  const { has, isAdmin, loading: permissionsLoading } = usePermissions()
  const canCreateScan = has(Permission.SCAN_CREATE)
  // ── 自定义规则目录可选清单（2026-12-17 断链修复配套）──
  // 选项来自 GET /api/system/custom-rule-dirs（注册表 ∪ 自动发现）；freeSolo 保留手输能力。
  // 拉取失败静默降级为空清单——手输路径不受影响（列表只是辅助，不该阻塞主流程）。
  const [ruleDirOptions, setRuleDirOptions] = useState([]) // [{name, path, ruleFiles, source}]
  const [ruleDirsOpen, setRuleDirsOpen] = useState(false)
  const loadRuleDirs = useCallback(async () => {
    try {
      const data = await listCustomRuleDirectories()
      setRuleDirOptions(Array.isArray(data?.items) ? data.items : [])
    } catch {
      setRuleDirOptions([])
    }
  }, [])
  useEffect(() => {
    loadRuleDirs()
  }, [loadRuleDirs])
  useEffect(() => {
    if (ruleDirsOpen) loadRuleDirs()
  }, [ruleDirsOpen, loadRuleDirs])
  useEffect(() => {
    let mounted = true
    fetchProjects({ customerId })
      .then((list) => { if (mounted) setProjects(list || []) })
      .catch(() => { if (mounted) setProjects([]) })
    return () => { mounted = false }
  }, [customerId])

  // 深链预填：等项目列表就位再设置（setProjectId(String(id))），列表为空时同样设置——
  // Select 显示的是"选中的值"，若项目稍后到，MUI 会用 value 去列表里找 label。
  // null 判定：用户已手动改选时不覆盖。
  useEffect(() => {
    if (!deepLinkProjectId) return
    setProjectId((prev) => (prev == null || prev === '' ? String(deepLinkProjectId) : prev))
  }, [deepLinkProjectId])

  // 最近上传列表随项目选择变化重新拉取：'' = 全局最近上传（不带 projectId 过滤）。
  // 拉取失败静默降级为空列表——折叠区是辅助入口，不该因为它阻塞主上传流程。
  useEffect(() => {
    let mounted = true
    setRecentLoading(true)
    fetchRecentUploads({ projectId: projectId || '' })
      .then((items) => { if (mounted) setRecentUploads(items || []) })
      .catch(() => { if (mounted) setRecentUploads([]) })
      .finally(() => { if (mounted) setRecentLoading(false) })
    return () => { mounted = false }
  }, [projectId])

  const handleSelectUpload = (item) => {
    setSelectedUpload(item)
    // 选了已有制品就不能同时选新文件：两个来源互斥，清除按钮回到全新上传
    setSelectedFile(null)
  }

  const handleClearSelectedUpload = () => {
    setSelectedUpload(null)
  }

  const handleFormatToggle = (fmt) => {
    setFormats(prev => ({ ...prev, [fmt]: !prev[fmt] }))
  }

  const handleRuleToggle = (key) => {
    setRules(prev => ({ ...prev, [key]: !prev[key] }))
  }

  /**
   * 引擎勾选切换。结果始终按注册表顺序排列（不是点击顺序），
   * 这样载荷与 scanner 的合法值串可逐项比对，排查"勾了没生效"时不用先对顺序。
   */
  const handleEngineToggle = (key) => {
    const checked = selectedEngines.includes(key)
    const next = checked
      ? selectedEngines.filter((k) => k !== key)
      : ALL_ENGINE_KEYS.filter((k) => k === key || selectedEngines.includes(k))
    setSelectedEngines(next)
    // 重新选上引擎后，"空选"的报错就该消失，否则用户会以为还拦着
    if (next.length > 0 && submitError === EMPTY_ENGINE_SELECTION_ERROR) setSubmitError('')
  }

  const handleStartScan = async () => {
    // 空选在前端拦下：后端 `[]` 是 400，但让用户填完表单再吃 400 是不可接受的交互
    if (selectedEngines.length === 0) {
      setSubmitError(EMPTY_ENGINE_SELECTION_ERROR)
      return
    }
    setScanning(true)
    setSubmitError('')
    if (selectedUpload) {
      // 选择已上传制品（方案 A）：跳过上传，直接以已有 objectKey 登记任务。
      // 与全新直传同一条服务端路径（JSON 入口）：对象若已被清理，后端 400 可读文案，
      // 这里展示原因并清除选中——不静默重试，让用户回到重新上传。
      try {
        const flags = {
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
          misconfig: Boolean(engineFlags.misconfigCheck),
        }
        const task = await createObjectScan({
          projectId: projectId || undefined,
          projectName: projectName || selectedUpload.fileName,
          inputObjectKey: selectedUpload.objectKey,
          sourceObjectName: selectedUpload.fileName,
          formats: Object.keys(formats).filter(f => formats[f]).map(f => f.toLowerCase()).join(','),
          reportTemplate,
          enableAi: Boolean(rules.aiMalwareCheck),
          enabledEngines: selectedEngines,
          // 断链修复（2026-12-17）：CreateObjectScanRequest 是 camelCase 字段族——
          // 此前 JSON 体发 custom_rules_path 后端没有字段接，值被静默丢弃
          customRulesPath: customRulesDir || undefined,
          scanScope,
          dastUrl: dastUrl || undefined,
          dastPath: dastPath || undefined,
          enableIast,
          iastPath: iastPath || undefined,
          iastReportPath: iastReportPath || undefined,
          enableFuzzing,
          fuzzingPath: fuzzingPath || undefined,
          fuzzingCorpusPath: fuzzingCorpusPath || undefined,
          flags,
        })
        setScanning(false)
        navigate(`/scans/${task.id}`)
        return
      } catch (err) {
        setScanning(false)
        setSelectedUpload(null)
        setSubmitError(`使用已上传制品发起扫描失败：${err?.message || err}`)
        return
      }
    }

    if (selectedFile) {
      // A-04：大文件直传通道。600MB 级安装包不再经 nginx→Spring 的 multipart 链
      // （该链实测会产生 499/400），改为：签发预签名 URL → 浏览器 PUT 直传 MinIO
      // → JSON 登记建任务。失败时回退 multipart（保留旧通道兜底）。
      try {
        const objectKey = await uploadFileDirect(selectedFile, (pct) => setUploadProgress(pct))
        const flags = {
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
          misconfig: Boolean(engineFlags.misconfigCheck),
        }
        const task = await createObjectScan({
          projectId: projectId || undefined,
          projectName: projectName || selectedFile.name,
          inputObjectKey: objectKey,
          sourceObjectName: selectedFile.name,
          formats: Object.keys(formats).filter(f => formats[f]).map(f => f.toLowerCase()).join(','),
          reportTemplate,
          enableAi: Boolean(rules.aiMalwareCheck),
          // JSON 入口（ScanController.CreateObjectScanRequest）里字段名是 enabledEngines 数组；
          // Spring 再把它转成 scanner 的 `enabled_engines`。不传 = 全部引擎，这里始终显式传。
          enabledEngines: selectedEngines,
          // 断链修复（2026-12-17）：camelCase 字段（与 multipart 参数同名同义）
          customRulesPath: customRulesDir || undefined,
          flags,
        })
        setScanning(false)
        navigate(`/scans/${task.id}`)
        return
      } catch (err) {
        // R2：归属校验失败（403）是确定性错误，重试/回退毫无意义——直接终止并给出
        // 可操作提示。判定依据：HTTP 403 或后端消息含"归属不一致/客户视角"。
        const status = err?.status || err?.response?.status
        const msg = err?.message || err?.response?.data?.message || ''
        if (status === 403 || msg.includes('归属不一致') || msg.includes('客户视角')) {
          setScanning(false)
          setSubmitError(`项目归属校验未通过：${msg}。请切换客户视角，或先在「项目中心」创建该项目。`)
          return
        }
        console.warn('直传通道失败，回退 multipart:', err)
        setSubmitError(`直传失败已回退传统上传（原因：${err.message || err}）`)
      }
      try {
        const upload = new FormData()
        upload.append('file', selectedFile)
        // 回退通道也必须携带已选项目 id，否则扫描结果不归属项目/客户（需管理员事后归档）
        if (projectId) upload.append('projectId', String(projectId))
        upload.append('projectName', projectName || selectedFile.name)
        upload.append('formats', Object.keys(formats).filter(f => formats[f]).map(f => f.toLowerCase()).join(','))
        upload.append('reportTemplate', reportTemplate)
        upload.append('scanScope', scanScope)
        upload.append('dastUrl', dastUrl || '')
        upload.append('dastPath', dastPath || '')
        upload.append('enableIast', String(Boolean(enableIast)))
        upload.append('iastPath', iastPath || '')
        upload.append('iastReportPath', iastReportPath || '')
        upload.append('enableFuzzing', String(Boolean(enableFuzzing)))
        upload.append('fuzzingPath', fuzzingPath || '')
        upload.append('fuzzingCorpusPath', fuzzingCorpusPath || '')
        upload.append('enableAi', String(Boolean(rules.aiMalwareCheck)))
        upload.append('enableCicdCheck', String(Boolean(enableCicdCheck)))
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
        // 扫描引擎勾选：后端 multipart 入口的规范形态是**重复参数**
        // （enabledEngines=trivy&enabledEngines=semgrep），不是逗号拼接。
        selectedEngines.forEach((key) => upload.append('enabledEngines', key))
        // 断链修复（2026-12-17）：multipart 入口新增 @RequestParam customRulesPath（缺省空串）；
        // 此前 multipart 通道没有这个参数，前端填的规则目录在该通道被静默丢弃
        upload.append('customRulesPath', customRulesDir || '')
        const task = await submitScan(upload)
        setScanning(false)
        navigate(`/scans/${task.id}`)
        return
      } catch (err) {
        // 旧 Python 扫描服务已删除：multipart 失败时直接展示原因，不再回退不存在的旧接口。
        console.error('扫描提交失败:', err)
        setSubmitError(`扫描提交失败：${err?.message || '未知错误'}`)
        setScanning(false)
        return
      }
    }
  }

  return (
    <Box>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 3 }}>
        <Box>
          <Typography variant="h5" sx={{ fontWeight: 600 }}>
            新建扫描
          </Typography>
          {/* R3：客户视角提示——与顶栏切换器状态呼应，消除"选了客户但页面无反馈"的割裂 */}
          <Typography variant="body2" sx={{ mt: 0.5, color: customerId ? 'var(--os-accent)' : 'text.secondary' }}>
            {customerId
              ? `当前客户视角已选定（id=${customerId}），报告将归入该客户`
              : '未选择客户视角：扫描将作为临时任务，不归入任何客户'}
          </Typography>
        </Box>
        {/* 「批量扫描模式」入口随假页面一起删除（2026-12-15）：它指向的 /scan/batch 已重定向回
            本页，留着就是一个点回原地的死按钮。批量能力要恢复，先有后端接口再放入口。 */}
      </Box>

      {/* 从资产中心/资产梳理分组进来（?from=assets）：给一条原路返回的路径。
          只在读到 from 时渲染——普通扫描中心访问者不该看到一个无关的返回按钮。 */}
      {cameFromAssets && (
        <Box sx={{ mb: 1 }}>
          <Button
            variant="text"
            size="small"
            startIcon={<ArrowBackIcon />}
            data-testid="scan-back-to-assets"
            onClick={() => navigate('/assets')}
            sx={{ textTransform: 'none' }}
          >
            返回资产中心
          </Button>
        </Box>
      )}

      <Grid container spacing={2}>
        {/* Left Column */}
        <Grid item xs={12} md={6}>
          {/* Project Info */}
          <Card sx={{ borderRadius: 2, mb: 2 }}>
            <CardHeader title="项目信息" titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }} />
            <CardContent sx={{ pt: 0 }}>
              <TextField
                select
                fullWidth
                label="关联项目（当前客户视角）"
                size="small"
                value={projectId}
                onChange={e => setProjectId(e.target.value)}
                helperText={customerId
                  ? '选择项目后，报告与发现将归入该客户；不选则作为临时扫描'
                  : '未选择客户视角（临时扫描）；可先在顶栏切换客户'}
                sx={{ mb: 2 }}
              >
                <MenuItem value="">（不关联项目 · 临时扫描）</MenuItem>
                {projects.map((p) => (
                  <MenuItem key={p.id} value={String(p.id)}>{p.name}</MenuItem>
                ))}
              </TextField>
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
              {/* 选择已上传制品（方案 A）：上传过一次的制品免重复上传。
                  折叠区默认收起：普通首次上传者不该被一个无关列表干扰。 */}
              <Box sx={{ mb: 2 }}>
                <Button
                  variant="text"
                  size="small"
                  data-testid="recent-uploads-toggle"
                  onClick={() => setRecentUploadsOpen((open) => !open)}
                  sx={{ textTransform: 'none', px: 1 }}
                >
                  {recentUploadsOpen ? '▾' : '▸'} 或选择已上传的制品（免重复上传）
                </Button>
                {recentUploadsOpen && (
                  <Box sx={{ border: '1px solid #e5e7eb', borderRadius: 2, p: 1.5, mt: 1 }}>
                    {recentLoading && (
                      <Typography variant="caption" sx={{ color: 'text.secondary' }}>
                        正在加载最近上传…
                      </Typography>
                    )}
                    {!recentLoading && recentUploads.length === 0 && (
                      <Typography
                        variant="caption"
                        sx={{ color: 'text.secondary', display: 'block' }}
                        data-testid="recent-uploads-empty"
                      >
                        暂无已上传的制品记录（上传并扫描过一次后会出现在这里）
                      </Typography>
                    )}
                    {!recentLoading && recentUploads.map((item, index) => (
                      <Box
                        key={item.objectKey}
                        data-testid={`recent-upload-option-${index}`}
                        onClick={() => handleSelectUpload(item)}
                        sx={{
                          display: 'flex',
                          alignItems: 'center',
                          gap: 1,
                          py: 0.75,
                          px: 1,
                          borderRadius: 1,
                          cursor: 'pointer',
                          bgcolor: selectedUpload?.objectKey === item.objectKey ? '#eff6ff' : 'transparent',
                          '&:hover': { bgcolor: '#f0f7ff' },
                        }}
                      >
                        <Typography variant="body2" sx={{ fontWeight: 500, flex: 1 }}>
                          {item.fileName}
                        </Typography>
                        <Chip
                          label={item.projectName || '临时扫描'}
                          size="small"
                          variant="outlined"
                          sx={{ fontSize: 11 }}
                        />
                        <Chip
                          label={item.lastScanStatus || '—'}
                          size="small"
                          sx={{ fontSize: 11, bgcolor: '#f5f5f5' }}
                        />
                      </Box>
                    ))}
                    {selectedUpload && (
                      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mt: 1 }} data-testid="recent-uploads-selected-chip">
                        <Chip
                          label={`使用已上传制品：${selectedUpload.fileName}`}
                          size="small"
                          color="primary"
                          sx={{ fontSize: 12 }}
                        />
                        <Button
                          size="small"
                          variant="text"
                          data-testid="recent-uploads-clear"
                          onClick={handleClearSelectedUpload}
                          sx={{ textTransform: 'none', minWidth: 0 }}
                        >
                          清除
                        </Button>
                      </Box>
                    )}
                  </Box>
                )}
              </Box>
              <Box
                data-testid="scan-file-dropzone"
                data-disabled={selectedUpload ? 'true' : 'false'}
                onClick={() => { if (!selectedUpload) fileInputRef.current?.click() }}
                sx={{
                  border: '2px dashed #ccc',
                  borderRadius: 2,
                  p: 3,
                  textAlign: 'center',
                  cursor: selectedUpload ? 'not-allowed' : 'pointer',
                  opacity: selectedUpload ? 0.5 : 1,
                  pointerEvents: selectedUpload ? 'none' : 'auto',
                  '&:hover': { borderColor: selectedUpload ? '#ccc' : '#2563eb', bgcolor: selectedUpload ? 'transparent' : '#f0f7ff' },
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

          {/* 扫描引擎：回答"跑不跑"；下面的检测开关回答"跑多深"。放在最上面是因为
              它决定这次扫描到底会启动哪些引擎，其余开关只是在已启动引擎里调口径。 */}
          <Card sx={{ borderRadius: 2, mb: 2 }} data-testid="scan-engine-picker">
            <CardHeader
              title="扫描引擎"
              subheader="决定这次启动哪些引擎（跑不跑）。下方「检测维度」开关只调检测口径/深度，不控制引擎启停；两组不是重复项。"
              titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }}
              subheaderTypographyProps={{ variant: 'caption', component: 'p' }}
              action={(
                <Chip
                  label={`已选 ${selectedEngines.length}/${scanEngines.length}`}
                  size="small"
                  data-testid="scan-engine-count"
                  sx={{ bgcolor: '#eff6ff', color: '#2563eb', fontSize: 11, mt: 0.5 }}
                />
              )}
            />
            <CardContent sx={{ pt: 0 }}>
              <FormGroup>
                <Grid container spacing={1}>
                  {scanEngines.map((engine) => (
                    <Grid item xs={12} sm={6} key={engine.key}>
                      <FormControlLabel
                        control={(
                          <Checkbox
                            size="small"
                            checked={selectedEngines.includes(engine.key)}
                            onChange={() => handleEngineToggle(engine.key)}
                          />
                        )}
                        label={(
                          <Box>
                            <Typography variant="body2">{engine.label}</Typography>
                            <Typography
                              variant="caption"
                              sx={{ display: 'block', color: 'text.secondary', lineHeight: 1.2 }}
                            >
                              {engine.hint}
                            </Typography>
                          </Box>
                        )}
                      />
                    </Grid>
                  ))}
                </Grid>
              </FormGroup>
              {selectedEngines.length === 0 && (
                <Alert severity="warning" sx={{ mt: 1 }} data-testid="scan-engines-empty">
                  已取消全部引擎：这样提交不会产生任何检测结果，请至少保留一个。
                </Alert>
              )}
            </CardContent>
          </Card>

          {/* Detection Rules */}
          <Card sx={{ borderRadius: 2, mb: 2 }}>
            <CardHeader
              title="检测规则配置（检测维度）"
              subheader="这些开关决定检测口径与深度，不决定引擎是否启动——引擎请在上方「扫描引擎」里勾选。"
              titleTypographyProps={{ variant: 'subtitle1', fontWeight: 600 }}
              subheaderTypographyProps={{ variant: 'caption', component: 'p' }}
            />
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
              <Box sx={{ display: 'flex', alignItems: 'flex-start', gap: 1, mb: 0.5 }}>
                <Autocomplete
                  freeSolo
                  fullWidth
                  size="small"
                  options={ruleDirOptions}
                  // getOptionLabel 必须返回原始路径：选中/回填后输入框里是可直接提交的容器路径；
                  // 「名称 (N 个规则文件)」的富展示只出现在下拉项（renderOption）
                  getOptionLabel={(option) => (typeof option === 'string' ? option : String(option?.path || ''))}
                  value={customRulesDir}
                  inputValue={customRulesDir}
                  onInputChange={(_, value) => setCustomRulesDir(value || '')}
                  onChange={(_, value) => {
                    if (typeof value === 'string') setCustomRulesDir(value)
                    else if (value && typeof value === 'object' && value.path) setCustomRulesDir(value.path)
                    else setCustomRulesDir('')
                  }}
                  renderOption={(props, option) => (
                    <li {...props} key={option.path}>
                      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, width: '100%' }}>
                        <Typography variant="body2" sx={{ flex: 1 }}>{option.name} ({option.ruleFiles} 个规则文件)</Typography>
                        <Chip
                          size="small"
                          variant="outlined"
                          label={option.source === 'registry' ? 'registry' : 'auto'}
                          sx={{ fontSize: 10 }}
                        />
                      </Box>
                    </li>
                  )}
                  renderInput={(params) => (
                    <TextField
                      {...params}
                      label="自定义规则目录"
                      placeholder="/app/data/custom-rules/my-rules（可手动输入）"
                      inputProps={{ ...params.inputProps, 'data-testid': 'custom-rules-input' }}
                    />
                  )}
                  data-testid="custom-rules-autocomplete"
                />
                {isAdmin && (
                  <Button
                    variant="text"
                    size="small"
                    startIcon={<SettingsIcon />}
                    data-testid="manage-rule-dirs-open"
                    onClick={() => setRuleDirsOpen(true)}
                    sx={{ textTransform: 'none', whiteSpace: 'nowrap', mt: 0.5 }}
                  >
                    管理规则目录
                  </Button>
                )}
              </Box>
              <Typography
                variant="caption"
                sx={{ display: 'block', color: 'text.secondary', mb: 2 }}
                data-testid="custom-rules-hint"
              >
                留空=仅使用内置规则与 RuleHub 分发的规则库；可下拉选择已登记/已发现的目录，或手动输入新路径
              </Typography>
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

              <Divider sx={{ my: 2 }} />
              <Typography variant="body2" sx={{ fontWeight: 500 }}>
                扩展检测能力
              </Typography>
              <Typography variant="caption" sx={{ display: 'block', color: 'text.secondary', mb: 1 }}>
                以下为附加检查项：仍需在上方「扫描引擎」中勾选对应引擎（provenance / code_clone / zizmor）才会执行。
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

              <Divider sx={{ my: 2 }} />
              <Typography variant="body2" sx={{ fontWeight: 500, mb: 1 }}>
                扫描范围与动态/运行时测试
              </Typography>
              <Grid container spacing={2}>
                <Grid item xs={12} sm={6}>
                  <TextField
                    fullWidth size="small" select label="扫描范围"
                    value={scanScope} onChange={e => setScanScope(e.target.value)}
                  >
                    <MenuItem value="all">全量依赖</MenuItem>
                    <MenuItem value="direct_only">仅直接依赖</MenuItem>
                  </TextField>
                </Grid>
                <Grid item xs={12} sm={6}>
                  <TextField
                    fullWidth size="small" label="DAST 目标 URL"
                    value={dastUrl} onChange={e => setDastUrl(e.target.value)}
                    placeholder="https://target.example.com"
                  />
                </Grid>
                <Grid item xs={12} sm={6}>
                  <TextField
                    fullWidth size="small" label="DAST 工具路径（可空，默认环境配置）"
                    value={dastPath} onChange={e => setDastPath(e.target.value)}
                    placeholder="/usr/local/bin/nuclei"
                  />
                </Grid>
                <Grid item xs={12} sm={6}>
                  <FormControlLabel
                    control={<Switch size="small" checked={enableIast} onChange={() => setEnableIast(!enableIast)} />}
                    label={<Typography variant="body2">IAST 运行时报告</Typography>}
                  />
                </Grid>
                {enableIast && (
                  <>
                    <Grid item xs={12} sm={6}>
                      <TextField fullWidth size="small" label="IAST 报告路径" value={iastReportPath} onChange={e => setIastReportPath(e.target.value)} />
                    </Grid>
                    <Grid item xs={12} sm={6}>
                      <TextField fullWidth size="small" label="IAST 工具路径（可空）" value={iastPath} onChange={e => setIastPath(e.target.value)} />
                    </Grid>
                  </>
                )}
                <Grid item xs={12} sm={6}>
                  <FormControlLabel
                    control={<Switch size="small" checked={enableFuzzing} onChange={() => setEnableFuzzing(!enableFuzzing)} />}
                    label={<Typography variant="body2">模糊测试报告</Typography>}
                  />
                </Grid>
                {enableFuzzing && (
                  <>
                    <Grid item xs={12} sm={6}>
                      <TextField fullWidth size="small" label="Fuzzing 报告路径" value={fuzzingPath} onChange={e => setFuzzingPath(e.target.value)} />
                    </Grid>
                    <Grid item xs={12} sm={6}>
                      <TextField fullWidth size="small" label="Fuzzing 语料目录" value={fuzzingCorpusPath} onChange={e => setFuzzingCorpusPath(e.target.value)} />
                    </Grid>
                  </>
                )}
              </Grid>
              <Typography variant="caption" sx={{ display: 'block', color: 'text.secondary', mt: 1 }}>
                AI 模型路径、判定阈值与 LLM 配置统一在「AI 检测配置」页维护；单次扫描勾选「AI 恶意包检测」即可启用全局 AI。
              </Typography>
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

          {/* AI Config：全局单一事实源在「AI 检测配置」页，扫描页不再提供无效的本地副本输入 */}
          <Alert severity="info" sx={{ mb: 2 }}>
            AI 模型路径、判定阈值与 LLM 配置统一在「AI 检测配置」页维护；单次扫描只需在上方规则开关中勾选「AI 恶意包检测」。
          </Alert>

          {/* Scan Info */}
          <Card sx={{ borderRadius: 2 }}>
            <CardContent>
              <Typography variant="body2" sx={{ fontWeight: 500, mb: 1 }}>扫描参数摘要</Typography>
              <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 0.5, mb: 2 }}>
                {Object.keys(formats).filter(f => formats[f]).map(f => (
                  <Chip key={f} label={f} size="small" sx={{ bgcolor: '#eff6ff', color: '#2563eb', fontSize: 11 }} />
                ))}
                {Object.entries(rules).filter(([, v]) => v).map(([k]) => (
                  <Chip key={k} label={k} size="small" variant="outlined" sx={{ fontSize: 11 }} />
                ))}
              </Box>
            </CardContent>
          </Card>

          {/* Actions */}
          {submitError && (
            <Alert
              severity="error"
              onClose={() => setSubmitError('')}
              sx={{ mt: 2 }}
              data-testid="scan-submit-error"
            >
              {submitError}
            </Alert>
          )}
          {/* 没有 scan:create：不渲染提交按钮，并说明原因（加载中不报"无权限"，避免误提示） */}
          {!permissionsLoading && !canCreateScan && (
            <Alert severity="info" sx={{ mt: 2 }} data-testid="scan-create-forbidden">
              当前账号没有「发起扫描」权限（scan:create），无法提交扫描任务。
              如需使用，请联系管理员在「角色权限」中为你的角色授予该项。
            </Alert>
          )}
          <Box sx={{ display: 'flex', justifyContent: 'flex-end', gap: 2, mt: 2 }}>
            <Button
              variant="outlined"
              onClick={() => {
                setProjectName(''); setProjectPath('')
                setFormats({ HTML: true, JSON: true, PDF: false, CYCLONEDX: true })
                setSelectedFile(null)
                setSelectedUpload(null)
                setSelectedEngines(ALL_ENGINE_KEYS)
                setSubmitError('')
              }}
              sx={{ textTransform: 'none' }}
            >
              重置
            </Button>
            {canCreateScan && (
              <Button
                variant="contained"
                startIcon={scanning ? null : <PlayArrowIcon />}
                onClick={handleStartScan}
                disabled={scanning || (!selectedFile && !projectPath && !selectedUpload)}
                sx={{ bgcolor: '#2563eb', px: 4 }}
              >
                {scanning ? '扫描中...' : '开始扫描'}
              </Button>
            )}
          </Box>
          {scanning && uploadProgress > 0 && uploadProgress < 100 && (
            <Box sx={{ mt: 2 }}>
              <Typography variant="body2" color="text.secondary">
                正在上传制品… {uploadProgress}%（大文件直传，请勿关闭页面）
              </Typography>
              <Box sx={{ mt: 1, height: 8, borderRadius: 4, bgcolor: '#e5e7eb', overflow: 'hidden' }}>
                <Box sx={{ width: `${uploadProgress}%`, height: '100%', bgcolor: '#2563eb', transition: 'width .3s' }} />
              </Box>
            </Box>
          )}
        </Grid>
      </Grid>
      {/* 管理规则目录（2026-12-17，ADMIN-only）：注册表持久化在扫描服务 system_config */}
      <ManageRuleDirsDialog
        open={ruleDirsOpen}
        onClose={() => setRuleDirsOpen(false)}
        onRefresh={loadRuleDirs}
      />
    </Box>
  )
}

/**
 * 「管理规则目录」对话框（仅管理员）。
 *
 * 列出 GET /api/system/custom-rule-dirs 的合并清单（source 徽标区分 registry / auto），
 * 手动添加走 POST（绝对路径 + ≥1 个规则文件由后端校验），移除走 DELETE（只影响注册表）。
 * 添加/移除失败都展示后端可读消息，不静默。
 */
function ManageRuleDirsDialog({ open, onClose, onRefresh }) {
  const [items, setItems] = useState([])
  const [pathInput, setPathInput] = useState('')
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState(null) // {severity, text}

  useEffect(() => {
    if (!open) return
    listCustomRuleDirectories()
      .then((data) => setItems(Array.isArray(data?.items) ? data.items : []))
      .catch(() => setItems([]))
  }, [open])

  const handleAdd = async () => {
    setBusy(true)
    setMessage(null)
    try {
      await addCustomRuleDirectory(pathInput.trim())
      setMessage({ severity: 'success', text: '已添加到注册表' })
      setPathInput('')
      const data = await listCustomRuleDirectories()
      setItems(Array.isArray(data?.items) ? data.items : [])
      onRefresh()
    } catch (err) {
      setMessage({ severity: 'error', text: err?.message || '添加失败' })
    } finally {
      setBusy(false)
    }
  }

  const handleRemove = async (path) => {
    setBusy(true)
    setMessage(null)
    try {
      await removeCustomRuleDirectory(path)
      setMessage({ severity: 'success', text: '已从注册表移除' })
      const data = await listCustomRuleDirectories()
      setItems(Array.isArray(data?.items) ? data.items : [])
      onRefresh()
    } catch (err) {
      setMessage({ severity: 'error', text: err?.message || '移除失败' })
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open={open} onClose={onClose} maxWidth="sm" fullWidth data-testid="manage-rule-dirs-dialog">
      <DialogTitle>管理规则目录</DialogTitle>
      <DialogContent dividers>
        <Typography variant="caption" sx={{ display: 'block', color: 'text.secondary', mb: 1.5 }}>
          registry = 管理员手动登记（持久化）；auto = 规则根目录下自动发现。移除只影响登记清单，不影响磁盘文件。
        </Typography>
        <Box sx={{ display: 'flex', gap: 1, mb: 1.5 }}>
          <TextField
            fullWidth
            size="small"
            label="规则目录绝对路径（容器内）"
            placeholder="/app/data/custom-rules/my-rules"
            value={pathInput}
            onChange={(e) => setPathInput(e.target.value)}
            inputProps={{ 'data-testid': 'manage-rule-dirs-input' }}
          />
          <Button
            variant="contained"
            size="small"
            onClick={handleAdd}
            disabled={busy || !pathInput.trim()}
            data-testid="manage-rule-dirs-add"
          >
            添加
          </Button>
        </Box>
        {message && (
          <Alert severity={message.severity} onClose={() => setMessage(null)} sx={{ mb: 1.5 }}>
            {message.text}
          </Alert>
        )}
        {items.length === 0 && (
          <Typography variant="body2" sx={{ color: 'text.secondary' }}>
            暂无已登记/已发现的规则目录
          </Typography>
        )}
        {items.map((item) => (
          <Box
            key={item.path}
            sx={{ display: 'flex', alignItems: 'center', gap: 1, py: 0.75, borderBottom: '1px solid #f0f0f0' }}
          >
            <Box sx={{ flex: 1, minWidth: 0 }}>
              <Typography variant="body2">{item.name}</Typography>
              <Typography variant="caption" sx={{ color: 'text.secondary', display: 'block' }}>
                {item.path} · {item.ruleFiles} 个规则文件
              </Typography>
            </Box>
            <Chip
              size="small"
              variant="outlined"
              label={item.source === 'registry' ? 'registry' : 'auto'}
              sx={{ fontSize: 10 }}
            />
            {item.source === 'registry' && (
              <Button
                size="small"
                color="warning"
                data-testid="manage-rule-dirs-remove"
                onClick={() => handleRemove(item.path)}
                disabled={busy}
                sx={{ minWidth: 0 }}
              >
                移除
              </Button>
            )}
          </Box>
        ))}
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>关闭</Button>
      </DialogActions>
    </Dialog>
  )
}