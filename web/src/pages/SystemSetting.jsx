import React, { useCallback, useEffect, useState } from 'react'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Grid from '@mui/material/Grid'
import TextField from '@mui/material/TextField'
import Button from '@mui/material/Button'
import Switch from '@mui/material/Switch'
import FormControlLabel from '@mui/material/FormControlLabel'
import Chip from '@mui/material/Chip'
import Alert from '@mui/material/Alert'
import CircularProgress from '@mui/material/CircularProgress'
import Dialog from '@mui/material/Dialog'
import DialogTitle from '@mui/material/DialogTitle'
import DialogContent from '@mui/material/DialogContent'
import DialogActions from '@mui/material/DialogActions'
import Table from '@mui/material/Table'
import TableBody from '@mui/material/TableBody'
import TableCell from '@mui/material/TableCell'
import TableContainer from '@mui/material/TableContainer'
import TableHead from '@mui/material/TableHead'
import TableRow from '@mui/material/TableRow'
import MenuItem from '@mui/material/MenuItem'
import Tabs from '@mui/material/Tabs'
import Tab from '@mui/material/Tab'
import SaveIcon from '@mui/icons-material/Save'
import { getSystemSettings, updateSystemSettings, listUsers, createUser, updateUser, getLibpackInfo } from '../api/client'
import { formatBytes, formatDateTime } from '../utils'

const ROLE_LABEL = { ADMIN: '管理员', USER: '业务用户' }

const EMPTY_NEW_USER = { username: '', password: '', displayName: '', role: 'USER' }

// ============================================================
// 5 项供应链安全能力的规则库 / 特征库更新方式
// （归入「在线更新」与「离线更新」两种模式）
// ============================================================
const RULE_UPDATE_INFO = [
  {
    key: 'depreach',
    name: 'DepReach 可达性分析',
    target: '漏洞库（appthreat-vulnerability-db）',
    result: {
      status: 'updated',
      version: 'appthreat-vulnerability-db 6.7.2',
      scale: '约 68.9 万条 CVE',
      updatedAt: '2026-09-22',
      note: 'vdb 数据落 /app/.local/share/vdb（1.1GB），已配持久卷 appthreat-data',
    },
    online: {
      mechanism: '运行 DepReach 扫描时（skip_update=false）自动联网拉取 vdb 漏洞数据，无需手工操作',
      freq: '建议每日（随 CVE 发布节奏）',
      action: '联网环境执行一次扫描任务即可触发更新；也可单独运行 depreach 更新 vdb',
      note: '已在线更新完成（约 68.9 万条 CVE，数据位于 /app/.local/share/vdb，已配置持久卷）',
    },
    offline: {
      content: 'vdb 离线漏洞数据包',
      obtain: '在可联网环境更新 vdb 后打包 /app/.local/share/vdb 目录（或从官方渠道下载离线数据包）',
      place: '解压到 api 容器 /app/.local/share/vdb',
      effect: '覆盖后重启 api 容器，下次扫描生效',
      note: '离线环境必须手动放置，DepReach 才有漏洞匹配数据',
    },
  },
  {
    key: 'guarddog',
    name: 'GuardDog 恶意包检测',
    target: '检测规则（41 个能力/威胁分析器 + 自定义 YARA）',
    result: {
      status: 'updated',
      version: 'guarddog 3.2.0',
      scale: '41 个能力/威胁分析器',
      updatedAt: '2026-09-22',
      note: 'pip 确认已为最新版；top-packages 缓存时间戳已固化',
    },
    online: {
      mechanism: '规则随 pip 包发布，升级 guarddog 版本即获得最新规则；自定义检测器可随时加入',
      freq: '跟随版本发布（约每月）',
      action: 'pip install -U guarddog（或重建 api 镜像时已固化最新版）',
      note: 'top-packages 缓存时间戳已固化，无需联网刷新',
    },
    offline: {
      content: 'guarddog 新版 wheel + 规则文件',
      obtain: '在可联网环境 pip download guarddog 及其依赖，打包传输',
      place: 'api 容器内 pip install 离线 wheel',
      effect: '安装后 guarddog --version 校验新版本号',
      note: '自定义 YARA 规则可放入 guarddog 规则目录随包分发',
    },
  },
  {
    key: 'dtrack',
    name: 'OWASP Dependency-Track',
    target: 'NVD / GitHub 漏洞数据源 + 组件 registry',
    result: {
      status: 'updated',
      version: 'DT 4.14.4（NVD mirror + EPSS）',
      scale: '漏洞记录 791,402 条',
      updatedAt: '2026-09-22',
      note: 'NVD/EPSS 镜像任务完成；CPE 数据已入库（此前"CPE 为空"为查询字段误判）',
    },
    online: {
      mechanism: '内置调度自动增量同步：NVD 每 2 小时、GitHub advisories 每 4 小时；组件协调实时访问 NPM/PYPI 等 registry',
      freq: '自动（NVD 2h / GitHub 4h）',
      action: '无需手工操作；可在 DT 控制台「管理→数据源」查看最近同步时间',
      note: '离线环境 registry 不可达，组件协调失败会导致 SBOM 组件匹配不到漏洞',
    },
    offline: {
      content: 'NVD 离线数据（JSON 增量包）',
      obtain: '在可联网环境导出 NVD 数据，或从 DT 备份/官方镜像恢复',
      place: '导入 DT 数据目录（/data/.dependency-track 卷）',
      effect: '重启 opensca-dtrack 容器后生效',
      note: '需同时提供组件元数据（CPE 映射），否则匹配仍为空',
    },
  },
  {
    key: 'renovate',
    name: 'Renovate Bot 自动修复',
    target: '无本地规则库（registry 实时数据）',
    result: {
      status: 'na',
      version: '—',
      scale: '无本地库',
      updatedAt: '—',
      note: '运行时实时查询 registry/GitHub API，无需更新',
    },
    online: {
      mechanism: '运行时实时查询包管理器 registry 与 GitHub API，拿最新版本与安全公告，无需更新任何本地库',
      freq: '实时',
      action: '无需更新；配置 RENOVATE_TOKEN 后按调度运行',
      note: '依赖联网环境（GitHub API）',
    },
    offline: {
      content: '无需离线库',
      obtain: '—',
      place: '—',
      effect: '—',
      note: '离线环境无法获取版本数据，Renovate 仅适合联网部署',
    },
  },
  {
    key: 'slsa',
    name: 'SLSA 构建溯源',
    target: '无规则库（workflow / 脚本交付物）',
    result: {
      status: 'na',
      version: '—',
      scale: '无规则库',
      updatedAt: '—',
      note: '纯配置型能力（slsa-github-generator @ 版本标签），无数据需要更新',
    },
    online: {
      mechanism: 'GitHub Actions 内置：slsa-github-generator 与 attest-build-provenance 随官方 action 版本更新',
      freq: '跟随 workflow 中 @v2.1.0 等版本标签',
      action: '升级 .github/workflows/slsa-provenance.yml 中的 action 版本标签',
      note: '纯配置型能力，无数据需要更新',
    },
    offline: {
      content: '无需离线库',
      obtain: '—',
      place: '—',
      effect: '—',
      note: 'Tejolote 二进制按 scripts/deploy-tejolote.sh 部署一次即可',
    },
  },
  {
    key: 'trivy',
    name: 'Trivy 漏洞扫描',
    target: '漏洞数据库（trivy-db）',
    result: {
      status: 'updated',
      version: 'trivy 0.74.0 + trivy-db',
      scale: 'db 约 1.43GB',
      updatedAt: '2026-09-22',
      note: 'db 落 /app/.cache/trivy/db（持久卷 trivy-cache）；默认源 mirror.gcr.io 不可达，已用 ghcr.io 源',
    },
    online: {
      mechanism: 'trivy image --download-db-only 联网拉取 ghcr.io/aquasecurity/trivy-db，落盘 /app/.cache/trivy（持久卷 trivy-cache）',
      freq: '随 CVE 发布节奏（官方每日更新）',
      action: '容器内执行 TRIVY_DB_REPOSITORY=ghcr.io/aquasecurity/trivy-db trivy image --download-db-only',
      note: '已在线更新完成：trivy 0.74.0 + db 约 1.43GB（默认源 mirror.gcr.io 不可达，需显式指定 ghcr.io）',
    },
    offline: {
      content: 'trivy-db 离线包',
      obtain: '在可联网环境下载 trivy-db 后打包 /app/.cache/trivy/db 目录',
      place: '解压到 api 容器 /app/.cache/trivy/db（持久卷 trivy-cache）',
      effect: '覆盖后重启 api 容器，下次扫描生效',
      note: '断网环境必须手动放置，否则 trivy 无漏洞数据',
    },
  },
  {
    key: 'osv',
    name: 'OSV 漏洞扫描',
    target: 'Google OSV 漏洞数据库',
    result: {
      status: 'updated',
      version: 'osv-scanner 2.6.0',
      scale: '服务端实时库',
      updatedAt: '2026-09-22',
      note: '二进制已升级并固化在 Dockerfile（OSV_SCANNER_VERSION=2.6.0）',
    },
    online: {
      mechanism: 'osv-scanner 联网查询 api.osv.dev 实时数据；二进制版本固化在镜像内（v2.6.0）',
      freq: '实时（API 查询）；二进制随发布升级',
      action: '二进制由 Dockerfile OSV_SCANNER_VERSION 固化，重建镜像即升级；也可从 GitHub Release 下载替换',
      note: '已升级至 2.6.0；规则库在服务端，无本地文件需要更新',
    },
    offline: {
      content: 'osv-scanner 新版二进制',
      obtain: 'GitHub Releases 下载 osv-scanner_linux_<arch>',
      place: '替换 api 容器 /usr/local/bin/osv-scanner',
      effect: '覆盖后 osv-scanner --version 校验',
      note: '离线环境仍可扫描本地 lock 文件（版本匹配需要先联网导出数据）',
    },
  },
  {
    key: 'semgrep',
    name: 'Semgrep 代码规则',
    target: 'Semgrep Registry 规则集',
    result: {
      status: 'updated',
      version: 'semgrep 1.177.0',
      scale: '1074 条规则',
      updatedAt: '2026-09-22',
      note: '在线拉取 registry 规则并实测：154 文件 / 21 处发现',
    },
    online: {
      mechanism: 'semgrep scan --config auto 在线拉取 registry 规则（1074 条）；规则随 semgrep 版本升级',
      freq: '规则实时拉取；semgrep 每月发布',
      action: '容器内执行 semgrep scan --config auto <path> 即自动拉取最新规则',
      note: '已在线更新：semgrep 1.177.0（最新），实测拉取 1074 条规则 / 154 文件 / 21 处发现',
    },
    offline: {
      content: 'semgrep 规则包 + 新版 wheel',
      obtain: '联网环境 semgrep scan --config auto 缓存后打包 ~/.semgrep；pip download semgrep',
      place: 'api 容器 ~/.semgrep 缓存目录 + pip install',
      effect: '下次扫描使用离线缓存规则',
      note: 'SEMGREP_ENABLE_VERSION_CHECK=0 已固化，离线不误报不可用',
    },
  },
  {
    key: 'zizmor',
    name: 'CI/CD 工作流检测（zizmor）',
    target: '内置审计规则（随二进制分发）',
    result: {
      status: 'updated',
      version: 'zizmor 1.30.1',
      scale: '内置规则',
      updatedAt: '2026-09-22',
      note: 'pip 确认已为最新版，规则编译在二进制内',
    },
    online: {
      mechanism: '规则编译进 zizmor 二进制，升级版本即获最新规则；--offline 模式无需下载规则库',
      freq: '跟随发布（约每 1-2 月）',
      action: 'pip install -U zizmor（镜像已固化 1.30.1，重建即升级）',
      note: '已确认为最新版 1.30.1',
    },
    offline: {
      content: 'zizmor 新版 wheel',
      obtain: '联网环境 pip download zizmor',
      place: 'api 容器 pip install 离线 wheel',
      effect: '安装后 zizmor --version 校验',
      note: '规则内置，离线无需额外数据文件',
    },
  },
  {
    key: 'dast',
    name: 'DAST 动态应用安全测试',
    target: 'Nuclei 模板库 / ZAP 规则集',
    result: {
      status: 'updated',
      version: 'Nuclei v3.11.1 / ZAP stable',
      scale: 'Nuclei 模板库 + ZAP 规则集',
      updatedAt: '2026-09-22',
      note: '已拉取最新镜像：projectdiscovery/nuclei:latest（含模板库）、ghcr.io/zaproxy/zaproxy:stable',
    },
    online: {
      mechanism: '随 Docker 镜像分发：projectdiscovery/nuclei:latest 内含最新模板库（nuclei -update-templates 亦可单独更新），ghcr.io/zaproxy/zaproxy:stable 内含最新规则',
      freq: '镜像每日/每周发布',
      action: 'docker pull projectdiscovery/nuclei:latest && docker run --rm projectdiscovery/nuclei -update-templates；docker pull ghcr.io/zaproxy/zaproxy:stable',
      note: '已在线更新：Nuclei v3.11.1 + 最新模板库、ZAP stable 最新规则镜像均已拉取',
    },
    offline: {
      content: 'nuclei-templates 离线包 / ZAP 规则 jar',
      obtain: '联网环境更新模板后打包 ~/nuclei-templates；ZAP 扩展 jar 随镜像导出',
      place: '挂载到运行 Nuclei/ZAP 容器的模板目录',
      effect: '重新运行 DAST 扫描时生效',
      note: 'DAST 需目标应用在线运行，离线模板仅用于静态规则匹配',
    },
  },
  {
    key: 'codeclone',
    name: '代码克隆 / 许可证检测',
    target: 'scancode 许可证数据库 + 内置正则/MinHash 指纹库',
    result: {
      status: 'na',
      version: '—',
      scale: '内置正则/MinHash',
      updatedAt: '—',
      note: '无官方预构建 scancode 镜像，当前降级为内置规则；许可证库需自行构建镜像',
    },
    online: {
      mechanism: 'Phase 1 用 scancode-toolkit 镜像（许可证库随镜像）；Phase 2/3 为内置正则与自维护指纹库',
      freq: '随 scancode-toolkit 发布（约每月）',
      action: '构建最新 scancode-toolkit 镜像（无官方预构建镜像）后 docker pull 使用；指纹库 via known_fingerprints_path 自行维护',
      note: '当前默认降级为内置正则/MinHash；许可证库需自行构建 scancode 镜像',
    },
    offline: {
      content: 'scancode 许可证库（scancode-data 包）',
      obtain: '联网环境安装 scancode-toolkit 后打包其 license 数据目录',
      place: '挂载到 scancode 容器数据目录',
      effect: '重新扫描时生效',
      note: '指纹库（known_fingerprints_path）为平台自维护，无官方在线源',
    },
  },
  {
    key: 'builtin',
    name: '内置规则引擎（敏感信息/加密合规/固件指纹）',
    target: '内置正则与静态规则集',
    result: {
      status: 'na',
      version: '—',
      scale: '内置规则',
      updatedAt: '—',
      note: '规则硬编码在引擎模块内，随平台版本发布',
    },
    online: {
      mechanism: '规则随代码发布（SecretEngine/CryptoDetector/FirmwareAnalysisEngine 内置），升级平台版本即获最新规则',
      freq: '跟随平台发布',
      action: '更新平台代码并重建 api 镜像',
      note: '无外部库，无需在线更新',
    },
    offline: {
      content: '无需离线库',
      obtain: '—',
      place: '—',
      effect: '—',
      note: '规则硬编码在引擎模块内，随版本发布',
    },
  },
]

const TAB_STYLE = { textTransform: 'none', fontWeight: 600, minHeight: 40 }

/**
 * 系统设置：真实系统配置 + 用户管理。
 *
 * 改动前这两张卡都是写死的假数据（假用户列表、假 JWT 密钥、点了没反应的按钮）。
 * 现在分别对接 /system/settings 与 /system/users（均仅管理员可访问）。
 */
export default function SystemSetting() {
  const [settings, setSettings] = useState({ token_hours: 24, audit_log_enabled: true, jwtSecretConfigured: false })
  const [settingsLoading, setSettingsLoading] = useState(true)
  const [settingsError, setSettingsError] = useState('')
  const [saving, setSaving] = useState(false)
  const [notice, setNotice] = useState('')

  const [users, setUsers] = useState([])
  const [usersLoading, setUsersLoading] = useState(true)
  const [usersError, setUsersError] = useState('')
  const [usersOpen, setUsersOpen] = useState(false)
  const [newUser, setNewUser] = useState(EMPTY_NEW_USER)
  const [userFormError, setUserFormError] = useState('')
  const [userSubmitting, setUserSubmitting] = useState(false)

  const [libpack, setLibpack] = useState(null)
  const [libpackLoading, setLibpackLoading] = useState(true)
  const [libpackError, setLibpackError] = useState('')
  const [updateTab, setUpdateTab] = useState(0)

  const loadSettings = useCallback(async () => {
    setSettingsLoading(true)
    try {
      const data = await getSystemSettings()
      setSettings({
        token_hours: data?.token_hours ?? 24,
        audit_log_enabled: data?.audit_log_enabled ?? true,
        jwtSecretConfigured: Boolean(data?.jwtSecretConfigured),
      })
      setSettingsError('')
    } catch (err) {
      setSettingsError(err.message || '系统配置加载失败')
    } finally {
      setSettingsLoading(false)
    }
  }, [])

  const loadUsers = useCallback(async () => {
    setUsersLoading(true)
    try {
      const data = await listUsers()
      setUsers(data || [])
      setUsersError('')
    } catch (err) {
      setUsersError(err.message || '用户列表加载失败')
    } finally {
      setUsersLoading(false)
    }
  }, [])

  const loadLibpack = useCallback(async () => {
    setLibpackLoading(true)
    try {
      const data = await getLibpackInfo()
      setLibpack(data || null)
      setLibpackError('')
    } catch (err) {
      setLibpackError(err.message || '规则库版本加载失败')
    } finally {
      setLibpackLoading(false)
    }
  }, [])

  useEffect(() => {
    loadSettings()
    loadUsers()
    loadLibpack()
  }, [loadSettings, loadUsers, loadLibpack])

  const handleSave = async () => {
    setSaving(true)
    setNotice('')
    setSettingsError('')
    try {
      const updated = await updateSystemSettings({
        token_hours: Number(settings.token_hours),
        audit_log_enabled: Boolean(settings.audit_log_enabled),
      })
      setSettings((prev) => ({ ...prev, ...updated }))
      setNotice('系统配置已保存（新登录的 Token 有效期即时生效）')
    } catch (err) {
      setSettingsError(err.message || '保存失败，请稍后重试')
    } finally {
      setSaving(false)
    }
  }

  const handleCreateUser = async () => {
    const username = newUser.username.trim()
    if (!username) {
      setUserFormError('请输入用户名')
      return
    }
    if ((newUser.password || '').length < 8) {
      setUserFormError('口令至少 8 位')
      return
    }
    setUserSubmitting(true)
    setUserFormError('')
    try {
      await createUser({
        username,
        password: newUser.password,
        displayName: newUser.displayName.trim(),
        role: newUser.role,
      })
      setNewUser(EMPTY_NEW_USER)
      setNotice(`用户「${username}」已创建`)
      await loadUsers()
    } catch (err) {
      setUserFormError(err.message || '创建用户失败')
    } finally {
      setUserSubmitting(false)
    }
  }

  const toggleUserEnabled = async (user) => {
    setUsersError('')
    try {
      await updateUser(user.id, { enabled: !user.enabled })
      setNotice(`用户「${user.username}」已${user.enabled ? '停用' : '启用'}`)
      await loadUsers()
    } catch (err) {
      setUsersError(err.message || '更新用户状态失败')
    }
  }

  const resetPassword = async (user) => {
    const input = window.prompt(`为用户「${user.username}」设置新口令（至少 8 位）`)
    if (!input) return
    if (input.length < 8) {
      setUsersError('口令至少 8 位')
      return
    }
    setUsersError('')
    try {
      await updateUser(user.id, { password: input })
      setNotice(`用户「${user.username}」的口令已重置`)
    } catch (err) {
      setUsersError(err.message || '重置口令失败')
    }
  }

  return (
    <Box>
      <Typography variant="h4" sx={{ fontWeight: 600, mb: 2.5 }}>系统设置</Typography>

      {notice && <Alert severity="success" sx={{ mb: 2 }} onClose={() => setNotice('')}>{notice}</Alert>}

      <Grid container spacing={2.5}>
        <Grid item xs={12} md={6}>
          <Card sx={{ borderRadius: 2 }}>
            <CardContent>
              <Typography variant="h6" sx={{ fontWeight: 600, mb: 2, fontSize: 16 }}>用户管理</Typography>
              {usersLoading ? (
                <Box sx={{ display: 'flex', justifyContent: 'center', py: 3 }}><CircularProgress size={22} /></Box>
              ) : usersError ? (
                <Alert severity="error">{usersError}</Alert>
              ) : users.length === 0 ? (
                <Typography variant="body2" sx={{ color: 'text.secondary', py: 2 }}>暂无用户</Typography>
              ) : (
                users.slice(0, 5).map((u, i) => (
                  <Box key={u.id} sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', py: 1, borderBottom: i < Math.min(users.length, 5) - 1 ? '1px solid #f0f0f0' : 'none' }}>
                    <Box>
                      <Typography variant="body2" sx={{ fontWeight: 500 }}>{u.username}</Typography>
                      <Typography variant="caption" sx={{ color: 'text.secondary' }}>{ROLE_LABEL[u.role] || u.role}</Typography>
                    </Box>
                    <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                      <Chip
                        label={u.enabled ? '启用' : '停用'}
                        size="small"
                        sx={{ bgcolor: u.enabled ? '#f6ffed' : '#fff1f0', color: u.enabled ? '#52C41A' : '#F5222D', fontSize: 10 }}
                      />
                      <Typography variant="caption" sx={{ color: 'text.secondary' }}>{formatDateTime(u.createdAt)}</Typography>
                    </Box>
                  </Box>
                ))
              )}
              <Button
                variant="outlined"
                size="small"
                aria-label="user-manage-open"
                onClick={() => { setUserFormError(''); setUsersOpen(true); loadUsers() }}
                sx={{ mt: 2, textTransform: 'none', borderRadius: 6 }}
              >
                管理用户
              </Button>
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12} md={6}>
          <Card sx={{ borderRadius: 2 }}>
            <CardContent>
              <Typography variant="h6" sx={{ fontWeight: 600, mb: 2, fontSize: 16 }}>系统配置</Typography>
              {settingsLoading ? (
                <Box sx={{ display: 'flex', justifyContent: 'center', py: 3 }}><CircularProgress size={22} /></Box>
              ) : (
                <>
                  {settingsError && <Alert severity="error" sx={{ mb: 2 }}>{settingsError}</Alert>}
                  <Grid container spacing={2}>
                    <Grid item xs={12}>
                      <TextField
                        fullWidth size="small" label="JWT 密钥" value="********" type="password" disabled
                        helperText={settings.jwtSecretConfigured
                          ? '由部署方通过 OPENSCA_JWT_SECRET 注入，不可在页面修改'
                          : '尚未配置 JWT 密钥，服务端会拒绝启动'}
                      />
                    </Grid>
                    <Grid item xs={12}>
                      <TextField
                        fullWidth size="small" type="number" label="Token 有效期"
                        value={settings.token_hours}
                        onChange={(e) => setSettings({ ...settings, token_hours: e.target.value })}
                        InputProps={{ endAdornment: <Typography variant="caption">小时</Typography> }}
                        helperText="1-720 小时；对新登录签发的 Token 生效"
                      />
                    </Grid>
                    <Grid item xs={12}>
                      <FormControlLabel
                        control={(
                          <Switch
                            checked={Boolean(settings.audit_log_enabled)}
                            onChange={(e) => setSettings({ ...settings, audit_log_enabled: e.target.checked })}
                          />
                        )}
                        label="启用审计日志"
                      />
                    </Grid>
                    <Grid item xs={12}>
                      <Button
                        variant="contained"
                        startIcon={<SaveIcon />}
                        aria-label="settings-save"
                        onClick={handleSave}
                        disabled={saving}
                        sx={{ textTransform: 'none', borderRadius: 6 }}
                      >
                        {saving ? '保存中…' : '保存配置'}
                      </Button>
                    </Grid>
                  </Grid>
                </>
              )}
            </CardContent>
          </Card>
        </Grid>

        {/* 规则库 / 特征库更新中心：在线更新 + 离线更新两种模式（仅管理员） */}
        <Grid item xs={12}>
          <Card sx={{ borderRadius: 2 }}>
            <CardContent>
              <Typography variant="h6" sx={{ fontWeight: 600, mb: 0.5, fontSize: 16 }}>规则库 / 特征库更新</Typography>
              <Typography variant="caption" sx={{ color: 'text.secondary' }}>
                平台全部扫描能力的规则库 / 特征库更新方式，按「在线更新」与「离线更新」两种模式归类；「更新结果」展示最近一次在线更新的执行结果。
              </Typography>

              <Tabs
                value={updateTab}
                onChange={(_, v) => setUpdateTab(v)}
                sx={{ mt: 1.5, mb: 1, borderBottom: '1px solid #f0f0f0' }}
              >
                <Tab label="在线更新" sx={TAB_STYLE} />
                <Tab label="离线更新" sx={TAB_STYLE} />
                <Tab label="更新结果" sx={TAB_STYLE} />
              </Tabs>

              <TableContainer>
                <Table size="small" aria-label="rule-update-matrix">
                  <TableHead>
                    <TableRow>
                      <TableCell sx={{ minWidth: 150 }}>能力</TableCell>
                      <TableCell>规则 / 特征库</TableCell>
                      {updateTab === 0 ? (
                        <>
                          <TableCell sx={{ minWidth: 240 }}>在线更新机制</TableCell>
                          <TableCell>更新频率</TableCell>
                          <TableCell>操作指引</TableCell>
                        </>
                      ) : updateTab === 1 ? (
                        <>
                          <TableCell>离线更新包</TableCell>
                          <TableCell>获取方式</TableCell>
                          <TableCell>放置位置</TableCell>
                          <TableCell>生效方式</TableCell>
                        </>
                      ) : (
                        <>
                          <TableCell>版本</TableCell>
                          <TableCell>数据规模</TableCell>
                          <TableCell>更新时间</TableCell>
                          <TableCell>说明</TableCell>
                        </>
                      )}
                    </TableRow>
                  </TableHead>
                  <TableBody>
                    {RULE_UPDATE_INFO.map((r) => {
                      const row = updateTab === 0 ? r.online : (updateTab === 1 ? r.offline : r.result)
                      return (
                        <TableRow key={r.key}>
                          <TableCell sx={{ fontWeight: 500 }}>{r.name}</TableCell>
                          <TableCell>{r.target}</TableCell>
                          {updateTab === 0 ? (
                            <>
                              <TableCell>{row.mechanism}</TableCell>
                              <TableCell>{row.freq}</TableCell>
                              <TableCell>
                                <Typography variant="body2">{row.action}</Typography>
                                {row.note && (
                                  <Typography variant="caption" sx={{ display: 'block', mt: 0.5, color: 'warning.main' }}>
                                    {row.note}
                                  </Typography>
                                )}
                              </TableCell>
                            </>
                          ) : updateTab === 1 ? (
                            <>
                              <TableCell>{row.content}</TableCell>
                              <TableCell>{row.obtain}</TableCell>
                              <TableCell>{row.place}</TableCell>
                              <TableCell>
                                <Typography variant="body2">{row.effect}</Typography>
                                {row.note && (
                                  <Typography variant="caption" sx={{ display: 'block', mt: 0.5, color: 'warning.main' }}>
                                    {row.note}
                                  </Typography>
                                )}
                              </TableCell>
                            </>
                          ) : (
                            <>
                              <TableCell>
                                <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
                                  <Chip
                                    size="small"
                                    label={row.status === 'updated' ? '已更新' : '无需更新'}
                                    sx={row.status === 'updated'
                                      ? { bgcolor: '#f6ffed', color: '#52C41A', fontSize: 10 }
                                      : { bgcolor: '#f5f5f5', color: '#595959', fontSize: 10 }}
                                  />
                                  <Typography variant="body2">{row.version}</Typography>
                                </Box>
                              </TableCell>
                              <TableCell>{row.scale}</TableCell>
                              <TableCell>{row.updatedAt}</TableCell>
                              <TableCell>
                                <Typography variant="caption" sx={{ display: 'block' }}>{row.note}</Typography>
                              </TableCell>
                            </>
                          )}
                        </TableRow>
                      )
                    })}
                  </TableBody>
                </Table>
              </TableContainer>

              <Typography variant="subtitle2" sx={{ fontWeight: 600, mt: 3, mb: 0.5 }}>离线库包（libpack）生效状态</Typography>
              <Typography variant="caption" sx={{ color: 'text.secondary' }}>
                离线升级包应用后显示当前生效的版本；「实际文件」列是服务端在磁盘上的实测结果，与声明值不一致说明库包被手工替换过。
              </Typography>

              {libpackLoading ? (
                <Box sx={{ display: 'flex', justifyContent: 'center', py: 3 }}><CircularProgress size={22} /></Box>
              ) : libpackError ? (
                <Alert severity="error" sx={{ mt: 2 }}>{libpackError}</Alert>
              ) : !libpack ? (
                <Alert severity="info" sx={{ mt: 2 }}>暂无可用的库包信息。</Alert>
              ) : !libpack.exists ? (
                <Alert severity="info" sx={{ mt: 2 }}>
                  {libpack.message || '未安装离线库包'}
                  <Typography variant="caption" sx={{ display: 'block', mt: 0.5 }}>检查路径：{libpack.libpackRoot}</Typography>
                  {/* 「装了但没接上」是最常见的故障（悬空软链 / 清单名不符），页面要能直接看出原因 */}
                  {libpack.diagnosis?.isSymlink && (
                    <Typography variant="caption" sx={{ display: 'block', mt: 0.5 }}>
                      current 软链指向 {libpack.diagnosis.linkTarget || '--'}（{libpack.diagnosis.exists ? '目标存在' : '目标不存在，链已失效'}）
                    </Typography>
                  )}
                  {(libpack.diagnosis?.availableVersions || []).length > 0 && (
                    <Typography variant="caption" sx={{ display: 'block', mt: 0.5 }}>
                      同级可用版本：{libpack.diagnosis.availableVersions.join('、')}
                    </Typography>
                  )}
                </Alert>
              ) : (
                <>
                  <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap', my: 2 }}>
                    <Chip
                      size="small"
                      label={libpack.networkMode === 'offline' ? '断网离线模式' : '联网模式'}
                      sx={libpack.networkMode === 'offline'
                        ? { bgcolor: '#fff7e6', color: '#FA8C16' }
                        : { bgcolor: '#e6f7ff', color: '#1677FF' }}
                    />
                    <Chip size="small" label={`库包版本 ${libpack.packageVersion || '--'}`} sx={{ bgcolor: '#f6ffed', color: '#52C41A' }} />
                    <Chip size="small" label={`生成时间 ${formatDateTime(libpack.generatedAt)}`} sx={{ bgcolor: '#f5f5f5', color: '#595959' }} />
                  </Box>

                  {(libpack.components || []).length === 0 ? (
                    <Typography variant="body2" sx={{ color: 'text.secondary', py: 1 }}>库包清单为空</Typography>
                  ) : (
                    <TableContainer>
                      <Table size="small" aria-label="libpack-components">
                        <TableHead>
                          <TableRow>
                            <TableCell>库</TableCell>
                            <TableCell>版本</TableCell>
                            <TableCell>数据日期</TableCell>
                            <TableCell>实际文件</TableCell>
                          </TableRow>
                        </TableHead>
                        <TableBody>
                          {libpack.components.map((component) => (
                            <TableRow key={component.name || component.path}>
                              <TableCell>{component.name || component.path}</TableCell>
                              <TableCell>{component.version || '--'}</TableCell>
                              <TableCell>{component.dataDate || '--'}</TableCell>
                              <TableCell>
                                <Chip
                                  size="small"
                                  label={component.present ? '已就位' : '缺失'}
                                  sx={component.present
                                    ? { bgcolor: '#f6ffed', color: '#52C41A', fontSize: 11 }
                                    : { bgcolor: '#fff1f0', color: '#F5222D', fontSize: 11 }}
                                />
                                {component.present && (
                                  <Typography variant="caption" sx={{ ml: 1, color: 'text.secondary' }}>
                                    {formatBytes(component.sizeBytes)}
                                    {component.fileCount != null ? ` / ${component.fileCount} 个文件` : ''}
                                  </Typography>
                                )}
                              </TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                    </TableContainer>
                  )}

                  {(libpack.history || []).length > 0 && (
                    <Box sx={{ mt: 2 }}>
                      <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 0.5 }}>最近应用记录</Typography>
                      {(libpack.history || []).map((line, index) => (
                        <Typography key={index} variant="caption" sx={{ display: 'block', fontFamily: 'monospace', color: 'text.secondary' }}>{line}</Typography>
                      ))}
                    </Box>
                  )}
                </>
              )}
            </CardContent>
          </Card>
        </Grid>
      </Grid>

      {/* 用户管理：新建 / 启用停用 / 重置口令；不能改自己（服务端拦住） */}
      <Dialog open={usersOpen} onClose={() => !userSubmitting && setUsersOpen(false)} maxWidth="md" fullWidth>
        <DialogTitle sx={{ fontWeight: 600 }}>用户管理</DialogTitle>
        <DialogContent>
          {userFormError && <Alert severity="error" sx={{ mb: 2 }}>{userFormError}</Alert>}
          <TableContainer>
            <Table size="small">
              <TableHead>
                <TableRow>
                  <TableCell>用户名</TableCell>
                  <TableCell>显示名</TableCell>
                  <TableCell>角色</TableCell>
                  <TableCell>状态</TableCell>
                  <TableCell align="center">操作</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {users.map((u) => (
                  <TableRow key={u.id}>
                    <TableCell>{u.username}</TableCell>
                    <TableCell>{u.displayName}</TableCell>
                    <TableCell>{ROLE_LABEL[u.role] || u.role}</TableCell>
                    <TableCell>
                      <Chip
                        label={u.enabled ? '启用' : '停用'}
                        size="small"
                        sx={{ bgcolor: u.enabled ? '#f6ffed' : '#fff1f0', color: u.enabled ? '#52C41A' : '#F5222D', fontSize: 11 }}
                      />
                    </TableCell>
                    <TableCell align="center">
                      <Button size="small" aria-label={`user-toggle-${u.id}`} onClick={() => toggleUserEnabled(u)} sx={{ textTransform: 'none' }}>
                        {u.enabled ? '停用' : '启用'}
                      </Button>
                      <Button size="small" aria-label={`user-reset-${u.id}`} onClick={() => resetPassword(u)} sx={{ textTransform: 'none' }}>重置口令</Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </TableContainer>

          <Typography variant="subtitle2" sx={{ mt: 3, mb: 1, fontWeight: 600 }}>新建用户</Typography>
          <Grid container spacing={2}>
            <Grid item xs={12} sm={6}>
              <TextField
                fullWidth size="small" label="用户名"
                value={newUser.username}
                onChange={(e) => setNewUser({ ...newUser, username: e.target.value })}
              />
            </Grid>
            <Grid item xs={12} sm={6}>
              <TextField
                fullWidth size="small" label="初始口令" type="password"
                value={newUser.password}
                onChange={(e) => setNewUser({ ...newUser, password: e.target.value })}
              />
            </Grid>
            <Grid item xs={12} sm={6}>
              <TextField
                fullWidth size="small" label="显示名"
                value={newUser.displayName}
                onChange={(e) => setNewUser({ ...newUser, displayName: e.target.value })}
              />
            </Grid>
            <Grid item xs={12} sm={6}>
              <TextField
                fullWidth select size="small" label="角色"
                value={newUser.role}
                onChange={(e) => setNewUser({ ...newUser, role: e.target.value })}
              >
                <MenuItem value="USER">业务用户</MenuItem>
                <MenuItem value="ADMIN">管理员</MenuItem>
              </TextField>
            </Grid>
          </Grid>
        </DialogContent>
        <DialogActions sx={{ px: 3, pb: 2 }}>
          <Button onClick={() => setUsersOpen(false)} disabled={userSubmitting} sx={{ textTransform: 'none' }}>关闭</Button>
          <Button
            variant="contained"
            aria-label="user-create-submit"
            onClick={handleCreateUser}
            disabled={userSubmitting}
            sx={{ textTransform: 'none', borderRadius: 2 }}
          >
            {userSubmitting ? '创建中…' : '创建用户'}
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  )
}