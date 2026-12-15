/**
 * 5 项供应链安全能力的卡片正文（描述 / 要点 / 操作按钮）。
 *
 * 为什么抽出来：能力页与「工具与引擎 → 单工具页」都要用，抄两份迟早不一致。
 * 与 constants/toolInventory.js 的 key 基本一致，唯一差异：能力侧写 slsa，清单侧写 provenance
 * （见 toolOps.js 的 TOOL_OPS_KEY_ALIAS，同一处别名解析）。
 */
import AccountTreeIcon from '@mui/icons-material/AccountTree'
import AutorenewIcon from '@mui/icons-material/Autorenew'
import BugReportIcon from '@mui/icons-material/BugReport'
import CheckCircleOutlineIcon from '@mui/icons-material/CheckCircleOutline'
import FactCheckIcon from '@mui/icons-material/FactCheck'
import ScheduleIcon from '@mui/icons-material/Schedule'
import VerifiedIcon from '@mui/icons-material/Verified'

/** 仓库文件在 GitHub 上的地址（私有仓库，需登录后可见）：按钮指向真实文件，不再指向不存在的接口。 */
const REPO_BLOB = 'https://github.com/changyuchao/opensca-supplychain-platform/blob/master'

export const CAPABILITY_STATUS = {
  ready: { label: '已集成', color: 'success', icon: CheckCircleOutlineIcon },
  deployed: { label: '已部署', color: 'success', icon: CheckCircleOutlineIcon },
  configured: { label: '已配置', color: 'success', icon: CheckCircleOutlineIcon },
  pending: { label: '待配置', color: 'warning', icon: ScheduleIcon },
}

export const CAPABILITY_TOOLS = [
  {
    key: 'depreach',
    name: 'DepReach 可达性分析',
    category: '可达性分析',
    status: 'ready',
    icon: <AccountTreeIcon />,
    color: '#13C2C2',
    desc: '在传统 SCA 依赖漏洞匹配之上，进一步判断漏洞函数是否被项目代码实际调用（REACHABLE），过滤"装了但没用到"的误报，直达真实可利用风险。',
    points: [
      '语言支持：Java（完整调用图）/ JavaScript / Python（静态可达）',
      '多语言离线验证 32/32 用例通过（severity/CVE/purl 标准化）',
      'pip 模块自动发现，无需手工配置 depreach_path',
      'LLM 辅助高危漏洞可达性判断（可选开关）',
    ],
    actions: [
      { label: '在风险中心看本引擎检出', kind: 'route', path: '/risks?source=depreach' },
      { label: '引擎模块源码', href: `${REPO_BLOB}/opensca_scanner/opensca_scanner/core/engines/depreach_engine.py`, external: true },
    ],
  },
  {
    key: 'guarddog',
    name: 'GuardDog 恶意包检测',
    category: '恶意包检测',
    status: 'ready',
    icon: <BugReportIcon />,
    color: '#F5222D',
    desc: 'Datadog 开源的恶意软件包检测器（v3.2.0）。采用"能力 + 威胁指标"关联模型：仅检测到网络/进程等能力不算恶意，能力与可疑行为同文件命中才判为风险。',
    points: [
      '规则集：YARA 特征 + 73 条能力/威胁规则',
      '风险评分 0-10：演示恶意包检出 risk_score=9.4（high_risk）',
      '检出外传（threat-network-exfiltration）、下载执行、base64 动态执行等',
      '离线环境已固化 top-packages 缓存，避免启动时联网刷新失败',
    ],
    actions: [
      { label: '在风险中心看本引擎检出', kind: 'route', path: '/risks?source=guarddog' },
      { label: '去扫描中心新建扫描', kind: 'route', path: '/scans' },
      { label: '引擎模块源码', href: `${REPO_BLOB}/opensca_scanner/opensca_scanner/core/engines/guarddog_engine.py`, external: true },
    ],
  },
  {
    key: 'dtrack',
    name: 'OWASP Dependency-Track',
    category: 'SBOM 管理',
    status: 'deployed',
    icon: <FactCheckIcon />,
    color: '#722ed1',
    desc: '事实标准的 SBOM 漏洞管理平台（v4.14.4 bundled）。与 OpenSCA 已有的 Trivy CycloneDX SBOM 输出直接对接：上传后自动解析组件清单，结合 NVD/GitHub 等漏洞数据源持续跟踪。',
    points: [
      '独立容器 opensca-dtrack 已部署；默认停着——首启会拉全量 NVD 镜像（数 GB），实测会把 Docker Desktop 拖垮，要用时再启',
      '首启空库：需在控制台启用 NVD / EPSS 数据源同步，并重新上传 SBOM（上一轮的 126 组件随数据卷一并丢失）',
      '首次登录强制改密流程已打通（初始 admin/admin，已按 scripts/dtrack-sbom-demo.sh 的默认密码改密）',
      '离线环境仅组件清单入库；联网后自动同步 NVD 漏洞数据',
    ],
    actions: [
      { label: '启动 DT（命令）', command: 'docker compose -f docker-compose.dtrack.yml up -d', note: '首启会拉全量 NVD 镜像（数 GB），建议机器空闲时跑，并用 docker logs -f opensca-dtrack 观察；扛不住就先 docker stop opensca-dtrack（手停不会被自动拉起，数据不丢）' },
      // 控制台地址由部署方注入（VITE_DTRACK_URL）：留空时按钮不打开新窗口，
      // 避免生产包把用户带到开发机的 localhost。见 web/.env.example。
      { label: '打开控制台', href: import.meta.env.VITE_DTRACK_URL || '', external: true },
      { label: 'SBOM 上传命令', command: 'bash scripts/dtrack-sbom-demo.sh', note: '按仓库 scripts/dtrack-sbom-demo.sh 走：把 CycloneDX SBOM POST 到 Dependency-Track 的 /api/v1/bom（需先配 DT_API_KEY）' },
    ],
  },
  {
    key: 'renovate',
    name: 'Renovate Bot 自动修复',
    category: '自动修复',
    status: 'pending',
    icon: <AutorenewIcon />,
    color: '#FA8C16',
    desc: '功能最完整的依赖更新机器人（社区最活跃）。自动升级依赖并可直接修复已知漏洞版本：安全更新（securityUpdates）+ 稳定期（stabilityDays）双保险，通过 PR 一键合并。',
    points: [
      '自托管部署：docker-compose.renovate.yml（profile=renovate 隔离）',
      'RENOVATE_SECURITY_UPDATES 开启：漏洞版本升级不受 major 限制',
      'PR 频率限流 2 条/小时，避免刷屏',
      '需在 .env 填 RENOVATE_TOKEN（GitHub PAT）后即可运行；策略见仓库根 renovate.json',
      '平台侧闭环已接通：POST /api/scans/repo（按仓库扫描，CI/PR 触发）→ 结果落库；',
      '同仓库同分支连续扫描自动复测（升级 PR 合并后自动判定 FIXED / STILL_PRESENT）',
    ],
    actions: [
      { label: '配置说明', kind: 'setup' },
    ],
    setup: {
      needs: 'RENOVATE_TOKEN（GitHub PAT）——其余项已在 .env 就绪（RENOVATE_REPOSITORIES 已指向 changyuchao/opensca-supplychain-platform）',
      steps: [
        '建 fine-grained PAT（github.com/settings/personal-access-tokens/new）：Repository access 选 Only select repositories → changyuchao/opensca-supplychain-platform',
        'Permissions 勾 Contents: Read and write、Pull requests: Read and write，以及 Issues: Read and write（依赖看板要开 issue）',
        '用脚本写入（不回显、不进 shell 历史，只改 .env 那一行）：pwsh -File scripts/set-renovate-token.ps1',
        '策略在仓库根 renovate.json：安全告警随时提 PR，补丁/次版本合并成一个 PR，major 单独成 PR；PR 限流 2 条/小时',
      ],
      commands: [
        '# 写入 token（交互式，不回显）',
        'pwsh -File scripts/set-renovate-token.ps1',
        '# 空跑（lookup：只查不建 PR），通过后再实跑',
        'pwsh -File scripts/set-renovate-token.ps1 -DryRun',
        'docker compose --profile renovate -f docker-compose.renovate.yml run --rm renovate',
      ],
    },
  },
  {
    key: 'slsa',
    name: 'SLSA 构建溯源',
    category: '构建溯源',
    status: 'configured',
    icon: <VerifiedIcon />,
    color: '#1677FF',
    desc: '为构建产物生成可验证的供应链来源证明。GitHub Actions 场景用 slsa-github-generator（SLSA Level 3）与原生 attest-build-provenance（Sigstore 签名）；灵活构建观察场景用 OpenSSF Tejolote。',
    points: [
      '.github/workflows/slsa-provenance.yml：tag v* 时生成 intoto 溯源',
      'ci.yml：镜像构建后 attest-build-provenance（Build L2，Sigstore）',
      'Tejolote：对任意构建命令做观察并输出 in-toto v2 溯源',
      '需 GitHub 联网环境实际执行（离线环境已交付全部配置）',
    ],
    actions: [
      { label: '查看 workflow（GitHub）', href: `${REPO_BLOB}/.github/workflows/slsa-provenance.yml`, external: true },
      { label: 'Tejolote 部署命令', command: 'bash scripts/deploy-tejolote.sh', note: '装一次 Tejolote 二进制；之后可对任意构建命令做观察并输出 in-toto v2 溯源' },
    ],
  },
]
