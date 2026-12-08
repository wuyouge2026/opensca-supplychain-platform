/**
 * 共享展示组件（阶段 B）：页头、区块卡、统计栅格、严重度标签、状态标签。
 *
 * 设计蓝本来自 CyberStrikeAI 参考前端的 ui.jsx（PageHeader/SectionCard/StatGrid/
 * StatCard/SeverityTag），改用本仓库的 MUI 技术栈实现，样式消费 styles/theme.css
 * 的 --os-* 变量（深浅色自动跟随）。
 *
 * 为什么要有这层：45 个页面重复写 `<Card>`+标题+内容、25 个页面重复写页头、
 * severity→颜色映射在 4+ 个页面各写一份。统一后页面只描述"有什么"，
 * 观感由这里和 theme.css 决定（阶段 B 的核心目的）。
 */
import Box from '@mui/material/Box'
import Card from '@mui/material/Card'
import Chip from '@mui/material/Chip'
import Typography from '@mui/material/Typography'
import { severityLabel } from '../utils'

/** 严重度 → 语义色（跟随主题 accent 体系，深浅色安全）。 */
const SEVERITY_TONE = {
  critical: { color: '#A8071A', bg: 'rgba(207,19,34,0.08)', border: 'rgba(207,19,34,0.3)' },
  high: { color: '#CF1322', bg: 'rgba(207,19,34,0.06)', border: 'rgba(207,19,34,0.25)' },
  medium: { color: '#D46B08', bg: 'rgba(250,140,22,0.08)', border: 'rgba(250,140,22,0.3)' },
  low: { color: '#389E0D', bg: 'rgba(82,196,26,0.08)', border: 'rgba(82,196,26,0.3)' },
  info: { color: 'var(--os-accent)', bg: 'var(--os-accent-light)', border: 'transparent' },
  none: { color: 'var(--os-text-2)', bg: 'var(--os-fill-0)', border: 'transparent' },
}

/** 严重度标签；未知值原样显示，颜色回退 none。 */
export function SeverityTag({ severity, label, size = 'small' }) {
  const key = String(severity || '').toLowerCase()
  const tone = SEVERITY_TONE[key] || SEVERITY_TONE.none
  const text = label || severityLabel[key] || severity || '—'
  return (
    <Chip
      label={text}
      size={size}
      variant="outlined"
      sx={{
        color: tone.color,
        bgcolor: tone.bg,
        borderColor: tone.border,
        fontWeight: 600,
        fontSize: 11,
        height: 22,
      }}
    />
  )
}

/** 页头：标题 + 描述 + 右侧操作区。替代各页手写的 h5/标题 + marginBottom 组合。 */
export function PageHeader({ title, description, extra, children }) {
  return (
    <Box className="os-page-header" sx={{ mb: 2.5 }}>
      <Box>
        <Typography className="os-page-title" variant="h5" sx={{ fontWeight: 650, letterSpacing: '-0.3px' }}>
          {title}
        </Typography>
        {description && (
          <Typography className="os-page-desc" variant="body2" sx={{ mt: 0.5, color: 'var(--os-text-2)' }}>
            {description}
          </Typography>
        )}
        {children}
      </Box>
      {extra && (
        <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap', alignItems: 'center' }}>{extra}</Box>
      )}
    </Box>
  )
}

/** 区块卡：圆角 12px 细边框卡 + 标题行 + 右侧 extra；正文默认 20px 内边距。 */
export function SectionCard({ title, description, extra, children, bodyPadding = 2, sx }) {
  return (
    <Card className="os-section-card" variant="outlined" sx={{ mb: 2.5, ...sx }}>
      {(title || extra) && (
        <Box sx={{
          display: 'flex', alignItems: 'center', justifyContent: 'space-between',
          px: 2.5, pt: 2, pb: description ? 1 : 0, flexWrap: 'wrap', gap: 1,
        }}>
          <Typography sx={{ fontSize: 15, fontWeight: 600, color: 'var(--os-text-0)' }}>
            {title}
          </Typography>
          {extra && <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>{extra}</Box>}
        </Box>
      )}
      {description && (
        <Box sx={{ px: 2.5, pb: 1 }}>
          <Typography variant="body2" sx={{ color: 'var(--os-text-2)' }}>{description}</Typography>
        </Box>
      )}
      <Box sx={{ px: bodyPadding === false ? 0 : 2.5, pb: bodyPadding === false ? 0 : 2.5, pt: title ? 1 : 2.5 }}>
        {children}
      </Box>
    </Card>
  )
}

/** 统计栅格：5 列（中屏 4 / 窄屏 2），条目由 StatCard 组成。 */
export function StatGrid({ metrics, columns = 5 }) {
  return (
    <Box
      className="os-stat-grid"
      sx={{
        display: 'grid',
        gridTemplateColumns: { xs: 'repeat(2, minmax(0,1fr))', md: `repeat(${columns}, minmax(0,1fr))` },
        gap: 2.5,
        mb: 2.5,
      }}
    >
      {metrics.map((metric) => (
        <StatCard key={metric.id || metric.label} {...metric} />
      ))}
    </Box>
  )
}

/**
 * 统计卡：标签 + 大数值 + 详情行；可点击（带箭头导航的 KPI 卡）或静态。
 * 数值支持 loading 占位（避免"0"被误读为真实值）。
 */
export function StatCard({ label, value, detail, tone, icon, onClick, loading = false }) {
  const clickable = Boolean(onClick)
  const accent = tone === 'accent' || !tone
  const inner = (
    <>
      <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
        <Typography variant="body2" sx={{ color: 'var(--os-text-2)' }}>{label}</Typography>
        {icon && <Box sx={{ color: accent ? 'var(--os-accent)' : tone, display: 'flex' }}>{icon}</Box>}
      </Box>
      <Typography
        sx={{
          mt: 1,
          fontSize: 30,
          fontWeight: 700,
          letterSpacing: '-0.5px',
          color: 'var(--os-text-0)',
          overflowWrap: 'anywhere',
        }}
      >
        {loading ? '…' : (value ?? '—')}
      </Typography>
      {detail && (
        <Typography variant="caption" sx={{ display: 'block', mt: 1, color: 'var(--os-text-2)', lineHeight: 1.6 }}>
          {detail}
        </Typography>
      )}
    </>
  )
  if (!clickable) {
    return (
      <Card variant="outlined" className="os-section-card" sx={{ p: 2 }}>
        {inner}
      </Card>
    )
  }
  return (
    <Card
      variant="outlined"
      className="os-section-card"
      onClick={onClick}
      sx={{
        p: 2, cursor: 'pointer',
        transition: 'border-color .15s ease',
        '&:hover': { borderColor: 'var(--os-accent)' },
      }}
    >
      {inner}
    </Card>
  )
}
