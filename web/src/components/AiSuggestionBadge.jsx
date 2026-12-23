import React, { useState } from 'react'
import Chip from '@mui/material/Chip'
import Tooltip from '@mui/material/Tooltip'
import CircularProgress from '@mui/material/CircularProgress'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import PsychotherapyIcon from '@mui/icons-material/Psychology'
import ErrorOutlineIcon from '@mui/icons-material/ErrorOutline'
import api from '../api/client'

/**
 * AI **误报判定**标签（注意：这是"是不是误报"，不是"该怎么修"）。
 *
 * Props:
 *   findingId  - 风险发现的 ID
 *   onResult   - 回调，返回 AI 判定结果
 *
 * 失败语义（重要）：接口出错时**保持"无结论"并显示可读错误**，绝不回落到演示数据。
 * 之前这里会 `setSuggestion(getMockResult(severity))`，把一个编造的
 * `fp_probability` 渲染成"AI 误报分析结果"，而且 `error` 状态从未被渲染——
 * 用户看到的是**没有任何错误提示的假结论**，这与 `OPENSCA_ENABLE_MOCK_DATA=false`
 * （"避免把样例数据当作真实评估结论"）的既定原则直接冲突。
 * 需要"该怎么修"时，请使用「生成修复建议」（服务端生成、需人工审核、不回写业务数据）。
 */
export default function AiSuggestionBadge({ findingId, onResult }) {
  const [loading, setLoading] = useState(false)
  const [suggestion, setSuggestion] = useState(null)
  const [error, setError] = useState('')

  const handleClick = async () => {
    if (loading || suggestion) return
    setLoading(true)
    setError('')

    try {
      const data = await api.post(`/ai/findings/${findingId}/suggestion`)
      const rawResult = data?.suggestion || data || {}
      const degraded = Boolean(data?.degraded || data?.suggestion?.source === 'rule' || rawResult.source === 'rule')
      const result = { ...rawResult, _degraded: degraded, _reason: data?.reason || rawResult.explanation || '' }
      setSuggestion(result)
      if (onResult) onResult(result)
    } catch (err) {
      // 不编造结论：清空结果 + 展示可读错误，用户可选择重试
      setSuggestion(null)
      setError(err?.message || 'AI 误报分析暂不可用，请稍后重试')
    } finally {
      setLoading(false)
    }
  }

  if (error) {
    return (
      <Tooltip title={error} arrow placement="bottom">
        <Chip
          icon={<ErrorOutlineIcon sx={{ fontSize: 16 }} />}
          label="AI 分析失败（无结论）"
          size="small"
          variant="outlined"
          onClick={handleClick}
          sx={{
            cursor: 'pointer',
            fontWeight: 500,
            fontSize: 11,
            borderColor: '#D4380D',
            color: '#D4380D',
            bgcolor: '#FFF2E8',
            '&:hover': { opacity: 0.85 },
          }}
        />
      </Tooltip>
    )
  }

  if (suggestion) {
    const fpProbability = Number(suggestion.fp_probability)
    const degraded = Boolean(suggestion._degraded)
    return (
      <Tooltip
        title={
          <Box>
            <Typography variant="caption" sx={{ fontWeight: 600, display: 'block', mb: 0.5 }}>
              {degraded ? '规则兜底结果（非 AI 模型判定，仅供辅助）' : 'AI 误报分析结果（仅供参考，以人工复核为准）'}
            </Typography>
            {degraded && suggestion._reason ? (
              <Typography variant="caption" sx={{ display: 'block', mb: 0.5 }}>
                降级原因: {suggestion._reason}
              </Typography>
            ) : null}
            <Typography variant="caption" sx={{ display: 'block' }}>
              {suggestion.explanation || '基于规则综合判定'}
            </Typography>
            {Number.isFinite(fpProbability) ? (
              <Typography variant="caption" sx={{ display: 'block', mt: 0.5, opacity: 0.7 }}>
                误报概率: {(fpProbability * 100).toFixed(1)}%
              </Typography>
            ) : null}
          </Box>
        }
        arrow
        placement="bottom"
      >
        <Chip
          icon={<PsychotherapyIcon sx={{ fontSize: 16 }} />}
          label={degraded ? (suggestion.is_fp ? '规则兜底：疑似误报' : '规则兜底：有效') : (suggestion.is_fp ? 'AI: 疑似误报' : 'AI: 确认有效')}
          size="small"
          variant="outlined"
          sx={{
            cursor: 'pointer',
            fontWeight: 500,
            fontSize: 11,
            borderColor: suggestion.is_fp ? '#FA8C16' : '#52C41A',
            color: suggestion.is_fp ? '#FA8C16' : '#52C41A',
            bgcolor: suggestion.is_fp ? '#FFF7E6' : '#F6FFED',
            '&:hover': { opacity: 0.85 },
          }}
        />
      </Tooltip>
    )
  }

  if (loading) {
    return (
      <Chip
        icon={<CircularProgress size={14} sx={{ ml: 0.5 }} />}
        label="AI 分析中..."
        size="small"
        variant="outlined"
        sx={{ fontWeight: 400, fontSize: 11, opacity: 0.7 }}
      />
    )
  }

  return (
    <Chip
      icon={<PsychotherapyIcon sx={{ fontSize: 16 }} />}
      label="AI 误报分析"
      size="small"
      variant="outlined"
      onClick={handleClick}
      sx={{
        cursor: 'pointer',
        fontWeight: 500,
        fontSize: 11,
        borderColor: '#722ED1',
        color: '#722ED1',
        bgcolor: '#F9F0FF',
        transition: 'all 0.2s',
        '&:hover': { bgcolor: '#EFDBFF', transform: 'scale(1.05)' },
      }}
    />
  )
}
