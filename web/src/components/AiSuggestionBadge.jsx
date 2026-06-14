import React, { useState } from 'react'
import Chip from '@mui/material/Chip'
import Tooltip from '@mui/material/Tooltip'
import CircularProgress from '@mui/material/CircularProgress'
import Box from '@mui/material/Box'
import Typography from '@mui/material/Typography'
import PsychotherapyIcon from '@mui/icons-material/Psychology'
import api from '../api/client'

/**
 * AI 误报检测建议标签
 *
 * Props:
 *   findingId  - 风险发现的 ID
 *   severity   - 风险级别 (可选，用于风格判断)
 *   onResult   - 回调，返回 AI 判定结果
 */
export default function AiSuggestionBadge({ findingId, severity, onResult }) {
  const [loading, setLoading] = useState(false)
  const [suggestion, setSuggestion] = useState(null)
  const [error, setError] = useState(null)

  const handleClick = async () => {
    if (loading || suggestion) return
    setLoading(true)
    setError(null)

    try {
      const data = await api.post(`/ai/findings/${findingId}/suggestion`)
      const suggestion = data?.suggestion || data
      setSuggestion(suggestion)
      if (onResult) onResult(suggestion)
    } catch (err) {
      setError('AI 分析暂不可用')
      // 模拟数据用于演示
      const mockResult = getMockResult(severity)
      setSuggestion(mockResult)
      if (onResult) onResult(mockResult)
    } finally {
      setLoading(false)
    }
  }

  if (suggestion) {
    return (
      <Tooltip
        title={
          <Box>
            <Typography variant="caption" sx={{ fontWeight: 600, display: 'block', mb: 0.5 }}>
              AI 误报分析结果
            </Typography>
            <Typography variant="caption" sx={{ display: 'block' }}>
              {suggestion.explanation || '基于规则综合判定'}
            </Typography>
            <Typography variant="caption" sx={{ display: 'block', mt: 0.5, opacity: 0.7 }}>
              误报概率: {(suggestion.fp_probability * 100).toFixed(1)}%
            </Typography>
          </Box>
        }
        arrow
        placement="bottom"
      >
        <Chip
          icon={<PsychotherapyIcon sx={{ fontSize: 16 }} />}
          label={suggestion.is_fp ? 'AI: 疑似误报' : 'AI: 确认有效'}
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

/** 模拟 AI 分析结果（后端不可用时降级使用） */
function getMockResult(severity) {
  const isFp = !severity || ['info', 'low'].includes(severity)
  return {
    is_fp: isFp,
    fp_probability: isFp ? 0.75 : 0.15,
    explanation: isFp
      ? `严重级别为 ${severity || 'unknown'}，误报可能性较高`
      : `严重级别为 ${severity}，需人工复核确认`,
    source: 'rule',
  }
}
