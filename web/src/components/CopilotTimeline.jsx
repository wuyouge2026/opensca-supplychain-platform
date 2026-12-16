import React, { useState } from 'react'
import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import Collapse from '@mui/material/Collapse'
import Typography from '@mui/material/Typography'

/**
 * Copilot 过程时间线（SSE 流式对话的过程可视化）。
 *
 * 两种形态：
 * - **live**（streaming=true）：流式期间内联渲染，最新一条高亮（copilot-timeline-current）；
 *   流结束由父级卸载（最终消息上换持久化折叠条）。
 * - **persisted**（streaming=false）：刷新后从 V35 process_json 回放，默认折叠，
 *   折叠条显示步数与总耗时，点击展开/收起。
 *
 * 展示口径：phase → 「思考中…」；tool_call → 「调用工具 X（参数摘要）」；
 * tool_result → 「工具完成 · N 条 · 210ms」/「X：查询失败（原因）」；
 * answer_delta/answer → 「回答生成（N 字）/回答完成」。answer_delta 不逐条重复正文
 * （正文已经在气泡里），避免时间线与回答竞相刷屏。
 */

/** 单条时间线 → 一行可读文本。 */
export function timelineEntryText(entry) {
  if (!entry) return ''
  if (entry.kind === 'phase') {
    return entry.phase === 'answer' ? '组织回答…' : '思考中…'
  }
  if (entry.kind === 'tool_call') {
    const summary = entry.summary ? `（${entry.summary}）` : ''
    return `调用工具 ${entry.tool || '工具'}${summary}`
  }
  if (entry.kind === 'tool_result') {
    if (entry.ok === false) {
      return `${entry.tool || '工具'}：查询失败（${entry.error || '原因未知'}）`
    }
    const parts = ['工具完成']
    if (entry.rows != null) parts.push(`${entry.rows} 条`)
    if (entry.durationMs != null) parts.push(`${entry.durationMs}ms`)
    return parts.join(' · ')
  }
  if (entry.kind === 'answer_delta') {
    const length = (entry.text || '').length
    return length > 0 ? `回答生成（${length} 字）` : '回答中…'
  }
  if (entry.kind === 'answer') return '回答完成'
  return ''
}

/** 毫秒 → 人读耗时：<1s 显示 Nms，≥1s 显示 x.y s。 */
export function formatDuration(ms) {
  if (ms == null || Number.isNaN(Number(ms))) return ''
  const value = Number(ms)
  if (value < 1000) return `${Math.round(value)}ms`
  return `${(value / 1000).toFixed(1)}s`
}

/** 只读工具阶段的条目才值得在时间线里出现（answer_delta 的正文在气泡里）。 */
function visibleEntries(timeline) {
  if (!Array.isArray(timeline)) return []
  return timeline.filter((entry) => entry && entry.kind !== 'answer_delta')
}

function TimelineEntries({ entries, currentKey }) {
  return (
    <Box component="ul" sx={{ m: 0, p: 0, listStyle: 'none' }}>
      {entries.map((entry, index) => {
        const isCurrent = currentKey != null && index === currentKey
        return (
          <Box
            key={`${entry.t || 'e'}-${index}`}
            component="li"
            data-testid={isCurrent ? 'copilot-timeline-current' : 'copilot-timeline-entry'}
            sx={{
              display: 'flex',
              alignItems: 'center',
              gap: 0.75,
              py: 0.15,
              color: entry.ok === false ? 'warning.main' : 'text.secondary',
              fontWeight: isCurrent ? 600 : 400,
              fontSize: 12,
              lineHeight: 1.6,
            }}
          >
            <Box
              sx={{
                width: 6,
                height: 6,
                borderRadius: '50%',
                flexShrink: 0,
                bgcolor: entry.ok === false
                  ? 'warning.main'
                  : isCurrent ? 'primary.main' : 'text.disabled',
              }}
            />
            <Typography
              component="span"
              data-testid="copilot-timeline-text"
              sx={{ fontSize: 12, lineHeight: 1.6, wordBreak: 'break-word' }}
            >
              {timelineEntryText(entry)}
            </Typography>
          </Box>
        )
      })}
    </Box>
  )
}

/**
 * @param {object} props
 * @param {Array<{t: string, kind: string, tool?: string, summary?: string, ok?: boolean,
 *     rows?: number, durationMs?: number, error?: string, phase?: string}>} props.timeline
 * @param {boolean} [props.streaming] live 形态（流式进行中）
 * @param {number} [props.durationMs] 整轮耗时（持久化折叠条显示）
 * @param {string|number} [props.messageKey] 折叠条 testid 的稳定键（消息 id 或下标）
 */
export default function CopilotTimeline({ timeline, streaming = false, durationMs, messageKey = 0 }) {
  const [expanded, setExpanded] = useState(false)
  const entries = visibleEntries(timeline)
  if (!entries.length && !streaming) return null

  // live：只显示工具/阶段过程，最新一条高亮
  if (streaming) {
    return (
      <Box
        data-testid="copilot-live-timeline"
        sx={{
          mt: 0.75,
          pt: 0.75,
          borderTop: '1px dashed',
          borderColor: 'divider',
          width: '100%',
        }}
      >
        <TimelineEntries entries={entries} currentKey={entries.length - 1} />
      </Box>
    )
  }

  const key = String(messageKey)
  const durationLabel = formatDuration(durationMs)
  return (
    <Box sx={{ mt: 0.75, pt: 0.75, borderTop: '1px dashed', borderColor: 'divider', width: '100%' }}>
      <Button
        data-testid={`copilot-process-toggle-${key}`}
        size="small"
        aria-expanded={expanded}
        onClick={() => setExpanded((value) => !value)}
        sx={{
          textTransform: 'none',
          fontSize: 11.5,
          minWidth: 0,
          px: 0.75,
          py: 0.25,
          color: 'text.secondary',
          justifyContent: 'flex-start',
        }}
      >
        {`处理过程 · ${entries.length} 步${durationLabel ? ` · ${durationLabel}` : ''} ${expanded ? '▲' : '▼'}`}
      </Button>
      <Collapse in={expanded} unmountOnExit>
        <Box data-testid={`copilot-process-list-${key}`} sx={{ pl: 1, pb: 0.5 }}>
          <TimelineEntries entries={entries} />
        </Box>
      </Collapse>
    </Box>
  )
}
