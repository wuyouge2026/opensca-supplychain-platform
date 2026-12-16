import React from 'react'
import Box from '@mui/material/Box'
import FormControlLabel from '@mui/material/FormControlLabel'
import ListSubheader from '@mui/material/ListSubheader'
import MenuItem from '@mui/material/MenuItem'
import Switch from '@mui/material/Switch'
import TextField from '@mui/material/TextField'
import Tooltip from '@mui/material/Tooltip'
import Typography from '@mui/material/Typography'

/**
 * Copilot 输入框上方的工具栏（V36，对齐参考 UI 的 CyberStrikeAI 布局）。
 *
 * 五个字段（自左向右）：
 * 1. 编排模式（单代理 / 深度委派）——深度委派仅对后端白名单角色（deepAgents）开放，
 *    其余角色禁用并给 tooltip 说明；
 * 2. 工作区（不绑定 / 最近项目）——映射为 resourceType='project' + resourceId；
 * 3. 人机协同（确认闸门开关）——关闭时显示警示色提示「部分安全动作将自动执行」；
 * 4. 角色（智能体选择器，从页面头部收进工具栏，抽屉与页面共用本组件）；
 * 5. 模型通道（默认通道 / 管理员配置的启用通道）。
 *
 * 组件是**受控**的：所有取值与回调由父级（CopilotDrawer / CopilotPage）持有，
 * 本组件不持任何状态，也不直接发请求——保持两个表面共用一份工具栏语义。
 */

/** 编排模式选项。 */
export const ORCHESTRATION_OPTIONS = [
  { value: 'single', label: '单代理', hint: '当前助手独立回答（默认）' },
  { value: 'deep', label: '深度委派', hint: '主代理可经 task 工具按需委派其他助手' },
]

/** HITL 关闭时的警示文案（与后端安全清单语义一致）。 */
export const HITL_OFF_WARNING = '部分安全动作将自动执行（报告/建议/取消扫描/复核）'

/** 工具栏整体 testid 前缀遵循 copilot-* 约定。 */
export default function CopilotToolbar({
  // 角色
  agents,
  agentGroups,
  agentId,
  onAgentChange,
  // 编排模式
  mode = 'single',
  onModeChange,
  deepAgents = [],
  // 工作区
  workspaces = [],
  workspaceValue = '',
  onWorkspaceChange,
  // 人机协同
  hitl = true,
  onHitlChange,
  // 模型通道
  channels = [],
  channelId = '',
  onChannelChange,
  disabled = false,
}) {
  // deep 是否对当前角色可用：角色不在白名单时禁用编排模式选择器并给 tooltip
  const deepAllowed = Boolean(agentId && deepAgents.includes(agentId))
  const modeDisabled = disabled || !deepAllowed

  const grouped = (agentGroups && typeof agentGroups === 'object'
    ? Object.entries(agentGroups)
    : []
  )
    .map(([groupId, label]) => ({
      groupId,
      label,
      items: agents.filter((item) => item.group === groupId),
    }))
    .filter((group) => group.items.length)
  const flatAgents = grouped.length ? [] : [{ groupId: 'all', label: null, items: agents }]

  return (
    <Box
      data-testid="copilot-toolbar"
      sx={{
        display: 'flex',
        alignItems: 'center',
        flexWrap: 'wrap',
        gap: 0.75,
        px: { xs: 1.5, md: 2 },
        py: 0.75,
        borderTop: '1px solid',
        borderBottom: '1px solid',
        borderColor: 'divider',
        bgcolor: 'action.hover',
      }}
    >
      {/* 1. 编排模式：深度委派仅白名单角色可用 */}
      <Tooltip
        title={deepAllowed
          ? '深度委派：主代理可把独立子任务交给其他助手完整查询'
          : '深度委派仅支持风险评估助手与扫描诊断助手'}
      >
        <TextField
          select
          size="small"
          label="编排模式"
          value={mode}
          disabled={modeDisabled}
          onChange={(event) => onModeChange?.(event.target.value)}
          data-testid="copilot-mode-select"
          sx={{ minWidth: 118, '& .MuiOutlinedInput-root': { fontSize: 12.5, borderRadius: 1.5 } }}
        >
          {ORCHESTRATION_OPTIONS.map((option) => (
            <MenuItem
              key={option.value}
              value={option.value}
              data-testid={`copilot-mode-${option.value}`}
              disabled={option.value === 'deep' && !deepAllowed}
            >
              <Box>
                <Typography sx={{ fontSize: 12.5, lineHeight: 1.3 }}>{option.label}</Typography>
                <Typography sx={{ fontSize: 10.5, color: 'text.secondary', lineHeight: 1.3 }}>
                  {option.hint}
                </Typography>
              </Box>
            </MenuItem>
          ))}
        </TextField>
      </Tooltip>

      {/* 2. 工作区：不绑定 / 最近项目（映射为会话资源绑定） */}
      <TextField
        select
        size="small"
        label="工作区"
        value={workspaceValue}
        disabled={disabled}
        onChange={(event) => onWorkspaceChange?.(event.target.value)}
        data-testid="copilot-workspace-select"
        sx={{ minWidth: 132, '& .MuiOutlinedInput-root': { fontSize: 12.5, borderRadius: 1.5 } }}
      >
        <MenuItem value="" data-testid="copilot-workspace-none">不绑定</MenuItem>
        {workspaces.map((project) => (
          <MenuItem
            key={project.id}
            value={String(project.id)}
            data-testid={`copilot-workspace-${project.id}`}
          >
            <Typography noWrap sx={{ fontSize: 12.5, maxWidth: 180 }}>
              {project.name || `项目 #${project.id}`}
            </Typography>
          </MenuItem>
        ))}
      </TextField>

      {/* 3. 人机协同：默认开启=确认闸门；关闭=安全清单动作自动执行 */}
      <Tooltip title={hitl ? '写操作需确认后执行（默认）' : HITL_OFF_WARNING}>
        <FormControlLabel
          data-testid="copilot-hitl-toggle"
          sx={{ m: 0 }}
          control={(
            <Switch
              size="small"
              checked={hitl}
              disabled={disabled}
              onChange={(event) => onHitlChange?.(event.target.checked)}
              inputProps={{ 'aria-label': 'copilot-hitl-toggle' }}
              color={hitl ? 'primary' : 'warning'}
            />
          )}
          label={(
            <Typography
              data-testid="copilot-hitl-label"
              sx={{ fontSize: 12, fontWeight: 500, color: hitl ? 'text.primary' : 'warning.main' }}
            >
              人机协同
            </Typography>
          )}
        />
      </Tooltip>

      {/* 4. 角色：从页面头部收进工具栏（抽屉与页面共用） */}
      <TextField
        select
        size="small"
        label="角色"
        value={agentId || ''}
        disabled={disabled || !agents.length}
        onChange={(event) => onAgentChange?.(event.target.value)}
        data-testid="copilot-agent-select"
        sx={{
          flex: 1,
          minWidth: 150,
          '& .MuiOutlinedInput-root': { fontSize: 12.5, borderRadius: 1.5 },
          '& .MuiSelect-select': { py: 0.5 },
        }}
      >
        {(grouped.length ? grouped : flatAgents).flatMap((group) => [
          group.label ? (
            <ListSubheader
              key={`grp-${group.groupId}`}
              data-testid={`copilot-agent-group-${group.groupId}`}
              sx={{ fontSize: 11, fontWeight: 600, lineHeight: '28px', minHeight: 28, bgcolor: 'background.paper' }}
            >
              {group.label}
            </ListSubheader>
          ) : null,
          ...group.items.map((agent) => (
            <MenuItem key={agent.id} value={agent.id} data-testid={`copilot-agent-${agent.id}`}>
              <Box sx={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-start', minWidth: 0 }}>
                <Typography sx={{ fontSize: 12.5, fontWeight: 500, lineHeight: 1.35 }}>
                  {agent.name}
                </Typography>
                <Typography noWrap sx={{ fontSize: 10.5, color: 'text.secondary', lineHeight: 1.35 }}>
                  {agent.description}
                </Typography>
              </Box>
            </MenuItem>
          )),
        ])}
      </TextField>

      {/* 5. 模型通道：默认通道 + 管理员配置的启用通道 */}
      <TextField
        select
        size="small"
        label="模型通道"
        value={channelId}
        disabled={disabled}
        onChange={(event) => onChannelChange?.(event.target.value)}
        data-testid="copilot-channel-select"
        sx={{ minWidth: 140, '& .MuiOutlinedInput-root': { fontSize: 12.5, borderRadius: 1.5 } }}
      >
        <MenuItem value="" data-testid="copilot-channel-default">默认通道</MenuItem>
        {channels.map((channel) => (
          <MenuItem key={channel.id} value={channel.id} data-testid={`copilot-channel-${channel.id}`}>
            <Box sx={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-start', minWidth: 0 }}>
              <Typography sx={{ fontSize: 12.5, fontWeight: 500, lineHeight: 1.35 }}>
                {channel.name}
              </Typography>
              <Typography noWrap sx={{ fontSize: 10.5, color: 'text.secondary', lineHeight: 1.35 }}>
                {channel.model}
              </Typography>
            </Box>
          </MenuItem>
        ))}
      </TextField>

      {/* HITL 关闭警示（工具栏第二行，警示色——与开关的 warning 同源） */}
      {!hitl ? (
        <Box sx={{ width: '100%' }}>
          <Typography data-testid="copilot-hitl-warning" sx={{ fontSize: 11.5, color: 'warning.main', lineHeight: 1.6 }}>
            ⚠ {HITL_OFF_WARNING}
          </Typography>
        </Box>
      ) : null}
    </Box>
  )
}
