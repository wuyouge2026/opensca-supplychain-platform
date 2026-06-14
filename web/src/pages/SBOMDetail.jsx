import React, { useState } from 'react'
import { useParams } from 'react-router-dom'
import Grid from '@mui/material/Grid'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Typography from '@mui/material/Typography'
import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import Chip from '@mui/material/Chip'
import List from '@mui/material/List'
import ListItem from '@mui/material/ListItem'
import ListItemButton from '@mui/material/ListItemButton'
import ListItemIcon from '@mui/material/ListItemIcon'
import ListItemText from '@mui/material/ListItemText'
import Collapse from '@mui/material/Collapse'
import FileDownloadIcon from '@mui/icons-material/FileDownload'
import IosShareIcon from '@mui/icons-material/IosShare'
import FolderOpenIcon from '@mui/icons-material/FolderOpen'
import InsertDriveFileIcon from '@mui/icons-material/InsertDriveFile'
import ExpandLess from '@mui/icons-material/ExpandLess'
import ExpandMore from '@mui/icons-material/ExpandMore'
import { severityColor } from '../utils'

const dependencyTree = [
  {
    name: 'spring-boot-app',
    version: '1.0.0',
    children: [
      {
        name: 'spring-boot-starter-web',
        version: '3.1.0',
        children: [
          { name: 'spring-core', version: '6.0.10', vulns: 1, score: 45, license: 'Apache 2.0' },
          { name: 'spring-webmvc', version: '6.0.10', vulns: 0, score: 10, license: 'Apache 2.0' },
          { name: 'jackson-databind', version: '2.15.2', vulns: 2, score: 65, license: 'Apache 2.0' },
        ],
      },
      {
        name: 'spring-boot-starter-data-jpa',
        version: '3.1.0',
        children: [
          { name: 'hibernate-core', version: '6.2.5', vulns: 1, score: 35, license: 'LGPL' },
          { name: 'spring-data-jpa', version: '3.1.0', vulns: 0, score: 5, license: 'Apache 2.0' },
        ],
      },
      {
        name: 'logback-classic',
        version: '1.4.8',
        children: [
          { name: 'logback-core', version: '1.4.8', vulns: 0, score: 5, license: 'EPL 1.0' },
        ],
      },
    ],
  },
]

function TreeNode({ node, depth = 0, onSelect, selected }) {
  const [open, setOpen] = useState(depth < 2)
  const hasChildren = node.children && node.children.length > 0
  const isSelected = selected === node

  return (
    <Box>
      <ListItemButton
        selected={isSelected}
        onClick={() => {
          if (hasChildren) setOpen(!open)
          onSelect(node)
        }}
        sx={{ pl: 1.5 + depth * 2, borderRadius: 1, mb: 0.2 }}
      >
        <ListItemIcon sx={{ minWidth: 28 }}>
          {hasChildren ? (
            open ? <ExpandLess fontSize="small" /> : <ExpandMore fontSize="small" />
          ) : (
            <InsertDriveFileIcon fontSize="small" sx={{ color: node.vulns > 0 ? '#f97316' : '#94a3b8' }} />
          )}
        </ListItemIcon>
        <ListItemText
          primary={node.name}
          secondary={node.version}
          primaryTypographyProps={{ fontSize: 13, fontWeight: isSelected ? 600 : 400 }}
          secondaryTypographyProps={{ fontSize: 11 }}
        />
        {node.score !== undefined && (
          <Typography variant="caption" sx={{ fontWeight: 600, color: node.score >= 40 ? '#dc2626' : '#22c55e' }}>
            {node.score}
          </Typography>
        )}
      </ListItemButton>
      {hasChildren && (
        <Collapse in={open}>
          {node.children.map((child, i) => (
            <TreeNode key={i} node={child} depth={depth + 1} onSelect={onSelect} selected={selected} />
          ))}
        </Collapse>
      )}
    </Box>
  )
}

export default function SBOMDetail() {
  const { projectName } = useParams()
  const [selectedNode, setSelectedNode] = useState(null)

  const rootNode = dependencyTree[0]
  const detail = selectedNode || rootNode

  return (
    <Box>
      {/* Header */}
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 3 }}>
        <Box>
          <Typography variant="h5" sx={{ fontWeight: 600 }}>{projectName || rootNode.name}</Typography>
          <Typography variant="body2" sx={{ color: 'text.secondary' }}>SBOM 详情 | v{rootNode.version}</Typography>
        </Box>
        <Box sx={{ display: 'flex', gap: 1 }}>
          <Button variant="outlined" startIcon={<FileDownloadIcon />} sx={{ textTransform: 'none' }}>下载</Button>
          <Button variant="contained" startIcon={<IosShareIcon />} sx={{ textTransform: 'none' }}>导出</Button>
        </Box>
      </Box>

      <Grid container spacing={2}>
        {/* Left: Dependency Tree */}
        <Grid item xs={12} md={4}>
          <Card sx={{ borderRadius: 2, height: '100%', maxHeight: 'calc(100vh - 200px)', overflow: 'auto' }}>
            <CardContent>
              <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 1 }}>依赖树</Typography>
              <List dense disablePadding>
                <TreeNode node={rootNode} onSelect={setSelectedNode} selected={detail} />
              </List>
            </CardContent>
          </Card>
        </Grid>

        {/* Right: Detail Panel */}
        <Grid item xs={12} md={8}>
          <Card sx={{ borderRadius: 2 }}>
            <CardContent>
              <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 2 }}>组件详情</Typography>

              {/* Basic Info */}
              <Card variant="outlined" sx={{ borderRadius: 2, mb: 2 }}>
                <CardContent sx={{ py: 2 }}>
                  <Grid container spacing={2}>
                    <Grid item xs={4}>
                      <Typography variant="caption" sx={{ color: 'text.secondary' }}>名称</Typography>
                      <Typography variant="body2" sx={{ fontWeight: 500 }}>{detail.name}</Typography>
                    </Grid>
                    <Grid item xs={4}>
                      <Typography variant="caption" sx={{ color: 'text.secondary' }}>版本</Typography>
                      <Typography variant="body2" sx={{ fontWeight: 500 }}>{detail.version}</Typography>
                    </Grid>
                    <Grid item xs={4}>
                      <Typography variant="caption" sx={{ color: 'text.secondary' }}>许可证</Typography>
                      <Typography variant="body2" sx={{ fontWeight: 500 }}>{detail.license || '-'}</Typography>
                    </Grid>
                  </Grid>
                </CardContent>
              </Card>

              {/* Vulnerabilities */}
              <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 1 }}>漏洞列表</Typography>
              <Card variant="outlined" sx={{ borderRadius: 2, mb: 2 }}>
                <List dense disablePadding>
                  {detail.vulns > 0 ? (
                    [
                      { id: 'CVE-2024-1234', severity: '高危', score: 7.5, desc: '远程代码执行漏洞' },
                      { id: 'CVE-2024-5678', severity: '中危', score: 5.2, desc: '信息泄露漏洞' },
                    ].slice(0, detail.vulns).map((v, i) => (
                      <ListItem key={i} divider>
                        <ListItemText
                          primary={v.id}
                          secondary={v.desc}
                          primaryTypographyProps={{ fontSize: 13, fontWeight: 500 }}
                          secondaryTypographyProps={{ fontSize: 12 }}
                        />
                        <Chip label={`${v.severity} ${v.score}`} size="small" sx={{ bgcolor: '#fef2f2', color: '#dc2626', fontSize: 11 }} />
                      </ListItem>
                    ))
                  ) : (
                    <ListItem>
                      <ListItemText primary="暂未发现漏洞" primaryTypographyProps={{ fontSize: 13, color: 'text.secondary' }} />
                    </ListItem>
                  )}
                </List>
              </Card>

              {/* Dependencies path */}
              <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 1 }}>依赖路径</Typography>
              <Card variant="outlined" sx={{ borderRadius: 2 }}>
                <CardContent sx={{ py: 1.5 }}>
                  <Typography variant="body2" sx={{ fontSize: 13, color: 'text.secondary' }}>
                    {detail === rootNode
                      ? '根节点 — 无上层依赖'
                      : `${rootNode.name} → ... → ${detail.name}@${detail.version}`
                    }
                  </Typography>
                </CardContent>
              </Card>
            </CardContent>
          </Card>
        </Grid>
      </Grid>
    </Box>
  )
}
