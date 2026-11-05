"""RuleHub 管理页（单文件 HTML，原生 JS 调用后端 API）。

为什么内联字符串而非静态文件：管理页只有一个页面，内联可随包分发、
避免静态资源路由与缓存问题（KISS）。
"""

ADMIN_PAGE_HTML = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>RuleHub 规则库/特征库中心</title>
<style>
  :root { --bg:#f5f7fa; --card:#fff; --line:#e3e8ef; --txt:#1f2937; --muted:#6b7280;
          --accent:#2563eb; --ok:#059669; --warn:#d97706; --err:#dc2626; }
  * { box-sizing:border-box; margin:0; padding:0; }
  body { font-family:"Segoe UI","Microsoft YaHei",sans-serif; background:var(--bg);
         color:var(--txt); padding:24px; }
  header { display:flex; align-items:center; gap:12px; margin-bottom:20px; }
  header h1 { font-size:20px; }
  header .ver { color:var(--muted); font-size:12px; }
  .card { background:var(--card); border:1px solid var(--line); border-radius:10px;
          padding:16px; margin-bottom:16px; }
  .row { display:flex; gap:10px; align-items:center; flex-wrap:wrap; }
  input, select, button { font-size:14px; padding:7px 10px; border:1px solid var(--line);
         border-radius:6px; background:#fff; }
  button { cursor:pointer; background:var(--accent); color:#fff; border:none; }
  button.ghost { background:#fff; color:var(--accent); border:1px solid var(--accent); }
  button.danger { background:#fff; color:var(--err); border:1px solid var(--err); }
  button:disabled { opacity:.5; cursor:not-allowed; }
  table { width:100%; border-collapse:collapse; font-size:13px; }
  th, td { text-align:left; padding:8px 10px; border-bottom:1px solid var(--line);
           vertical-align:top; }
  th { color:var(--muted); font-weight:600; background:#fafbfc; }
  .tag { display:inline-block; padding:1px 8px; border-radius:10px; font-size:12px; }
  .tag.sync { background:#dbeafe; color:#1d4ed8; }
  .tag.upload { background:#fef3c7; color:#92400e; }
  .muted { color:var(--muted); }
  .detail { background:#f8fafc; border-radius:8px; padding:10px; margin-top:8px; }
  pre { font-size:12px; overflow:auto; max-height:320px; background:#0f172a;
        color:#e2e8f0; padding:10px; border-radius:8px; }
  .toast { position:fixed; right:20px; bottom:20px; padding:10px 16px; border-radius:8px;
           color:#fff; font-size:14px; display:none; z-index:9; }
  .toast.ok { background:var(--ok); } .toast.err { background:var(--err); }
  code { background:#eef2f7; padding:1px 5px; border-radius:4px; font-size:12px; }
</style>
</head>
<body>
<header>
  <h1>RuleHub — 规则库 / 特征库中心</h1>
  <span class="ver" id="ver"></span>
</header>

<div class="card">
  <div class="row">
    <label>API Token</label>
    <input id="token" type="password" placeholder="粘贴 admin 或 reader Token" style="min-width:320px">
    <button class="ghost" onclick="saveToken()">保存到本机</button>
    <span class="muted">admin 可发布；reader 仅查询/下载</span>
  </div>
</div>

<div class="card">
  <div class="row" style="justify-content:space-between">
    <strong>规则通道（Channels）</strong>
    <div class="row">
      <input id="newName" placeholder="新通道名，如 jelly-templates">
      <select id="newKind"><option value="upload">upload（手动上传）</option>
        <option value="sync">sync（在线同步）</option></select>
      <input id="newDesc" placeholder="描述（可选）" style="min-width:200px">
      <button onclick="createChannel()">创建通道</button>
    </div>
  </div>
  <table id="channels" style="margin-top:12px">
    <thead><tr>
      <th>通道</th><th>类型</th><th>最新版本</th><th>文件数</th><th>发布时间</th><th>操作</th>
    </tr></thead>
    <tbody></tbody>
  </table>
</div>

<div id="detail"></div>

<div class="card">
  <strong>组件接入提示</strong>
  <p class="muted" style="margin-top:8px; line-height:1.9">
    各检测组件节点安装 <code>rulehub_client</code> 并配置
    <code>OPENSCA_LIBPACK_ROOT</code> 后执行定时更新：<br>
    <code>python -m rulehub_client update --hub http://&lt;rulehub&gt;:8300 --token &lt;reader-token&gt; --root /opt/opensca/libpack</code><br>
    常驻模式加 <code>--interval 3600</code>（每小时检查一次）。通道与 libpack 子目录映射见 README。
  </p>
</div>

<div class="toast" id="toast"></div>

<script>
let TOKEN = localStorage.getItem('rulehub_token') || '';
document.getElementById('token').value = TOKEN;
const API = '/api/v1';

function toast(msg, ok=true) {
  const t = document.getElementById('toast');
  t.textContent = msg; t.className = 'toast ' + (ok ? 'ok' : 'err');
  t.style.display = 'block';
  setTimeout(() => t.style.display = 'none', 3000);
}
function saveToken() {
  TOKEN = document.getElementById('token').value.trim();
  localStorage.setItem('rulehub_token', TOKEN);
  toast('Token 已保存'); loadChannels();
}
async function api(path, opts={}) {
  const headers = Object.assign({'Authorization': 'Bearer ' + TOKEN}, opts.headers||{});
  const resp = await fetch(API + path, Object.assign({}, opts, {headers}));
  if (!resp.ok) {
    let detail = resp.status;
    try { detail = (await resp.json()).detail || detail; } catch(e){}
    throw new Error(detail);
  }
  return resp.json();
}
async function loadVersion() {
  try { const h = await api('/health'); document.getElementById('ver').textContent = 'v' + h.version; } catch(e){}
}
async function loadChannels() {
  const data = await api('/channels');
  const tbody = document.querySelector('#channels tbody');
  tbody.innerHTML = '';
  for (const ch of data.channels) {
    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td><strong>${ch.name}</strong><div class="muted" style="max-width:360px">${ch.description||''}</div></td>
      <td><span class="tag ${ch.kind}">${ch.kind}</span></td>
      <td><code>${ch.latest_version || '—'}</code></td>
      <td>${ch.latest_version ? ch.version_count : '—'}</td>
      <td class="muted">${ch.latest_created_at || '—'}</td>
      <td>
        <div class="row">
          <button class="ghost" onclick="showDetail('${ch.name}')">版本/清单</button>
          <button class="ghost" onclick="uploadPkg('${ch.name}')">上传包</button>
          ${ch.kind === 'sync' ? `<button class="ghost" onclick="syncNow('${ch.name}')">立即同步</button>` : ''}
          ${ch.latest_version ? `<button class="ghost" onclick="download('${ch.name}')">下载全量</button>` : ''}
          <button class="danger" onclick="delChannel('${ch.name}')">删除</button>
        </div>
        <input type="file" id="file-${ch.name}" style="display:none"
               onchange="doUpload('${ch.name}', this.files[0])" accept=".tar.gz,.tgz,.zip,.tar">
      </td>`;
    tbody.appendChild(tr);
  }
}
async function createChannel() {
  const name = document.getElementById('newName').value.trim();
  const kind = document.getElementById('newKind').value;
  const description = document.getElementById('newDesc').value.trim();
  try {
    await api('/channels', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({name, kind, description})});
    toast('通道已创建: ' + name); loadChannels();
  } catch(e) { toast('创建失败: ' + e.message, false); }
}
async function delChannel(name) {
  if (!confirm('确认删除通道 ' + name + '？其全部版本与包将被移除。')) return;
  try { await api('/channels/' + name, {method:'DELETE'}); toast('已删除'); loadChannels(); }
  catch(e) { toast('删除失败: ' + e.message, false); }
}
function uploadPkg(name) { document.getElementById('file-' + name).click(); }
async function doUpload(name, file) {
  if (!file) return;
  const fd = new FormData(); fd.append('file', file);
  toast('上传中: ' + file.name + '（大包可能需要数十秒）');
  try {
    const r = await api(`/channels/${name}/upload`, {method:'POST', body: fd});
    toast((r.created ? '已发布新版本 ' : '内容无变化，保持版本 ') + r.version);
    showDetail(name); loadChannels();
  } catch(e) { toast('上传失败: ' + e.message, false); }
}
async function syncNow(name) {
  try {
    const r = await api(`/channels/${name}/sync`, {method:'POST'});
    toast('同步任务已提交 #' + r.job_id);
    pollJob(r.job_id, name);
  } catch(e) { toast('触发失败: ' + e.message, false); }
}
async function pollJob(id, name) {
  const j = await api('/jobs/' + id);
  if (j.job.status === 'running') { setTimeout(() => pollJob(id, name), 3000); return; }
  toast(`任务#${id} ${j.job.status}: ` + j.job.detail.slice(0, 120), j.job.status !== 'failed');
  if (j.job.status !== 'failed') { showDetail(name); loadChannels(); }
}
async function showDetail(name) {
  try {
    const v = await api(`/channels/${name}/versions?limit=10`);
    let html = `<div class="card"><strong>通道 ${name} — 最近版本</strong><table style="margin-top:10px">
      <thead><tr><th>版本</th><th>文件数</th><th>大小</th><th>发布时间</th><th>备注</th><th>清单</th></tr></thead><tbody>`;
    for (const it of v.versions) {
      html += `<tr><td><code>${it.version}</code></td><td>${it.file_count}</td>
        <td>${(it.total_size/1024).toFixed(1)} KB</td><td class="muted">${it.created_at}</td>
        <td class="muted">${it.notes||''}</td>
        <td><button class="ghost" onclick="showManifest('${name}','${it.version}')">查看</button></td></tr>`;
    }
    html += '</tbody></table><div id="manifest-box"></div></div>';
    document.getElementById('detail').innerHTML = html;
  } catch(e) { toast('加载版本失败: ' + e.message, false); }
}
async function showManifest(name, version) {
  const m = await api(`/channels/${name}/manifest?version=${encodeURIComponent(version)}`);
  document.getElementById('manifest-box').innerHTML =
    `<div class="detail"><strong>${version} 清单</strong><pre>${JSON.stringify(m.manifest, null, 2)
      .replace(/&/g,'&amp;').replace(/</g,'&lt;')}</pre></div>`;
}
async function download(name) {
  try {
    const pkgs = await api(`/channels/${name}/packages`);
    const p = pkgs.packages.find(x => x.kind === 'full');
    if (!p) { toast('该通道暂无全量包', false); return; }
    const url = `${API}/channels/${name}/download?kind=full`;
    const resp = await fetch(url, {headers: {'Authorization': 'Bearer ' + TOKEN}});
    if (!resp.ok) throw new Error('下载失败 ' + resp.status);
    const blob = await resp.blob();
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob); a.download = p.filename; a.click();
    toast('已下载 ' + p.filename);
  } catch(e) { toast(e.message, false); }
}
loadVersion(); loadChannels();
</script>
</body>
</html>
"""
