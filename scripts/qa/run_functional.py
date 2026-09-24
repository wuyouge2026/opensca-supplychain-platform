#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""OpenSCA 平台功能测试执行器（真实 HTTP，无 mock）。

设计：
  1) 逐模块显式用例（断言 + 证据）
  2) 全量 GET 冒烟遍历 endpoints.json（发现未覆盖端点的 5xx）
只使用标准库；结果落 functional-results.json + functional-summary.md。
"""
from __future__ import annotations

import json
import os
import statistics
import subprocess
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPRING = os.environ.get("SPRING_BASE", "http://127.0.0.1:8080")
FASTAPI = os.environ.get("FASTAPI_BASE", "http://127.0.0.1:8000")
WEB = os.environ.get("WEB_BASE", "http://127.0.0.1:80")
USER = os.environ.get("OPENSCA_ADMIN_USERNAME", "admin")
PWD = os.environ.get("OPENSCA_ADMIN_PASSWORD", "admin123")

RESULTS: list[dict] = []


def rec(tid, module, name, verdict, detail, evidence=None, expect=""):
    RESULTS.append({
        "id": tid, "module": module, "name": name, "verdict": verdict,
        "expect": expect, "detail": detail, "evidence": evidence or "",
        "at": time.strftime("%Y-%m-%d %H:%M:%S"),
    })
    flag = {"PASS": "[PASS]", "FAIL": "[FAIL]", "WARN": "[WARN]", "SKIP": "[SKIP]",
            "EXPECTED": "[ ok ]"}.get(verdict, "[????]")
    print(f"{flag} {tid:<12} {name} :: {detail[:180]}", flush=True)


def http(method, url, token=None, body=None, raw=None, ctype=None, timeout=60, headers=None):
    h = dict(headers or {})
    if token:
        h["Authorization"] = f"Bearer {token}"
    data = None
    if raw is not None:
        data = raw
    elif body is not None:
        data = json.dumps(body).encode("utf-8")
        h["Content-Type"] = ctype or "application/json"
    req = urllib.request.Request(url, data=data, method=method.upper(), headers=h)
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            payload = r.read()
            return r.status, dict(r.headers), payload, (time.perf_counter() - t0) * 1000
    except urllib.error.HTTPError as e:
        payload = e.read()
        return e.code, dict(e.headers), payload, (time.perf_counter() - t0) * 1000
    except Exception as exc:  # noqa: BLE001
        return 0, {}, str(exc).encode("utf-8"), (time.perf_counter() - t0) * 1000


def jload(payload):
    try:
        return json.loads(payload.decode("utf-8", "replace"))
    except Exception:  # noqa: BLE001
        return None


def discover(token):
    ids = {}
    st, _, body, _ = http("GET", f"{SPRING}/api/projects", token)
    projects = jload(body) or []
    if isinstance(projects, dict):
        projects = projects.get("content") or projects.get("items") or []
    if projects:
        ids["project_id"] = projects[-1]["id"]
        ids["project_name"] = projects[-1].get("name")
    st, _, body, _ = http("GET", f"{SPRING}/api/scans", token)
    scans = jload(body) or []
    if scans:
        done = [s for s in scans if s.get("status") == "COMPLETED"] or scans
        ids["scan_id"] = done[0]["id"]
        ids["completed_scan_id"] = done[0]["id"]
    st, _, body, _ = http("GET", f"{SPRING}/api/findings?page=1&size=50", token)
    fs = jload(body)
    fs = fs.get("content") if isinstance(fs, dict) else fs
    if fs:
        ids["finding_id"] = fs[0]["id"]
        ids["finding_title"] = fs[0].get("title")
        # 复测用例要挑一个当前不在复测中的 finding，否则会被“重复复测”拦截
        free = [f for f in fs if str(f.get("status", "")).upper() not in ("RETESTING",)]
        ids["retest_finding_id"] = (free[0] if free else fs[0])["id"]
    st, _, body, _ = http("GET", f"{SPRING}/api/reports", token)
    reps = jload(body) or []
    if reps:
        ids["report_id"] = reps[-1]["id"]
    return ids


def case_auth(ids):
    st, _, body, ms = http("POST", f"{SPRING}/api/auth/login", body={"username": USER, "password": PWD})
    tok = (jload(body) or {}).get("token") or (jload(body) or {}).get("accessToken")
    rec("F-AUTH-01", "认证", "登录 admin/admin123", "PASS" if (st == 200 and tok) else "FAIL",
        f"HTTP {st}, token={'有' if tok else '无'}, {ms:.0f}ms", f"{SPRING}/api/auth/login", "200 + token")
    if not tok:
        return None
    st, _, body, ms = http("GET", f"{SPRING}/api/auth/me", tok)
    me = jload(body) or {}
    rec("F-AUTH-02", "认证", "当前用户信息 /auth/me", "PASS" if st == 200 and me else "FAIL",
        f"HTTP {st}, keys={list(me)[:6]}, {ms:.0f}ms", f"{SPRING}/api/auth/me", "200")
    st, _, body, _ = http("POST", f"{SPRING}/api/auth/login", body={"username": USER, "password": "wrong-pwd-xyz"})
    rec("F-AUTH-03", "认证", "错误口令必须拒绝", "PASS" if st in (400, 401, 403) else "FAIL",
        f"HTTP {st}", "错误口令", "401/403")
    st, _, body, _ = http("GET", f"{SPRING}/api/projects")
    rec("F-AUTH-04", "认证", "无 token 访问受保护资源", "PASS" if st in (401, 403) else "FAIL",
        f"HTTP {st}（期望 401/403）", f"{SPRING}/api/projects", "401/403")
    st, _, body, _ = http("GET", f"{SPRING}/api/projects", "invalid.token.value")
    rec("F-AUTH-05", "认证", "伪造 token 访问", "PASS" if st in (401, 403) else "FAIL",
        f"HTTP {st}", "Bearer invalid.token.value", "401/403")
    return tok


def case_scan(ids, token):
    st, _, body, ms = http("GET", f"{SPRING}/api/scans", token)
    scans = jload(body) or []
    rec("F-SCN-01", "扫描任务", "扫描任务列表",
        "PASS" if st == 200 and isinstance(scans, list) and scans else "FAIL",
        f"HTTP {st}, 任务数={len(scans) if isinstance(scans,list) else 'n/a'}, {ms:.0f}ms",
        f"{SPRING}/api/scans", "200 + 非空")
    sid = ids.get("scan_id")
    valid_status = {"QUEUED", "PENDING", "RUNNING", "COMPLETED", "FAILED", "CANCELLED", "CANCELED"}
    if sid:
        st, _, body, ms = http("GET", f"{SPRING}/api/scans/{sid}", token)
        d = jload(body) or {}
        ok = st == 200 and d.get("id") == sid and str(d.get("status", "")).upper() in valid_status
        rec("F-SCN-02", "扫描任务", f"任务详情 id={sid}", "PASS" if ok else "FAIL",
            f"HTTP {st}, status={d.get('status')}, progress={d.get('progress')}, {ms:.0f}ms",
            f"{SPRING}/api/scans/{sid}", "200 + 状态枚举合法")
    # 状态机一致性：progress 范围 + 非终态陈旧任务（基于接口自带的 createdAt 计算）
    now = time.time()
    terminal = {"COMPLETED", "FAILED", "CANCELLED", "CANCELED"}

    def age_min(s):
        ts = s.get("createdAt") or s.get("updatedAt")
        if not ts:
            return 0
        try:
            t = time.mktime(time.strptime(str(ts).replace("Z", "")[:19], "%Y-%m-%dT%H:%M:%S"))
            return (now - t) / 60
        except Exception:  # noqa: BLE001
            return 0

    stuck = [(s.get("id"), str(s.get("status")), round(age_min(s))) for s in scans
             if str(s.get("status", "")).upper() not in terminal and age_min(s) > 60]
    bad_prog = [s for s in scans if s.get("progress") is not None and not (0 <= s["progress"] <= 100)]
    rec("F-SCN-03", "扫描任务", "progress 取值范围 0-100",
        "PASS" if not bad_prog else "FAIL",
        f"越界任务数={len(bad_prog)}", "GET /api/scans", "全部在范围")
    rec("F-SCN-04", "扫描任务", "陈旧非终态任务检测（>60min）",
        "PASS" if not stuck else "FAIL",
        (f"陈旧任务数={len(stuck)}，明细(id,status,age_min)={stuck[:5]}" if stuck
         else "无非终态陈旧任务"),
        "GET /api/scans", "无非终态陈旧任务")
    # 扫描中状态可见性：终态 span 与 progress 是否单调推进
    running_like = [s for s in scans if str(s.get("status", "")).upper() in terminal]
    rec("F-SCN-05", "扫描任务", "终态任务 progress=100 一致性",
        "PASS" if all((s.get("progress") == 100) for s in running_like if str(s.get("status")).upper() == "COMPLETED") else "FAIL",
        f"COMPLETED 任务数={sum(1 for s in running_like if str(s.get('status')).upper()=='COMPLETED')}",
        "GET /api/scans", "COMPLETED 均 progress=100")


def case_findings_db_consistency(ids, token):
    st, _, body, ms = http("GET", f"{SPRING}/api/findings", token, timeout=120)
    d = jload(body)
    api_total = len(d) if isinstance(d, list) else (d or {}).get("totalElements")
    db_total = _db_scalar("SELECT COUNT(*) FROM opensca.finding")
    ok = api_total is not None and db_total is not None and int(api_total) == int(db_total)
    rec("F-FND-10", "漏洞清单", "全量返回条数与数据库计数一致",
        "PASS" if ok else ("WARN" if api_total else "FAIL"),
        f"API 返回={api_total} 条, DB={db_total} 条, {ms:.0f}ms",
        "GET /api/findings（无筛选）", "两者一致")
    rec("F-FND-12", "漏洞清单", "全量返回规模（扩展性观测）",
        "WARN" if (api_total or 0) > 500 else "PASS",
        f"单次返回 {api_total} 条，耗时 {ms:.0f}ms（无分页参数）",
        "GET /api/findings", "超过 500 条应引入分页")


def _db_scalar(sql):
    try:
        out = subprocess.run(
            ["docker", "exec", "-i", "opensca-mysql", "sh", "-c",
             f'mysql -uroot -p"$MYSQL_ROOT_PASSWORD" -N -B -e "{sql}"'],
            capture_output=True, text=True, timeout=60)
        for line in out.stdout.strip().splitlines():
            line = line.strip()
            if line.isdigit():
                return int(line)
        return None
    except Exception:  # noqa: BLE001
        return None


def case_ai_runtime(ids, token):
    """断言「训练产物存在」与「运行时真的在用模型」一致。"""
    st, _, body, _ = http("GET", f"{SPRING}/api/system/ai-config", token)
    cfg = jload(body) or {}
    st2, _, body2, _ = http("GET", f"{SPRING}/api/system/models/artifacts", token)
    arts = jload(body2) or []
    latest = arts[0].get("version") if arts else None
    enabled = bool(cfg.get("ai_enabled"))
    model_path = str(cfg.get("ai_model_path") or "")
    using_ft = bool(latest) and latest in model_path
    ok = enabled and using_ft
    rec("F-AI-05", "AI", "运行时是否启用微调模型", "PASS" if ok else "FAIL",
        f"ai_enabled={enabled}, ai_model_path={model_path}, 最新产物={latest}（未指向微调产物）" if not ok
        else f"ai_enabled={enabled}, 使用 {latest}",
        "GET /api/system/ai-config + /api/system/models/artifacts",
        "ai_enabled=true 且模型路径指向最新微调产物")
    st, _, body, ms = http("POST", f"{SPRING}/api/ai/findings/{ids.get('finding_id')}/suggestion", token, timeout=180)
    d = jload(body) or {}
    src = (d.get("suggestion") or {}).get("source")
    fp = (d.get("suggestion") or {}).get("fp_probability")
    rec("F-AI-06", "AI", "判定来源可追溯（rule vs model）",
        "PASS" if st == 200 and (src or d.get("model_version")) else "WARN",
        f"HTTP {st}, source={src}, fp_probability={fp}, model_version={d.get('model_version')}",
        "POST /api/ai/findings/{id}/suggestion", "200 且带来源标识")


def case_project(ids, token):
    st, _, body, ms = http("GET", f"{SPRING}/api/projects", token)
    arr = jload(body) or []
    ok = st == 200 and isinstance(arr, list) and len(arr) > 0
    rec("F-PRJ-01", "项目", "项目列表", "PASS" if ok else "FAIL",
        f"HTTP {st}, 项目数={len(arr) if isinstance(arr, list) else 'n/a'}, {ms:.0f}ms",
        f"{SPRING}/api/projects", "200 + 非空数组")
    pid = ids.get("project_id")
    if pid:
        st, _, body, ms = http("GET", f"{SPRING}/api/projects/{pid}", token)
        d = jload(body) or {}
        rec("F-PRJ-02", "项目", f"项目详情 id={pid}", "PASS" if st == 200 and d.get("id") == pid else "FAIL",
            f"HTTP {st}, name={d.get('name')}, {ms:.0f}ms", f"{SPRING}/api/projects/{pid}", "200 + id 匹配")
        st, _, body, ms = http("GET", f"{SPRING}/api/projects/{pid}/supply-chain-graph", token)
        g = jload(body)
        nodes = len(g.get("nodes") or []) if isinstance(g, dict) else 0
        rec("F-PRJ-03", "项目", "供应链拓扑图数据", "PASS" if st == 200 and isinstance(g, dict) else "FAIL",
            f"HTTP {st}, nodes={nodes}, {ms:.0f}ms", f"{SPRING}/api/projects/{pid}/supply-chain-graph", "200 + 图结构")
    st, _, body, ms = http("GET", f"{SPRING}/api/projects/999999", token)
    rec("F-PRJ-04", "项目", "不存在的项目 id 边界", "PASS" if st in (404, 403) else "WARN",
        f"HTTP {st}（期望 404）", f"{SPRING}/api/projects/999999", "404")
    st, _, body, ms = http("GET", f"{SPRING}/api/assets?projectId={pid or 1}", token)
    rec("F-PRJ-05", "资产", "资产清单查询", "PASS" if st == 200 else ("WARN" if st < 500 else "FAIL"),
        f"HTTP {st}, {ms:.0f}ms", f"{SPRING}/api/assets?projectId={pid}", "200")
    st, _, body, ms = http("POST", f"{SPRING}/api/projects", token, {"name": "", "code": ""})
    rec("F-PRJ-06", "项目", "空名称建项目必须 400（防御性）",
        "PASS" if st == 400 else ("WARN" if st < 500 else "FAIL"),
        f"HTTP {st}（期望 400）", "POST /api/projects {name:''}", "400")


def case_findings(ids, token):
    pid = ids.get("project_id")
    cases = [
        ("F-FND-01", "page=1&size=20", "基本查询"),
        ("F-FND-02", "page=0&size=20", "page=0 容错"),
        ("F-FND-03", "page=1&size=0", "size=0 容错"),
        ("F-FND-04", "page=1&size=1000", "超大 size 容错"),
        ("F-FND-05", "page=999999&size=20", "超大 page 容错"),
        ("F-FND-06", "page=-1&size=20", "负 page 容错"),
        ("F-FND-07", "page=1&size=20&severity=critical", "severity 筛选"),
        ("F-FND-08", "page=1&size=20&status=OPEN", "status 筛选"),
    ]
    sizes = {}
    for tid, q, note in cases:
        url = f"{SPRING}/api/findings?{q}&projectId={pid or ''}"
        st, _, body, ms = http("GET", url, token, timeout=90)
        d = jload(body)
        n = len(d) if isinstance(d, list) else None
        sizes[q] = n
        rec(tid, "漏洞清单", f"查询容错/筛选：{note} [{q}]", "PASS" if st == 200 else "FAIL",
            f"HTTP {st}, 返回条数={n}, {ms:.0f}ms", url, "200")
    # 该接口无分页参数（FindingController.list 只接受 projectId/severity/status/scanTaskId）
    base = sizes.get("page=1&size=20")
    big = sizes.get("page=1&size=1000")
    rec("F-FND-11", "漏洞清单", "分页参数是否生效（page/size 未实现）",
        "WARN" if (base is not None and base == big) else "PASS",
        f"size=20 返回 {base} 条，size=1000 返回 {big} 条 → 参数被忽略，接口为全量返回"
        "（FindingController.list 签名无 page/size）",
        "对照 spring-api/.../finding/FindingController.java:32-37",
        "要么实现分页，要么前端不传分页参数")
    fid = ids.get("finding_id")
    if fid:
        st, _, body, ms = http("GET", f"{SPRING}/api/findings/{fid}", token)
        d = jload(body) or {}
        rec("F-FND-09", "漏洞清单", f"漏洞详情 id={fid}",
            "PASS" if st == 200 and d.get("id") == fid else "FAIL",
            f"HTTP {st}, title={str(d.get('title'))[:60]}, {ms:.0f}ms",
            f"{SPRING}/api/findings/{fid}", "200 + id 匹配")


def case_risk_flow(ids, token):
    fid = ids.get("retest_finding_id") or ids.get("finding_id")
    if not fid:
        rec("F-RSK-00", "风险处置", "缺少 finding，无法测试", "SKIP", "未发现 finding", "", "")
        return
    st, _, body, _ = http("GET", f"{SPRING}/api/findings/{fid}", token)
    before = jload(body) or {}
    target = "CONFIRMED" if before.get("status") != "CONFIRMED" else "FIXED"
    st, _, body, ms = http("POST", f"{SPRING}/api/findings/{fid}/review", token,
                           {"reviewer": "admin", "status": target, "comment": "自动化功能测试"})
    after = jload(body) or {}
    ok = st == 200 and after.get("status") == target
    rec("F-RSK-01", "风险处置", f"提交复核（状态流转 id={fid}）", "PASS" if ok else "FAIL",
        f"HTTP {st}, status {before.get('status')} -> {after.get('status')}, {ms:.0f}ms",
        f"POST /api/findings/{fid}/review {{status:{target}}}", "200 + status 变更")
    st, _, body, ms = http("POST", f"{SPRING}/api/findings/{fid}/retest", token,
                           {"scanTaskId": ids.get("completed_scan_id"), "comment": "自动化功能测试-复测"})
    after2 = jload(body) or {}
    retest_ok = st == 200 and after2.get("id") == fid
    rec("F-RSK-02", "风险处置", f"发起复测（真实重扫 id={fid}）",
        "PASS" if retest_ok else "FAIL",
        f"HTTP {st}, status={after2.get('status')}, {ms:.0f}ms",
        f"POST /api/findings/{fid}/retest {{scanTaskId:{ids.get('completed_scan_id')}}}",
        "200 + finding 进入 RETESTING")
    if retest_ok:
        st, _, body, ms = http("POST", f"{SPRING}/api/findings/{fid}/retest", token,
                               {"scanTaskId": ids.get("completed_scan_id"), "comment": "重复复测"})
        msg = body.decode("utf-8", "replace")[:120]
        rec("F-RSK-04", "风险处置", "重复发起复测应被拦截",
            "PASS" if st in (400, 409) else "FAIL",
            f"HTTP {st}, body={msg}", f"POST /api/findings/{fid}/retest（第二次）", "400/409")
    st, _, body, ms = http("POST", f"{SPRING}/api/findings/{fid}/review", token,
                           {"reviewer": "admin", "comment": "非法状态测试"})
    rec("F-RSK-03", "风险处置", "空复核状态必须 400（防御性）",
        "PASS" if st == 400 else ("WARN" if st < 500 else "FAIL"),
        f"HTTP {st}（期望 400）", "POST review {status 缺失}", "400")


def case_report(ids, token):
    st, _, body, ms = http("GET", f"{SPRING}/api/reports", token)
    reps = jload(body) or []
    rec("F-RPT-01", "报告", "报告列表", "PASS" if st == 200 and isinstance(reps, list) else "FAIL",
        f"HTTP {st}, 报告数={len(reps) if isinstance(reps,list) else 'n/a'}, {ms:.0f}ms",
        f"{SPRING}/api/reports", "200")
    rid = ids.get("report_id")
    if rid:
        st, hdr, body, ms = http("GET", f"{SPRING}/api/reports/{rid}/download", token)
        ctype = hdr.get("Content-Type", "")
        rec("F-RPT-02", "报告", f"下载报告 id={rid}",
            "PASS" if st == 200 and len(body) > 0 else "FAIL",
            f"HTTP {st}, bytes={len(body)}, ctype={ctype}, {ms:.0f}ms",
            f"{SPRING}/api/reports/{rid}/download", "200 + 非空")
    st, _, body, ms = http("GET", f"{SPRING}/api/findings/vex/export?projectId={ids.get('project_id')}", token)
    rec("F-RPT-03", "报告", "VEX 导出", "PASS" if st == 200 else "FAIL",
        f"HTTP {st}, bytes={len(body)}, {ms:.0f}ms", "GET /api/findings/vex/export", "200")
    st, _, body, ms = http("GET", f"{SPRING}/api/findings/vex/summary?projectId={ids.get('project_id')}", token)
    rec("F-RPT-04", "报告", "VEX 汇总", "PASS" if st == 200 else "FAIL",
        f"HTTP {st}, {ms:.0f}ms", "GET /api/findings/vex/summary", "200")


def case_ai(ids, token):
    fid = ids.get("finding_id")
    if fid:
        st, _, body, ms = http("POST", f"{SPRING}/api/ai/findings/{fid}/suggestion", token, timeout=180)
        txt = body.decode("utf-8", "replace")
        bad = "没有提供解决方案" in txt
        ok = st < 500 and not bad
        rec("F-AI-01", "AI", "AI 修复建议生成（真实 LLM 调用）",
            "PASS" if ok and st == 200 else ("WARN" if ok else "FAIL"),
            f"HTTP {st}, bytes={len(txt)}, 含半截句={bad}, {ms:.0f}ms",
            f"POST /api/ai/findings/{fid}/suggestion", "非 5xx 且无「没有提供解决方案」")
        st, _, body, ms = http("POST", f"{SPRING}/api/ai/findings/{fid}/remediation-drafts", token, timeout=180)
        rec("F-AI-04", "AI", "修复建议草稿创建",
            "PASS" if st < 500 else "FAIL",
            f"HTTP {st}, bytes={len(body)}, {ms:.0f}ms",
            f"POST /api/ai/findings/{fid}/remediation-drafts", "非 5xx")
    st, _, body, ms = http("GET", f"{SPRING}/api/ai/copilot/conversations", token, timeout=90)
    rec("F-AI-02", "AI", "Copilot 会话列表", "PASS" if st < 500 else "FAIL",
        f"HTTP {st}, {ms:.0f}ms", "GET /api/ai/copilot/conversations", "非 5xx")
    st, _, body, ms = http("GET", f"{SPRING}/api/system/ai-config", token)
    cfg = jload(body) or {}
    rec("F-AI-03", "AI", "AI 配置读取", "PASS" if st == 200 else "FAIL",
        f"HTTP {st}, keys={list(cfg)[:8] if isinstance(cfg,dict) else cfg}, {ms:.0f}ms",
        "GET /api/system/ai-config", "200")


def case_model(ids, token):
    st, _, body, ms = http("GET", f"{SPRING}/api/system/models/artifacts", token, timeout=90)
    arts = jload(body)
    items = arts if isinstance(arts, list) else (arts or {}).get("items") or (arts or {}).get("content") or []
    blob = json.dumps(items, ensure_ascii=False) if items else ""
    has_thr = "threshold_sweep" in blob or "recommended_threshold" in blob
    rec("F-MDL-01", "模型管理", "模型产物列表与阈值随产物携带",
        "PASS" if st == 200 and (not items or has_thr) else "FAIL",
        f"HTTP {st}, 产物数={len(items)}, 含阈值扫描结果={has_thr}, {ms:.0f}ms",
        "GET /api/system/models/artifacts", "200 + 阈值随产物")
    st, _, body, ms = http("GET", f"{SPRING}/api/system/models/training-jobs", token, timeout=90)
    jobs = jload(body)
    jobs = jobs if isinstance(jobs, list) else (jobs or {}).get("items") or []
    rec("F-MDL-02", "模型管理", "训练任务列表",
        "PASS" if st == 200 else "FAIL",
        f"HTTP {st}, 任务数={len(jobs)}, 状态={sorted({str(j.get('status')) for j in jobs})}, {ms:.0f}ms",
        "GET /api/system/models/training-jobs", "200")
    st, _, body, ms = http("GET", f"{SPRING}/api/system/models/datasets", token, timeout=90)
    ds = jload(body)
    ds = ds if isinstance(ds, list) else (ds or {}).get("items") or []
    rec("F-MDL-03", "模型管理", "数据集列表与统计",
        "PASS" if st == 200 else "FAIL",
        f"HTTP {st}, 数据集数={len(ds)}, {ms:.0f}ms",
        "GET /api/system/models/datasets", "200")


def case_security(ids, token):
    paths = [
        ("F-SEC-01", f"{FASTAPI}/api/internal/models/artifacts", "内部模型端点无凭据不可达"),
        ("F-SEC-02", f"{FASTAPI}/api/internal/scanner/capabilities", "内部扫描端点无凭据不可达"),
        ("F-SEC-03", f"{SPRING}/api/system/users", "用户管理列表需鉴权"),
    ]
    for tid, url, name in paths:
        st, _, body, ms = http("GET", url, None)
        ok = st in (401, 403) or (tid == "F-SEC-03" and st == 401)
        rec(tid, "安全", name, "PASS" if ok else "WARN",
            f"无凭据 HTTP {st}", url, "401/403")


def case_web(ids, token):
    st, hdr, body, ms = http("GET", f"{WEB}/", None)
    html = body.decode("utf-8", "replace")
    rec("F-WEB-01", "前端", "首页可访问", "PASS" if st == 200 and "<div id=\"root\"" in html else "FAIL",
        f"HTTP {st}, bytes={len(html)}, {ms:.0f}ms", f"{WEB}/", "200 + SPA 挂载点")
    st, hdr, body, ms = http("GET", f"{WEB}/api/health", None)
    rec("F-WEB-02", "前端", "nginx 反代后端健康检查",
        "PASS" if st == 200 else "WARN", f"HTTP {st}, {ms:.0f}ms", f"{WEB}/api/health", "200（经 nginx 反代）")


def sweep(token, limit=None):
    eps = json.loads((HERE / "endpoints.json").read_text(encoding="utf-8"))
    ids = {}
    gets = [e for e in eps if e["method"] == "GET"]
    # 参数替换表（尽力而为；猜错记 SKIP）
    subst = {
        "{id}": "1", "{project_id}": "1", "{projectId}": "1", "{findingId}": "1",
        "{scanTaskId}": "1", "{scan_task_id}": "1", "{licenseId}": "MIT", "{component_id}": "1",
        "{vulnerability_id}": "CVE-2021-44228", "{binary_id}": "1", "{firmware_id}": "1",
        "{config_id}": "1", "{dataset_id}": "1", "{artifact_id}": "1", "{task_id}": "1",
    }

    def run(e):
        path = e["path"]
        for k, v in subst.items():
            path = path.replace(k, v)
        if "{" in path:
            return {**e, "status": None, "verdict": "SKIP", "ms": 0,
                    "note": f"未提供的路径参数: {path}"}
        base = SPRING if e["stack"] == "spring" else FASTAPI
        st, hdr, body, ms = http("GET", base + path, token, timeout=30)
        note = ""
        if st in (401, 403):
            verdict = "EXPECTED"
            note = "需要内部/更高凭据，未授权拒绝符合预期"
        elif st == 404:
            verdict = "SKIP"
            note = "资源不存在（占位 id 猜测未命中）"
        elif st == 0:
            verdict = "FAIL"
            note = body.decode("utf-8", "replace")[:120]
        elif st >= 500:
            verdict = "FAIL"
            note = body.decode("utf-8", "replace")[:160]
        elif 400 <= st < 500:
            verdict = "WARN"
            note = body.decode("utf-8", "replace")[:120]
        else:
            verdict = "PASS"
        return {**e, "status": st, "verdict": verdict, "ms": ms, "note": note}

    with ThreadPoolExecutor(max_workers=4) as ex:
        out = list(ex.map(run, gets))
    (HERE / "sweep-results.json").write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    stats = {}
    for r in out:
        stats[r["verdict"]] = stats.get(r["verdict"], 0) + 1
    print(f"[sweep] GET 端点数={len(out)} 统计={stats}", flush=True)
    for r in out:
        if r["verdict"] == "FAIL":
            print(f"[sweep][FAIL] {r['method']} {r['path']} -> {r['status']} {r['note'][:120]}", flush=True)
    return out


def main():
    ids = {}
    token = case_auth(ids)
    if token:
        ids = discover(token)
        print(f"[discover] {ids}", flush=True)
        case_project(ids, token)
        case_scan(ids, token)
        case_findings(ids, token)
        case_findings_db_consistency(ids, token)
        case_risk_flow(ids, token)
        case_report(ids, token)
        case_ai(ids, token)
        case_model(ids, token)
        case_ai_runtime(ids, token)
        case_security(ids, token)
        case_web(ids, token)
        sweep(token)
    (HERE / "functional-results.json").write_text(
        json.dumps({"ids": ids, "results": RESULTS}, ensure_ascii=False, indent=2), encoding="utf-8")
    stats = {}
    for r in RESULTS:
        stats[r["verdict"]] = stats.get(r["verdict"], 0) + 1
    print(f"\n[显式用例] {stats}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
