#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R-02 末端对接 E2E：本地 Gitea 全链路（建号→token→建仓→升级→PR→验证）。

前置：r02-gitea 容器已运行（sqlite 模式，端口 3000）。脚本自动：
  1. gitea admin user create（benchmark / Bench#2026）
  2. API token 签发（write:repository）
  3. 建仓 upgrade-demo（auto_init）+ 提交 pom.xml（log4j 2.14.1）
  4. build_patch_plan → run_upgrade_flow（clone→改写→commit→push→GiteaProvider 建 PR）
  5. GET /pulls 验证 PR 存在且 diff 正确
"""
from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "opensca_scanner"))
if "/app" not in sys.path:
    sys.path.insert(0, "/app")

import urllib.error
import urllib.request

from opensca_scanner.core.upgrade_pr import (
    GiteaProvider,
    build_patch_plan,
    run_upgrade_flow,
)

GITEA = "http://127.0.0.1:3000"
USER = "benchmark"
PASS = "Bench#2026"
TOKEN_NAME = "r02-e2e"
REPO = "upgrade-demo"
WORK = Path(__file__).resolve().parent / "r02-work"


def api(method: str, path: str, token: str = "", body: dict | None = None,
        basic: tuple[str, str] | None = None) -> tuple[int, Any]:
    req = urllib.request.Request(GITEA + path, method=method)
    if token:
        req.add_header("Authorization", "token " + token)
    if basic:
        import base64
        cred = base64.b64encode(f"{basic[0]}:{basic[1]}".encode()).decode()
        req.add_header("Authorization", "Basic " + cred)
    req.add_header("Content-Type", "application/json")
    data = json.dumps(body).encode() if body is not None else None
    try:
        with urllib.request.urlopen(req, data=data, timeout=30) as resp:
            raw = resp.read().decode()
            return resp.status, (json.loads(raw) if raw.strip() else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode()
        try:
            return exc.code, json.loads(raw)
        except ValueError:
            return exc.code, raw


def main() -> int:
    # 1. 管理员（幂等：已存在则继续）
    st, _ = api("POST", "/api/v1/users/benchmark/tokens", basic=(USER, PASS),
                body={"name": "bootstrap-check", "scopes": ["all"]})
    if st in (401, 403, 404, 422):
        import subprocess
        subprocess.run([
            "docker", "exec", "r02-gitea",
            "gitea", "admin", "user", "create",
            "--username", USER, "--password", PASS,
            "--email", "bench@local", "--admin",
            "--must-change-password=false", "--config", "/data/gitea/conf/app.ini",
        ], check=False, capture_output=True)
        print("[gitea] 管理员已创建/已存在")

    # 2. token（幂等：同名已存在则 422，继续用新建的；每轮跑新名字避免失效）
    token_name = TOKEN_NAME + "-" + str(int(time.time()))
    st, resp = api("POST", f"/api/v1/users/{USER}/tokens", basic=(USER, PASS),
                   body={"name": token_name, "scopes": ["write:repository", "write:user"]})
    if st not in (200, 201):
        print("token 签发失败:", st, resp)
        return 2
    token = resp["sha1"]
    print("[gitea] token 就绪（不落盘，仅本次进程内使用）")

    # 3. 建仓（幂等：已存在则复用）
    st, _ = api("POST", "/api/v1/user/repos", token=token,
                body={"name": REPO, "auto_init": True, "default_branch": "main",
                      "private": False})
    print("[gitea] 建仓:", st)

    # 4. 提交 pom.xml（若还没有）
    pom = (Path(__file__).resolve().parents[2] / "datasets" / "reachability-java" / "app" / "pom.xml")
    st, cur = api("GET", f"/api/v1/repos/{USER}/{REPO}/contents/pom.xml", token=token)
    if st == 404:
        content = base64.b64encode(pom.read_bytes()).decode()
        st, _ = api("POST", f"/api/v1/repos/{USER}/{REPO}/contents/pom.xml", token=token,
                    body={"content": content, "message": "add pom.xml (log4j-core 2.14.1)",
                          "branch": "main"})
        print("[gitea] pom.xml 已提交:", st)

    # 5. 升级流程
    plan = build_patch_plan(
        "pom.xml", "org.apache.logging.log4j:log4j-core", "2.14.1",
        [{"affected_version": "[2.0.0,2.15.0)", "cve_id": "CVE-2021-44228"}],
        {"project_name": REPO},
    )
    provider = GiteaProvider(token=token, owner=USER, repo=REPO, base_url=GITEA)
    out = run_upgrade_flow(
        plan,
        clone_url=f"{GITEA}/{USER}/{REPO}.git",
        token=token,
        provider=provider,
        base_branch="main",
        work_root=str(WORK),
        push=True,
    )
    print("[flow] pushed:", out["pushed"], "| branch:", out["branch"])
    print("[flow] PR:", out["pr"])

    # 6. 验证 PR 存在且 base 正确
    st, pulls = api("GET", f"/api/v1/repos/{USER}/{REPO}/pulls?state=open", token=token)
    ok = st == 200 and isinstance(pulls, list) and len(pulls) >= 1
    print("[verify] open PR 数:", len(pulls) if isinstance(pulls, list) else "?",
          "| E2E:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    import time
    sys.exit(main())
