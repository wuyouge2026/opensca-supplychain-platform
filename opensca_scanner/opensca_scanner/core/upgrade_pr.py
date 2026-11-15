#!/usr/bin/env python3
"""升级 PR 生成器（R-02）：把「精确升级建议」推到「可合并的 PR/MR」。

为什么需要：R-02 的执行端。fix advisor 已产出最小安全版本建议，复测链路能验证
升级效果 —— 中间缺的是**改动本身**：改哪个清单、怎么改、commit/PR 文案、
往哪个平台提。本模块补齐这一段：

  1. build_patch_plan     按清单类型生成补丁计划（pom.xml / package.json）
  2. render_pr_text       commit message + PR 标题/正文（含 verdict 依据）
  3. GitHubProvider / GitLabProvider   两个平台的适配器（用户自备 token，
     平台不持有任何凭据；单测全 mock）

边界（如实声明）：
  - 只处理「直接依赖的精确版本替换」，不做传递依赖重算（交给锁文件工具）；
  - package.json 同时更新 package-lock.json 交给 CI 的 npm install 重新生成；
  - 分支策略：一个组件一个分支（component/opensca-upgrade-<name>-<version>）。
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from opensca_scanner.core.fix_advisor import suggest_for_component
from opensca_scanner.core.scan_guard import assert_safe_outbound_url

# ── 补丁计划 ────────────────────────────────────────────────


def build_patch_plan(
    manifest_path: str,
    component_name: str,
    current_version: str,
    vulnerabilities: list[dict[str, Any]],
    extra_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """生成单个组件的升级补丁计划。

    Args:
        manifest_path: 清单文件相对路径（仓库根起）
        component_name: 组件名（maven 用 groupId:artifactId 全名）
        current_version: 当前版本
        vulnerabilities: fix advisor 入参同构 [{affected_version, cve_id}]
        extra_context: 透传进 PR 正文的补充信息（如项目名/扫描号）

    Returns:
        {manifest_path, component_name, current_version, suggested_version,
         strategy, old_snippet, new_snippet, branch, commit_message, pr}
    """
    advice = suggest_for_component(component_name, current_version, vulnerabilities)
    suggested = advice.get("suggested_version") or ""
    manifest_type = _manifest_type(manifest_path)
    if advice.get("strategy") != "minimal-bump" or not suggested:
        return {"strategy": advice.get("strategy", "manual"), "manifest_path": manifest_path,
                "component_name": component_name, "suggested_version": suggested,
                "reason": advice.get("reason", ""), "patch": None}

    old_snippet, new_snippet = _rewrite_snippet(manifest_type, component_name,
                                                current_version, suggested)
    branch = "opensca-upgrade/" + re.sub(r"[^0-9A-Za-z._-]+", "-", component_name) + "-" + suggested
    pr = render_pr_text(component_name, current_version, suggested,
                        advice.get("reason", ""), advice.get("cves", []),
                        extra_context or {})
    return {
        "strategy": "minimal-bump",
        "manifest_path": manifest_path,
        "manifest_type": manifest_type,
        "component_name": component_name,
        "current_version": current_version,
        "suggested_version": suggested,
        "old_snippet": old_snippet,
        "new_snippet": new_snippet,
        "branch": branch,
        "commit_message": pr["commit_message"],
        "pr": {"title": pr["title"], "body": pr["body"]},
        "cves": advice.get("cves", []),
    }


def _manifest_type(path: str) -> str:
    low = path.lower()
    if low.endswith("pom.xml"):
        return "maven"
    if low.endswith("package.json"):
        return "npm"
    return "unknown"


def _rewrite_snippet(manifest_type: str, component: str, old_v: str, new_v: str) -> tuple[str, str]:
    """生成最小 diff 片段（供 PR 渲染与单测断言；真实改写由 Provider 在远端做）。"""
    if manifest_type == "maven":
        group, _, artifact = component.partition(":")
        old = (f"<dependency>\n      <groupId>{group}</groupId>\n"
               f"      <artifactId>{artifact}</artifactId>\n"
               f"      <version>{old_v}</version>\n    </dependency>")
        new = old.replace(f"<version>{old_v}</version>", f"<version>{new_v}</version>")
        return old, new
    if manifest_type == "npm":
        old = f'"{component}": "{old_v}"'
        new = f'"{component}": "^{new_v}"'
        return old, new
    return f"{component}@{old_v}", f"{component}@{new_v}"


def render_pr_text(component: str, old_v: str, new_v: str, reason: str,
                   cves: list[str], extra: dict[str, Any]) -> dict[str, str]:
    """commit message（Conventional Commits）+ PR 标题/正文。"""
    cve_tag = ",".join(cves[:3]) if cves else "vulnerability"
    title = f"fix(deps): upgrade {component} {old_v} → {new_v}"
    body_lines = [
        "## What",
        f"- 升级 {component}：`{old_v}` → `{new_v}`（最小安全版本）",
        "",
        "## Why",
        f"- 涉及漏洞：{', '.join(cves) if cves else '（见关联扫描）'}",
        f"- 依据：{reason}",
    ]
    if extra.get("scan_id"):
        body_lines.append(f"- 来源扫描：#{extra['scan_id']}")
    if extra.get("project_name"):
        body_lines.append(f"- 项目：{extra['project_name']}")
    body_lines += [
        "",
        "## 验证",
        "- OpenSCA 复测门禁：合并前流水线将自动复扫（verdict 须为 pass/warn）",
        "",
        "<!-- generated-by: opensca-upgrade-bot -->",
    ]
    return {
        "commit_message": f"fix(deps): upgrade {component} {old_v} -> {new_v} ({cve_tag})",
        "title": title,
        "body": "\n".join(body_lines),
    }


# ── 平台适配器 ──────────────────────────────────────────────


class GitHubProvider:
    """GitHub PR 适配器（token 由调用方注入，平台不存储）。"""

    API = "https://api.github.com"

    def __init__(self, token: str, repo: str, http=None):
        self.token = token
        self.repo = repo  # owner/name
        self._http = http or _default_http()

    def create_pull_request(self, plan: dict[str, Any], base_branch: str = "main") -> dict[str, Any]:
        pr = plan.get("pr") or {}
        body = {
            "title": pr.get("title") or plan.get("commit_message"),
            "head": plan["branch"],
            "base": base_branch,
            "body": pr.get("body") or "",
        }
        status, data = self._http(
            "POST", f"{self.API}/repos/{self.repo}/pulls", self.token, body)
        if status >= 300:
            raise RuntimeError(f"GitHub create PR 失败 HTTP {status}: {str(data)[:200]}")
        return {"url": (data or {}).get("html_url", ""), "number": (data or {}).get("number")}


class GiteaProvider:
    """Gitea PR 适配器（自建平台/离线环境首选 —— API 与 GitHub 同形）。"""

    def __init__(self, token: str, owner: str, repo: str, base_url: str, http=None):
        self.token = token
        self.owner = owner
        self.repo = repo
        self.base = base_url.rstrip("/")
        self._http = http or _default_http()

    def create_pull_request(self, plan: dict[str, Any], base_branch: str = "main") -> dict[str, Any]:
        pr = plan.get("pr") or {}
        body = {
            "title": pr.get("title") or plan.get("commit_message"),
            "head": plan["branch"],
            "base": base_branch,
            "body": pr.get("body") or "",
        }
        status, data = self._http(
            "POST",
            f"{self.base}/api/v1/repos/{self.owner}/{self.repo}/pulls",
            self.token,
            body,
        )
        if status >= 300:
            raise RuntimeError(f"Gitea create PR 失败 HTTP {status}: {str(data)[:200]}")
        # Gitea 返回 PR 对象含 html_url 与 number（或 index）
        return {
            "url": (data or {}).get("html_url", ""),
            "number": (data or {}).get("number", (data or {}).get("index")),
        }


class GitLabProvider:
    """GitLab MR 适配器。"""

    def __init__(self, token: str, project_id: str, base_url: str = "https://gitlab.com/api/v4", http=None):
        self.token = token
        self.project_id = project_id
        self.base = base_url.rstrip("/")
        self._http = http or _default_http()

    def create_merge_request(self, plan: dict[str, Any], target_branch: str = "main") -> dict[str, Any]:
        pr = plan.get("pr") or {}
        body = {
            "source_branch": plan["branch"],
            "target_branch": target_branch,
            "title": pr.get("title") or plan.get("commit_message"),
            "description": pr.get("body") or "",
        }
        status, data = self._http(
            "POST", f"{self.base}/projects/{self.project_id}/merge_requests",
            self.token, body, gitlab=True)
        if status >= 300:
            raise RuntimeError(f"GitLab create MR 失败 HTTP {status}: {str(data)[:200]}")
        return {"url": (data or {}).get("web_url", ""), "iid": (data or {}).get("iid")}


def _default_http():
    """极简 HTTP 封装（标准库；单测注入 mock）。"""

    def http(method: str, url: str, token: str, body: dict | None = None,
             gitlab: bool = False) -> tuple[int, Any]:
        import urllib.error
        import urllib.request

        # 出站护栏：URL 由被扫描仓库/平台配置拼出，先过 SSRF 白名单再发请求
        assert_safe_outbound_url(url, purpose="升级 PR 平台 API")
        req = urllib.request.Request(url, method=method)  # noqa: S310 — URL 已过出站白名单
        # GitHub / GitLab 的 token 头不同
        req.add_header("Authorization", f"Bearer {token}" if not gitlab else f"Bearer {token}")
        req.add_header("Accept", "application/json")
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(  # noqa: S310 — 已由 assert_safe_outbound_url 校验
                req, data=data, timeout=60
            ) as resp:
                return resp.status, json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read() or b"{}")

    return http

# ── Git 流程编排（R-02 末端对接）─────────────────────────────


def _git(repo_dir: str, *args: str) -> str:
    """在仓库目录执行 git 命令（子进程；身份用 -c 内联，不污染全局配置）。"""
    import subprocess

    result = subprocess.run(
        ["git", "-C", repo_dir,
         "-c", "user.email=opensca-upgrade-bot@local",
         "-c", "user.name=opensca-upgrade-bot",
         "-c", "commit.gpgsign=false",
         *args],
        capture_output=True, text=True, timeout=300, check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(f"git {' '.join(args[:2])} 失败: {result.stderr.strip()[:300]}")
    return (result.stdout or "").strip()


def apply_patch_to_repo(repo_dir: str, plan: dict[str, Any]) -> str:
    """把补丁计划真实写入仓库清单文件，返回绝对路径。

    - maven：定位含 groupId+artifactId 的 <dependency> 块，替换其中 <version>；
    - npm：JSON 解析后改写 dependencies/devDependencies（2 空格缩进重序列化，
      package.json 通常无注释，可接受；重写锁文件交给 CI 的 install 步骤）。
    幂等：目标已是建议版本时直接返回（无改动 → 不建 PR）。
    """
    import re as _re

    manifest = Path(repo_dir) / plan["manifest_path"]
    if not manifest.is_file():
        raise FileNotFoundError(f"清单不存在: {manifest}")
    text = manifest.read_text(encoding="utf-8")
    comp = plan["component_name"]
    old_v = plan["current_version"]
    new_v = plan["suggested_version"]

    if plan.get("manifest_type") == "maven":
        group, _, artifact = comp.partition(":")
        block_re = _re.compile(
            r"(<dependency>\s*<groupId>\s*" + _re.escape(group) +
            r"\s*</groupId>\s*<artifactId>\s*" + _re.escape(artifact) +
            r"\s*</artifactId>\s*<version>\s*)" + _re.escape(old_v) + r"(\s*</version>)",
        )
        new_text, n = block_re.subn(r"\g<1>" + new_v + r"\g<2>", text)
        if n == 0:
            raise ValueError(f"未在 {plan['manifest_path']} 中找到 {comp}:{old_v} 的依赖块")
        manifest.write_text(new_text, encoding="utf-8")
    elif plan.get("manifest_type") == "npm":
        doc = json.loads(text)
        changed = False
        for section in ("dependencies", "devDependencies"):
            deps = doc.get(section) or {}
            if comp in deps and deps[comp] == old_v:
                deps[comp] = "^" + new_v
                changed = True
        if not changed:
            raise ValueError(f"未在 {plan['manifest_path']} 的 dependencies 中找到 {comp}@{old_v}")
        manifest.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    else:
        raise ValueError(f"不支持的清单类型: {plan.get('manifest_type')}")
    return str(manifest)


def run_upgrade_flow(
    plan: dict[str, Any],
    *,
    clone_url: str,
    token: str,
    provider,
    base_branch: str = "main",
    work_root: str = "",
    push: bool = True,
) -> dict[str, Any]:
    """端到端升级流程：clone → 改写清单 → commit → push 分支 → 创建 PR/MR。

    Args:
        plan: build_patch_plan 产物
        clone_url: 仓库地址（不含凭据；push 时按 provider 类型注入 token）
        token: 访问凭据（平台不落盘，仅本次进程内使用）
        provider: GitHubProvider / GitLabProvider / GiteaProvider 实例
        base_branch: 目标分支
        work_root: 工作目录（缺省临时目录）
        push: False 时只改写+本地 commit（演练模式，不推远端、不建 PR）

    Returns:
        {repo_dir, changed_file, pushed, pr}
    """
    import shutil as _shutil
    import tempfile as _tempfile

    root = Path(work_root) if work_root else Path(_tempfile.mkdtemp(prefix="opensca-upgrade-"))
    root.mkdir(parents=True, exist_ok=True)
    repo_dir = root / "repo"
    if repo_dir.exists():
        # Windows：git 对象文件是只读的，shutil.rmtree 会 PermissionError —— 先解除只读再删
        import stat

        def _force_remove(func, path, _exc_info):
            os.chmod(path, stat.S_IWRITE)
            func(path)

        _shutil.rmtree(repo_dir, onerror=_force_remove)

    # push 用 URL：https 场景把凭据放进 userinfo（Gitea/GitHub/GitLab 通用写法之一）
    authed_url = clone_url
    if push and token and clone_url.startswith("http"):
        authed_url = clone_url.replace("://", f"://oauth2:{token}@", 1)
    _git(str(root), "clone", authed_url if push else clone_url, str(repo_dir))

    changed = apply_patch_to_repo(str(repo_dir), plan)
    _git(str(repo_dir), "checkout", "-b", plan["branch"])
    _git(str(repo_dir), "add", plan["manifest_path"])
    _git(str(repo_dir), "commit", "-m", plan["commit_message"])

    pushed = False
    pr: dict[str, Any] = {}
    if push:
        _git(str(repo_dir), "push", "-u", "origin", plan["branch"])
        pushed = True
        pr = provider.create_pull_request(plan, base_branch=base_branch)

    return {
        "repo_dir": str(repo_dir),
        "changed_file": changed,
        "branch": plan["branch"],
        "pushed": pushed,
        "pr": pr,
    }
